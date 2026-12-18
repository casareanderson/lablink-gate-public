"""Plan 2 approvals by a fresh SSO passkey login (OIDC), against a fake provider.

The fake provider signs real RS256 ID tokens and checks PKCE, so the gate's token
checks run for real: signature, issuer, audience, nonce, auth_time and amr.
"""
import base64
import hashlib
import urllib.parse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from gate.app import create_app
from gate.oidc import OIDC

ISSUER = "https://sso.example.net"
CLIENT = "lablink-gate"
SSO = {"Remote-User": "owner"}


class FakeProvider:
    def __init__(self, clock):
        self.clock = clock
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        self.jwks = {"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]}
        self.pending = {}  # code -> authorize params
        # what the next login looks like
        self.amr = ["pwd", "hwk", "mfa"]
        self.user = "owner"
        self.login_delay = 3  # seconds the person takes to sign in
        self.nonce_override = None
        self.alg = "RS256"

    def http(self, method, url, data=None, headers=None):
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                    "token_endpoint": ISSUER + "/token", "userinfo_endpoint": ISSUER + "/userinfo",
                    "jwks_uri": ISSUER + "/jwks"}
        if url.endswith("/jwks"):
            return self.jwks
        if url.endswith("/token"):
            params = self.pending.pop(data["code"])  # codes are single-use
            challenge = base64.urlsafe_b64encode(hashlib.sha256(
                data["code_verifier"].encode()).digest()).rstrip(b"=").decode()
            assert challenge == params["code_challenge"], "PKCE"
            now = self.clock()
            claims = {"iss": ISSUER, "aud": CLIENT, "sub": "sub-owner", "iat": int(now),
                      "exp": int(now) + 300, "auth_time": int(now),
                      "nonce": self.nonce_override or params["nonce"], "amr": self.amr}
            if self.alg == "HS256":
                token = jwt.encode(claims, "shared", algorithm="HS256", headers={"kid": "k1"})
            else:
                token = jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "k1"})
            return {"id_token": token, "access_token": "at-" + data["code"]}
        if url.endswith("/userinfo"):
            return {"sub": "sub-owner", "preferred_username": self.user}
        raise AssertionError(url)

    def login(self, authorize_url):
        """The person signs in; returns the callback query the browser comes back with."""
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(authorize_url).query))
        self.clock.advance(self.login_delay)
        code = "code-" + params["state"][:8]
        self.pending[code] = params
        return params, {"code": code, "state": params["state"]}


@pytest.fixture
def sso(ready):
    ready.config.require_remote_user = True
    ready.provider = FakeProvider(ready.clock)
    oidc = OIDC(ISSUER, CLIENT, "secret", ready.config.origin + "/oidc/callback", ["owner"],
                ["hwk", "swk"], 60, http=lambda *a, **k: ready.provider.http(*a, **k),
                clock=ready.clock)
    ready.app = create_app(ready.config, ready.store, ready.audit, ready.ca, oidc=oidc)
    ready.client = ready.app.test_client()
    return ready


def start(gate, request_id, decision="approve", hours=8, words=None):
    words = gate.store.request(request_id)["words"] if words is None else words
    return gate.client.post(f"/v1/approve/{request_id}/sso", headers=SSO,
                            json={"decision": decision, "hours": hours, "words": words})


def new_request(gate):
    body = gate.request(gate.pub).get_json()
    return body["request_id"], body["secret"]


def approve_via_sso(gate, request_id, **kw):
    resp = start(gate, request_id, **kw)
    assert resp.status_code == 200, resp.get_json()
    params, query = gate.provider.login(resp.get_json()["redirect"])
    return params, gate.client.get("/oidc/callback", query_string=query, headers=SSO)


def test_fresh_passkey_login_approves(sso):
    rid, secret = new_request(sso)
    params, cb = approve_via_sso(sso, rid)
    assert cb.status_code == 200, cb.data
    assert params["prompt"] == "login" and params["max_age"] == "0"
    assert params["code_challenge_method"] == "S256"
    polled = sso.poll(rid, secret).get_json()
    assert polled["state"] == "approved" and polled["hours"] == 8
    assert set(polled["certificates"]) == {"terminal", "wake"}
    assert "as owner" in sso.audit.sent[-1]


def test_deny_through_sso(sso):
    rid, secret = new_request(sso)
    _, cb = approve_via_sso(sso, rid, decision="deny")
    assert cb.status_code == 200
    assert b"Denied" in cb.data and b"refused" in cb.data
    assert sso.poll(rid, secret).get_json()["state"] == "denied"


def test_one_time_code_login_is_refused(sso):
    sso.provider.amr = ["pwd", "otp", "mfa"]
    rid, secret = new_request(sso)
    _, cb = approve_via_sso(sso, rid)
    assert cb.status_code == 403
    assert sso.poll(rid, secret).get_json()["state"] == "pending"


def test_password_only_login_is_refused(sso):
    sso.provider.amr = ["pwd"]
    rid, _ = new_request(sso)
    assert approve_via_sso(sso, rid)[1].status_code == 403


def test_stale_login_is_refused(sso):
    """An old SSO session (auth_time long ago) can't approve: the login must be fresh."""
    rid, secret = new_request(sso)
    resp = start(sso, rid)
    params, query = sso.provider.login(resp.get_json()["redirect"])
    sso.clock.advance(120)  # token issued now, but the callback arrives later than 60 s
    real_http = sso.provider.http

    def late_token(method, url, data=None, headers=None):
        out = real_http(method, url, data, headers)
        if url.endswith("/token"):
            claims = jwt.decode(out["id_token"], options={"verify_signature": False})
            claims["auth_time"] -= 120
            out["id_token"] = jwt.encode(claims, sso.provider.key, algorithm="RS256",
                                         headers={"kid": "k1"})
        return out
    sso.provider.http = late_token
    cb = sso.client.get("/oidc/callback", query_string=query, headers=SSO)
    assert cb.status_code == 403
    assert sso.poll(rid, secret).get_json()["state"] == "pending"


def test_login_for_one_request_cannot_approve_another(sso):
    rid1, s1 = new_request(sso)
    rid2, s2 = new_request(sso)
    r1 = start(sso, rid1)
    r2 = start(sso, rid2)
    p1, q1 = sso.provider.login(r1.get_json()["redirect"])
    p2, q2 = sso.provider.login(r2.get_json()["redirect"])
    # swap: the code from login 1 arrives with the state of request 2
    cb = sso.client.get("/oidc/callback", headers=SSO,
                        query_string={"code": q1["code"], "state": q2["state"]})
    assert cb.status_code == 403  # nonce in the token belongs to request 1
    assert sso.poll(rid1, s1).get_json()["state"] == "pending"
    assert sso.poll(rid2, s2).get_json()["state"] == "pending"


def test_state_is_single_use(sso):
    rid, _ = new_request(sso)
    resp = start(sso, rid)
    _, query = sso.provider.login(resp.get_json()["redirect"])
    assert sso.client.get("/oidc/callback", query_string=query, headers=SSO).status_code == 200
    assert sso.client.get("/oidc/callback", query_string=query, headers=SSO).status_code == 400


def test_wrong_user_is_refused(sso):
    sso.provider.user = "someone-else"
    rid, _ = new_request(sso)
    assert approve_via_sso(sso, rid)[1].status_code == 403


def test_hs256_token_is_refused(sso):
    sso.provider.alg = "HS256"
    rid, _ = new_request(sso)
    assert approve_via_sso(sso, rid)[1].status_code == 403


def test_wrong_words_never_start_a_login(sso):
    rid, _ = new_request(sso)
    assert start(sso, rid, words="wrong words here now").status_code == 409


def test_passkey_approval_is_off_when_sso_is_on(sso):
    rid, _ = new_request(sso)
    assert sso.client.post(f"/v1/approve/{rid}/options", headers=SSO).status_code == 409


def test_session_header_alone_cannot_approve(sso):
    """Remote-User from an existing session only opens the page; approval needs the login."""
    rid, secret = new_request(sso)
    start(sso, rid)
    assert sso.poll(rid, secret).get_json()["state"] == "pending"


def test_callback_needs_the_sso_proxy(sso):
    assert sso.client.get("/oidc/callback").status_code == 401


def test_callback_needs_the_browser_that_started(sso):
    from gate.app import OIDC_COOKIE
    request_id = sso.request(sso.pub).get_json()["request_id"]
    url = start(sso, request_id).get_json()["redirect"]
    state = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["state"][0]
    other = sso.app.test_client()
    query = {"state": state, "code": "x"}
    assert other.get("/oidc/callback", query_string=query, headers=SSO).status_code == 400
    # and the refused visit did not use up the owner's sign-in
    assert sso.client.get_cookie(OIDC_COOKIE).value == state
    assert sso.store.take_oidc_login(state, 300) is not None
