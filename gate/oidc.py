"""Plan 2 approvals through the SSO provider (OIDC authorization code + PKCE).

Every approval starts a fresh login (prompt=login, max_age=0). The gate accepts
the result only if the ID token is valid for this client, carries the nonce made
for this one request, was authenticated in the last 60 seconds (auth_time) and
names a WebAuthn/passkey factor in `amr`. An existing SSO session on its own can
never approve a device.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

import jwt


# Never take the algorithm from the token itself ("none", or HS256 keyed with a public key).
ASYMMETRIC_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]


class OIDCError(Exception):
    """The login cannot approve anything; the message is safe to show."""


def _default_http(method: str, url: str, data: dict | None = None,
                  headers: dict | None = None) -> dict:
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method,
                                 headers={"User-Agent": "lablink-gate",
                                          "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


@dataclass
class Verified:
    username: str
    subject: str
    amr: list
    auth_time: int


class OIDC:
    def __init__(self, issuer: str, client_id: str, client_secret: str, redirect_uri: str,
                 allowed_users: list[str], required_amr: list[str], max_auth_age: int = 60,
                 http=_default_http, clock=time.time):
        self.issuer = issuer.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.redirect_uri = redirect_uri
        self.allowed_users = set(allowed_users)
        self.required_amr = set(required_amr)
        self.max_auth_age = max_auth_age
        self.http, self.clock = http, clock
        self._meta: dict | None = None
        self._jwks: dict | None = None

    # -- provider metadata ---------------------------------------------------
    def meta(self) -> dict:
        if self._meta is None:
            meta = self.http("GET", self.issuer + "/.well-known/openid-configuration")
            if meta.get("issuer", "").rstrip("/") != self.issuer:
                raise OIDCError("SSO provider issuer does not match the configuration")
            self._meta = meta
        return self._meta

    def jwks(self, refresh: bool = False) -> dict:
        if self._jwks is None or refresh:
            self._jwks = self.http("GET", self.meta()["jwks_uri"])
        return self._jwks

    # -- step 1: send the browser to a forced, fresh login ---------------------
    @staticmethod
    def new_login() -> tuple[str, str, str]:
        """state, nonce, PKCE verifier."""
        return secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)

    def authorize_url(self, state: str, nonce: str, code_verifier: str) -> str:
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
        params = {
            "response_type": "code", "client_id": self.client_id,
            "redirect_uri": self.redirect_uri, "scope": "openid profile",
            "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
            "prompt": "login", "max_age": "0",
        }
        return self.meta()["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)

    # -- step 2: the callback --------------------------------------------------
    def finish(self, code: str, nonce: str, code_verifier: str, not_before: float) -> Verified:
        basic = base64.b64encode(f"{urllib.parse.quote(self.client_id, safe='')}:"
                                 f"{urllib.parse.quote(self.client_secret, safe='')}".encode()).decode()
        try:
            tokens = self.http("POST", self.meta()["token_endpoint"], data={
                "grant_type": "authorization_code", "code": code,
                "redirect_uri": self.redirect_uri, "code_verifier": code_verifier,
            }, headers={"Authorization": f"Basic {basic}"})
        except Exception as exc:  # noqa: BLE001
            raise OIDCError("the SSO provider refused the login code") from exc
        id_token = tokens.get("id_token")
        if not id_token:
            raise OIDCError("no ID token from the SSO provider")
        claims = self._decode(id_token)
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OIDCError("this login was made for a different request")
        now = self.clock()
        auth_time = claims.get("auth_time")
        if not isinstance(auth_time, (int, float)):
            raise OIDCError("the SSO provider did not say when you signed in")
        if auth_time < not_before - 5 or now - auth_time > self.max_auth_age:
            raise OIDCError("sign-in was not fresh; approve again and sign in when asked")
        amr = claims.get("amr") or []
        if not isinstance(amr, list) or not (self.required_amr & set(amr)):
            raise OIDCError("approvals need a passkey sign-in (not a one-time code or push)")
        info = self._userinfo(tokens.get("access_token", ""))
        if info.get("sub") != claims.get("sub"):
            raise OIDCError("SSO user information does not match the login")
        username = info.get("preferred_username") or ""
        if username not in self.allowed_users:
            raise OIDCError("this SSO user may not approve LabLink devices")
        return Verified(username=username, subject=str(claims["sub"]), amr=list(amr),
                        auth_time=int(auth_time))

    def _decode(self, token: str) -> dict:
        header = jwt.get_unverified_header(token)
        for attempt in (False, True):
            keys = jwt.PyJWKSet.from_dict(self.jwks(refresh=attempt))
            match = [k for k in keys.keys if k.key_id == header.get("kid")] or \
                    ([keys.keys[0]] if len(keys.keys) == 1 and not header.get("kid") else [])
            if match:
                break
        else:
            raise OIDCError("unknown signing key")
        try:
            claims = jwt.decode(token, match[0].key, algorithms=ASYMMETRIC_ALGS,
                                audience=self.client_id, issuer=self.issuer,
                                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"],
                                         "verify_exp": False, "verify_iat": False,
                                         "verify_nbf": False})
        except jwt.PyJWTError as exc:
            raise OIDCError("the ID token is not valid") from exc
        # times are checked here against the gate's own clock (testable), 30 s leeway
        now = self.clock()
        if not (claims["iat"] - 30 <= now < claims["exp"] + 30):
            raise OIDCError("the ID token is expired or not yet valid")
        return claims

    def _userinfo(self, access_token: str) -> dict:
        try:
            return self.http("GET", self.meta()["userinfo_endpoint"],
                             headers={"Authorization": f"Bearer {access_token}"})
        except Exception as exc:  # noqa: BLE001
            raise OIDCError("could not read the SSO user") from exc
