"""LabLink Gate web app: device requests, passkey approval, certificate delivery."""
from __future__ import annotations

import hmac
import json
import re
import secrets
from datetime import datetime, timezone

from flask import Flask, abort, jsonify, render_template, request, send_file
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)

from .audit import Audit
from .oidc import OIDC, OIDCError
from .ca import CA, SigningError, canonical_ed25519
from .config import ALLOWED_HOURS, PROFILES, Config
from .store import Store, hash_secret
from .words import fingerprint_words, normalise_words

DEVICE_ID = re.compile(r"[A-Za-z0-9_-]{1,32}")
NAME = re.compile(r"[\w .'-]{1,32}")
PRF_TEST_SALT = b"lablink-vault-v1:prf-test"
USER_ID = b"lablink-owner"
# Routes machines use (the device, the servers' KRL pull, health checks). They stay
# outside the SSO login; everything else is a browser route and needs Remote-User
# when GATE_REQUIRE_REMOTE_USER is set. deploy/Caddyfile must list the same paths.
MACHINE_PREFIXES = ("/v1/requests", "/v1/krl", "/v1/ca/", "/healthz")
OIDC_LOGIN_WINDOW = 600  # seconds from "approve" to returning from the SSO login
OIDC_COOKIE = "__Host-gate_oidc"


class GateError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def create_app(config: Config, store: Store | None = None, audit: Audit | None = None,
               ca: CA | None = None, oidc: OIDC | None = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    store = store or Store(config.db_path)
    audit = audit or Audit(config.audit_path, config.discord_webhook_file)
    ca = ca or CA(config)
    if oidc is None and config.oidc_issuer:
        oidc = OIDC(config.oidc_issuer, config.oidc_client_id,
                    config.oidc_client_secret_file.read_text().strip()
                    if config.oidc_client_secret_file else "",
                    f"{config.origin}/oidc/callback", config.oidc_users,
                    config.oidc_required_amr, config.oidc_max_auth_age)
    app.extensions["gate"] = {"store": store, "audit": audit, "ca": ca, "config": config}

    # -- plumbing ----------------------------------------------------------
    def client_ip() -> str:
        remote = request.remote_addr or ""
        if remote in config.trusted_proxies:
            forwarded = request.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[-1].strip()
        return remote

    def body() -> dict:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise GateError(400, "expected a JSON object")
        return data

    def sso_user() -> str | None:
        """The SSO user, only when the request came through the trusted proxy."""
        if request.remote_addr in config.trusted_proxies:
            user = request.headers.get("Remote-User", "").strip()
            return user or None
        return None

    def is_machine_route(path: str) -> bool:
        return any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/")
                   for p in MACHINE_PREFIXES)

    @app.before_request
    def _require_sso():
        if config.require_remote_user and not is_machine_route(request.path) and not sso_user():
            return jsonify(error="sign in through the SSO portal first"), 401

    @app.errorhandler(GateError)
    def _gate_error(err: GateError):
        return jsonify(error=err.message), err.status

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def allow_list():
        return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(row["id"]))
                for row in store.credentials()]

    def verify_assertion(credential: dict, challenge: bytes):
        """Verify a passkey assertion against a stored credential; return its row."""
        if not isinstance(credential, dict) or "id" not in credential:
            raise GateError(400, "missing passkey response")
        row = store.credential(str(credential["id"]))
        if row is None:
            raise GateError(403, "unknown passkey")
        try:
            verified = verify_authentication_response(
                credential=credential, expected_challenge=challenge,
                expected_rp_id=config.rp_id, expected_origin=config.origin,
                credential_public_key=row["public_key"],
                credential_current_sign_count=row["sign_count"],
                require_user_verification=True)
        except Exception as exc:  # noqa: BLE001
            audit.event("passkey_rejected", reason=type(exc).__name__)
            raise GateError(403, "passkey check failed") from exc
        store.update_sign_count(row["id"], verified.new_sign_count)
        return row

    def request_view(row) -> dict:
        state = row["state"]
        now = store.now()
        if state == "pending" and row["expires"] <= now:
            state = "expired"
        return {
            "id": row["id"], "device_id": row["device_id"], "device_name": row["device_name"],
            "words": row["words"], "profiles": json.loads(row["profiles"]),
            "source_ip": row["source_ip"], "state": state,
            "expires": _iso(row["expires"]), "expires_in": max(0, int(row["expires"] - now)),
        }

    # -- device API --------------------------------------------------------
    @app.post("/v1/requests")
    def create_request():
        data = body()
        device_id = str(data.get("device_id", ""))
        device_name = str(data.get("device_name", device_id))
        profiles = data.get("profiles", [])
        if not DEVICE_ID.fullmatch(device_id):
            raise GateError(400, "device_id: 1-32 letters, digits, - or _")
        if not NAME.fullmatch(device_name):
            raise GateError(400, "device_name: 1-32 plain characters")
        if (not isinstance(profiles, list) or not profiles
                or any(p not in PROFILES for p in profiles) or len(set(profiles)) != len(profiles)):
            raise GateError(400, "profiles: a list from " + ", ".join(PROFILES))
        if data.get("purpose", "ssh") != "ssh":
            raise GateError(400, "only purpose 'ssh' is supported")
        try:
            public_key = canonical_ed25519(str(data.get("public_key", "")))
        except ValueError as exc:
            raise GateError(400, str(exc)) from exc
        source = client_ip()
        if store.is_revoked(device_id):
            audit.event("request_refused", device_id=device_id, source_ip=source, reason="revoked")
            raise GateError(403, "device is revoked")
        if store.count_device_source(device_id, source) >= config.device_rate_limit:
            raise GateError(429, "too many requests for this device; try again later")
        if store.count_recent("source_ip", source) >= config.source_rate_limit:
            raise GateError(429, "too many requests from this address; try again later")
        if store.count_pending_source(source) >= config.max_pending_source:
            raise GateError(429, "too many pending requests from this address")
        if store.count_pending() >= config.max_pending:
            raise GateError(429, "too many pending requests")
        words = fingerprint_words(public_key)
        request_id, secret = store.create_request(device_id, device_name, public_key, words,
                                                  sorted(profiles), source, config.request_ttl)
        audit.event("request", f"LabLink access requested: {device_name}, "
                    f"{' + '.join(sorted(profiles))}. Words: {words}",
                    request_id=request_id, device_id=device_id, profiles=profiles,
                    source_ip=source, words=words)
        return jsonify(request_id=request_id, secret=secret, words=words,
                       approve_url=f"{config.origin}/approve/{request_id}",
                       expires_in=config.request_ttl), 201

    @app.get("/v1/requests/<request_id>")
    def poll_request(request_id):
        row = store.request(request_id)
        auth = request.headers.get("Authorization", "")
        supplied = auth[7:] if auth.startswith("Bearer ") else ""
        if row is None or not hmac.compare_digest(row["secret_hash"], hash_secret(supplied)):
            raise GateError(404, "no such request")
        view = request_view(row)
        result = {"state": view["state"], "expires_in": view["expires_in"]}
        if row["state"] == "approved":
            if store.now() > row["decided"] + config.delivery_window:
                result["state"] = "expired"
            else:
                certs = {c["profile"]: c["cert"] for c in store.certs_for_request(request_id)}
                if set(certs) != set(json.loads(row["profiles"])):
                    # The approval is recorded before the certificates are signed (signing takes
                    # up to a few seconds per profile here). Until every requested certificate
                    # is stored, keep the device polling instead of handing it a partial set.
                    result["state"] = "pending"
                    return jsonify(result)
                result["certificates"] = certs
                result["hours"] = row["hours"]
                if row["delivered"] is None:
                    audit.event("delivered", request_id=request_id, device_id=row["device_id"])
                store.mark_delivered(request_id)
        return jsonify(result)

    # -- approval ----------------------------------------------------------
    @app.get("/approve/<request_id>")
    def approve_page(request_id):
        row = store.request(request_id)
        if row is None:
            abort(404)
        return render_template("approve.html", r=request_view(row), hours=ALLOWED_HOURS,
                               sso=oidc is not None,
                               has_passkey=oidc is not None or bool(store.credentials()))

    @app.post("/v1/approve/<request_id>/options")
    def approve_options(request_id):
        if oidc is not None:
            raise GateError(409, "approvals use the SSO sign-in on this gate")
        if not store.credentials():
            raise GateError(409, "no passkey registered yet")
        challenge = secrets.token_bytes(32)
        if not store.set_request_challenge(request_id, challenge):
            raise GateError(409, "request is not pending")
        options = generate_authentication_options(
            rp_id=config.rp_id, challenge=challenge, allow_credentials=allow_list(),
            user_verification=UserVerificationRequirement.REQUIRED)
        return app.response_class(options_to_json(options), mimetype="application/json")

    @app.post("/v1/approve/<request_id>")
    def approve(request_id):
        if oidc is not None:
            raise GateError(409, "approvals use the SSO sign-in on this gate")
        data = body()
        if data.get("decision") not in ("approve", "deny"):
            raise GateError(400, "decision must be approve or deny")
        row = store.request(request_id)
        if row is None:
            raise GateError(404, "no such request")
        challenge = store.take_request_challenge(request_id)
        if challenge is None:
            raise GateError(409, "start again: no approval in progress for this request")
        passkey = verify_assertion(data.get("credential"), challenge)
        decision, hours = check_decision(row, data)
        return jsonify(finish_decision(row, decision, hours, passkey["name"], sso_user()))

    def check_decision(row, data) -> tuple[str, int | None]:
        """Validate decision, hours and the typed words; return (decision, hours)."""
        decision = data.get("decision")
        if decision not in ("approve", "deny"):
            raise GateError(400, "decision must be approve or deny")
        if decision == "deny":
            return decision, None
        try:
            hours = int(data.get("hours", 24))
        except (TypeError, ValueError):
            hours = 0
        if hours not in ALLOWED_HOURS:
            raise GateError(400, "hours must be 1, 8 or 24")
        if normalise_words(str(data.get("words", ""))) != row["words"]:
            audit.event("words_mismatch", request_id=row["id"], device_id=row["device_id"])
            raise GateError(409, "fingerprint words do not match this request")
        if store.is_revoked(row["device_id"]):
            raise GateError(403, "device is revoked")
        return decision, hours

    def finish_decision(row, decision, hours, approver: str, who: str | None) -> dict:
        """Record the decision once and, for approvals, sign the certificates."""
        request_id = row["id"]
        state = "approved" if decision == "approve" else "denied"
        if not store.decide(request_id, state, approver, hours, row["public_key"], row["words"]):
            raise GateError(409, "request is no longer pending")
        profiles = json.loads(row["profiles"])
        if state == "denied":
            audit.event("denied", f"LabLink request denied: {row['device_name']}, "
                        f"from {approver}",
                        request_id=request_id, device_id=row["device_id"], passkey=approver,
                        sso_user=who)
            return {"state": "denied"}
        valid_before = store.now() + hours * 3600
        issued = []
        for profile in profiles:
            serial, key_id = store.next_serial(request_id, row["device_id"], profile, valid_before)
            try:
                cert = ca.sign(profile, row["public_key"], key_id, serial, hours)
            except SigningError as exc:
                audit.event("sign_failed", f"LabLink Gate could not sign ({profile}); "
                            "check the CA key", request_id=request_id,
                            device_id=row["device_id"], error=str(exc))
                raise GateError(503, "the gate could not sign; check its CA key, then "
                                "ask again from the device") from exc
            store.store_cert(serial, cert)
            issued.append({"profile": profile, "serial": serial, "key_id": key_id})
        audit.event("issued", f"LabLink certificate issued: {' + '.join(profiles)}, {hours} h, "
                    f"approved from {approver}{f' as {who}' if who else ''} ({row['device_name']})",
                    request_id=request_id, device_id=row["device_id"], hours=hours,
                    certificates=issued, passkey=approver, source_ip=row["source_ip"],
                    sso_user=who)
        return {"state": "approved", "hours": hours, "profiles": profiles}

    # -- plan 2: approval by a fresh SSO passkey login (OIDC) -----------------
    @app.post("/v1/approve/<request_id>/sso")
    def approve_sso_start(request_id):
        if oidc is None:
            raise GateError(409, "SSO approval is not configured on this gate")
        row = store.request(request_id)
        if row is None:
            raise GateError(404, "no such request")
        if request_view(row)["state"] != "pending":
            raise GateError(409, "request is not pending")
        decision, hours = check_decision(row, body())
        state, nonce, verifier = oidc.new_login()
        store.add_oidc_login(state, nonce, verifier, request_id, decision, hours or 0,
                             row["words"], sso_user())
        try:
            url = oidc.authorize_url(state, nonce, verifier)
        except Exception as exc:  # noqa: BLE001
            raise GateError(503, "the SSO provider is not reachable") from exc
        reply = jsonify(redirect=url)
        # The sign-in must finish in the browser that started it.
        reply.set_cookie(OIDC_COOKIE, state, max_age=OIDC_LOGIN_WINDOW, secure=True,
                         httponly=True, samesite="Lax", path="/")
        return reply

    @app.get("/oidc/callback")
    def oidc_callback():
        if oidc is None:
            abort(404)
        state = request.args.get("state", "")
        same_browser = hmac.compare_digest(request.cookies.get(OIDC_COOKIE, "").encode(),
                                           state.encode())
        login = store.take_oidc_login(state, OIDC_LOGIN_WINDOW) if state and same_browser else None
        if login is None:
            return render_template("result.html", ok=False,
                                   message="This sign-in link is unknown, used or too old. "
                                           "Open the approval page and try again."), 400
        row = store.request(login["request_id"])
        if request.args.get("error") or row is None:
            audit.event("sso_refused", request_id=login["request_id"],
                        reason=request.args.get("error", "no request")[:64])
            return render_template("result.html", ok=False,
                                   message="The SSO sign-in was cancelled or refused."), 400
        try:
            verified = oidc.finish(request.args.get("code", ""), login["nonce"],
                                   login["code_verifier"], login["created"])
        except OIDCError as exc:
            audit.event("sso_refused", f"LabLink Gate: approval sign-in refused ({exc})",
                        request_id=row["id"], device_id=row["device_id"], reason=str(exc))
            return render_template("result.html", ok=False, message=str(exc)), 403
        if login["words"] != row["words"]:
            raise GateError(409, "fingerprint words do not match this request")
        try:
            result = finish_decision(row, login["decision"], login["hours"] or None,
                                     f"SSO passkey ({'/'.join(verified.amr)})", verified.username)
        except GateError as err:
            return render_template("result.html", ok=False, message=err.message), err.status
        message = (f"Approved for {result['hours']} h. The device picks it up now."
                   if result["state"] == "approved"
                   else "Denied — this request was refused and no access was granted.")
        return render_template("result.html", ok=True, message=message, r=request_view(row))

    # -- passkey registration ----------------------------------------------
    @app.get("/setup")
    def setup_page():
        return render_template("setup.html")

    @app.post("/v1/register/options")
    def register_options():
        data = body()
        token = str(data.get("token", ""))
        if store.setup_token_row(token) is None:
            raise GateError(403, "setup token is wrong, used or expired")
        challenge = secrets.token_bytes(32)
        store.set_setup_challenge(token, challenge)
        options = generate_registration_options(
            rp_id=config.rp_id, rp_name=config.rp_name, user_id=USER_ID,
            user_name="owner", user_display_name="LabLink owner", challenge=challenge,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=allow_list())
        return app.response_class(options_to_json(options), mimetype="application/json")

    @app.post("/v1/register")
    def register():
        data = body()
        token = str(data.get("token", ""))
        name = str(data.get("name", "")).strip()
        if not NAME.fullmatch(name):
            raise GateError(400, "name: 1-32 plain characters, e.g. Android")
        row = store.setup_token_row(token)
        if row is None or row["challenge"] is None:
            raise GateError(403, "setup token is wrong, used or expired")
        try:
            verified = verify_registration_response(
                credential=data.get("credential"), expected_challenge=row["challenge"],
                expected_rp_id=config.rp_id, expected_origin=config.origin,
                require_user_verification=True)
        except Exception as exc:  # noqa: BLE001
            audit.event("register_rejected", reason=type(exc).__name__)
            raise GateError(400, "passkey registration failed") from exc
        if not store.use_setup_token(token):
            raise GateError(403, "setup token is wrong, used or expired")
        prf = data.get("prf_enabled")
        store.add_credential(bytes_to_base64url(verified.credential_id),
                             verified.credential_public_key, verified.sign_count, name,
                             None if prf is None else bool(prf))
        audit.event("passkey_registered", f"LabLink Gate: passkey registered ({name})",
                    name=name, prf_enabled=prf, sso_user=sso_user())
        return jsonify(ok=True, name=name, prf_enabled=prf), 201

    # -- PRF capability test -------------------------------------------------
    @app.get("/prf-test")
    def prf_page():
        return render_template("prf.html", salt=bytes_to_base64url(PRF_TEST_SALT))

    @app.post("/v1/prf-test/options")
    def prf_options():
        if not store.credentials():
            raise GateError(409, "register a passkey first")
        challenge = secrets.token_bytes(32)
        store.add_challenge(challenge, "prf-test")
        options = generate_authentication_options(
            rp_id=config.rp_id, challenge=challenge, allow_credentials=allow_list(),
            user_verification=UserVerificationRequirement.REQUIRED)
        return app.response_class(options_to_json(options), mimetype="application/json")

    @app.post("/v1/prf-test")
    def prf_result():
        """The page reports only whether a PRF output came back and its length, never the output."""
        data = body()
        credential = data.get("credential")
        try:
            client_data = json.loads(base64url_to_bytes(credential["response"]["clientDataJSON"]))
            challenge = base64url_to_bytes(client_data["challenge"])
        except Exception as exc:  # noqa: BLE001
            raise GateError(400, "malformed passkey response") from exc
        if not store.take_challenge(challenge, "prf-test"):
            raise GateError(409, "start the test again")
        passkey = verify_assertion(credential, challenge)
        present = bool(data.get("prf_present"))
        length = int(data.get("prf_length") or 0)
        works = present and length == 32
        audit.event("prf_test", f"LabLink Gate PRF test on {passkey['name']}: "
                    f"{'WORKS (32-byte secret)' if works else 'not supported'}",
                    passkey=passkey["name"], present=present, length=length,
                    user_agent=request.headers.get("User-Agent", "")[:200])
        return jsonify(works=works, present=present, length=length)

    # -- server trust material ---------------------------------------------
    @app.get("/v1/krl")
    def krl():
        if not config.krl_path.exists():
            abort(404)
        return send_file(config.krl_path, mimetype="application/octet-stream",
                         download_name="lablink.krl")

    @app.get("/v1/ca/<profile>.pub")
    def ca_pub(profile):
        if profile not in PROFILES:
            abort(404)
        return app.response_class(ca.public_key(profile) + "\n", mimetype="text/plain")

    @app.get("/")
    def index():
        return render_template("index.html", has_passkey=bool(store.credentials()))

    @app.get("/healthz")
    def healthz():
        return jsonify(ok=True)

    return app
