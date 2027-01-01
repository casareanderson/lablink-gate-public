"""Gate behaviour: expiry, single use, fingerprint words, certificate limits, revocation, rate limits."""
import json
import subprocess

import pytest

from gate.words import fingerprint_words, wordlist
from tests.conftest import ORIGIN, RP_ID
from tests.softauthn import SoftPasskey


def cert_info(cert_line, tmp_path):
    path = tmp_path / "c-cert.pub"
    path.write_text(cert_line + "\n")
    return subprocess.run(["ssh-keygen", "-L", "-f", str(path)], check=True,
                          capture_output=True, text=True).stdout


def new_request(gate, **kw):
    resp = gate.request(gate.pub, **kw)
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


# -- happy path ---------------------------------------------------------------
def test_request_approve_and_deliver(ready, tmp_path):
    req = new_request(ready)
    assert req["approve_url"] == f"{ORIGIN}/approve/{req['request_id']}"
    assert req["words"] == fingerprint_words(ready.pub)
    assert ready.poll(req["request_id"], req["secret"]).get_json()["state"] == "pending"

    page = ready.client.get(f"/approve/{req['request_id']}")
    assert page.status_code == 200 and req["words"].encode() in page.data

    resp = ready.decide(req["request_id"], hours=8)
    assert resp.status_code == 200 and resp.get_json()["state"] == "approved"

    got = ready.poll(req["request_id"], req["secret"]).get_json()
    assert got["state"] == "approved" and got["hours"] == 8
    assert set(got["certificates"]) == {"terminal", "wake"}
    assert "LabLink certificate issued: terminal + wake, 8 h, approved from Android" in ready.audit.sent[-1]
    events = [json.loads(line)["event"] for line in ready.config.audit_path.read_text().splitlines()]
    assert events[-3:] == ["request", "issued", "delivered"]


def test_poll_during_signing_stays_pending(ready, monkeypatch):
    """The approval is stored before signing; a poll in that gap must not hand over a partial set."""
    req = new_request(ready)
    rid, secret = req["request_id"], req["secret"]
    seen = []
    real_sign = ready.ca.sign

    def slow_sign(profile, *args, **kwargs):
        got = ready.app.test_client().get(f"/v1/requests/{rid}",
                                          headers={"Authorization": f"Bearer {secret}"}).get_json()
        seen.append(got)
        return real_sign(profile, *args, **kwargs)

    monkeypatch.setattr(ready.ca, "sign", slow_sign)
    assert ready.decide(rid).get_json()["state"] == "approved"
    assert len(seen) == 2  # one poll before each profile is signed (0 then 1 cert stored)
    for got in seen:
        assert got["state"] == "pending" and "certificates" not in got
    assert ready.store.request(rid)["delivered"] is None
    got = ready.poll(rid, secret).get_json()
    assert got["state"] == "approved" and set(got["certificates"]) == {"terminal", "wake"}
    assert all(got["certificates"].values())
    events = [json.loads(line)["event"] for line in ready.config.audit_path.read_text().splitlines()]
    assert events[-2:] == ["issued", "delivered"]


# -- principals and option limits --------------------------------------------
def test_terminal_certificate_limits(ready, tmp_path):
    req = new_request(ready, profiles=["terminal"])
    ready.decide(req["request_id"], hours=24)
    cert = ready.poll(req["request_id"], req["secret"]).get_json()["certificates"]["terminal"]
    info = cert_info(cert, tmp_path)
    assert f'Key ID: "lablink:cardputer1:{req["request_id"]}"' in info
    principals = info.split("Principals:")[1].split("Critical Options:")[0].split()
    assert principals == ["lablink-terminal"]
    assert "source-address 192.0.2.0/24,198.51.100.0/24" in info
    assert "force-command" not in info
    extensions = info.split("Extensions:")[1].split()
    assert sorted(extensions) == ["permit-port-forwarding", "permit-pty"]
    assert "secret-comment" not in cert  # the device's key comment never reaches the cert


def test_wake_certificate_is_forced_and_restricted(ready, tmp_path):
    req = new_request(ready, profiles=["wake"])
    ready.decide(req["request_id"], hours=1)
    cert = ready.poll(req["request_id"], req["secret"]).get_json()["certificates"]["wake"]
    info = cert_info(cert, tmp_path)
    assert "Principals: \n                lablink-wake\n" in info
    assert "force-command /usr/local/bin/lablink-wake --manual" in info
    assert "source-address 192.0.2.0/24,198.51.100.0/24" in info
    assert "Extensions: (none)" in info  # no pty, forwarding, agent or X11


def test_terminal_and_wake_use_separate_cas(ready, tmp_path):
    req = new_request(ready)
    ready.decide(req["request_id"])
    certs = ready.poll(req["request_id"], req["secret"]).get_json()["certificates"]
    ca_lines = {p: cert_info(certs[p], tmp_path).split("Signing CA: ")[1].split()[1] for p in certs}
    assert ca_lines["terminal"] != ca_lines["wake"]


@pytest.mark.parametrize("hours", [0, 2, 25, 48, "x"])
def test_validity_never_exceeds_allowed_choices(ready, hours):
    req = new_request(ready)
    resp = ready.decide(req["request_id"], hours=hours)
    assert resp.status_code == 400
    assert ready.store.request(req["request_id"])["state"] == "pending"


def test_validity_window(ready, tmp_path):
    req = new_request(ready, profiles=["terminal"])
    ready.decide(req["request_id"], hours=24)
    cert = ready.poll(req["request_id"], req["secret"]).get_json()["certificates"]["terminal"]
    valid = cert_info(cert, tmp_path).split("Valid: from ")[1].split("\n")[0]
    start, end = valid.split(" to ")
    from datetime import datetime
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    assert delta.total_seconds() == 24 * 3600 + 300  # 5 min clock-skew allowance before now


@pytest.mark.parametrize("profiles", [[], ["root"], ["terminal", "terminal"], "terminal"])
def test_unknown_or_bad_profiles_refused(ready, profiles):
    resp = ready.client.post("/v1/requests", json={"device_id": "cardputer1", "public_key": ready.pub,
                                                    "profiles": profiles})
    assert resp.status_code == 400


@pytest.mark.parametrize("key", ["", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC", "ssh-ed25519 notbase64!",
                                 "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAI"])
def test_bad_public_keys_refused(ready, key):
    assert ready.request(key).status_code == 400


@pytest.mark.parametrize("device_id", ["", "a" * 33, "dev/../x", "dev id", "dév"])
def test_bad_device_ids_refused(ready, device_id):
    assert ready.request(ready.pub, device_id=device_id).status_code == 400


# -- expiry ------------------------------------------------------------------
def test_request_expires_after_five_minutes(ready):
    req = new_request(ready)
    ready.clock.advance(301)
    assert ready.poll(req["request_id"], req["secret"]).get_json()["state"] == "expired"
    resp = ready.decide(req["request_id"])
    assert resp.status_code == 409
    assert ready.store.certs_for_request(req["request_id"]) == []


def test_expiry_between_options_and_approval(ready):
    req = new_request(ready)
    options = ready.client.post(f"/v1/approve/{req['request_id']}/options").get_json()
    ready.clock.advance(301)
    resp = ready.client.post(f"/v1/approve/{req['request_id']}", json={
        "decision": "approve", "hours": 24, "words": req["words"],
        "credential": ready.passkey.get(options)})
    assert resp.status_code == 409


def test_certificates_only_collectable_for_ten_minutes(ready):
    req = new_request(ready)
    ready.decide(req["request_id"])
    ready.clock.advance(601)
    got = ready.poll(req["request_id"], req["secret"]).get_json()
    assert got["state"] == "expired" and "certificates" not in got


# -- single use --------------------------------------------------------------
def test_request_can_be_approved_only_once(ready):
    req = new_request(ready)
    assert ready.decide(req["request_id"]).status_code == 200
    again = ready.decide(req["request_id"])
    assert again.status_code == 409
    assert len(ready.store.certs_for_request(req["request_id"])) == 2


def test_assertion_cannot_be_replayed(ready):
    req = new_request(ready)
    options = ready.client.post(f"/v1/approve/{req['request_id']}/options").get_json()
    assertion = ready.passkey.get(options)
    body = {"decision": "deny", "words": req["words"], "credential": assertion}
    # a failing first attempt still burns the challenge
    bad = dict(body, decision="approve", hours=24, words="wrong words here now")
    assert ready.client.post(f"/v1/approve/{req['request_id']}", json=bad).status_code == 409
    assert ready.client.post(f"/v1/approve/{req['request_id']}", json=body).status_code == 409
    assert ready.store.request(req["request_id"])["state"] == "pending"


def test_assertion_for_one_request_cannot_approve_another(ready, tmp_path):
    first = new_request(ready)
    _, other_pub = ready.device_key(tmp_path, "other")
    second = ready.request(other_pub, device_id="other").get_json()
    options = ready.client.post(f"/v1/approve/{first['request_id']}/options").get_json()
    ready.client.post(f"/v1/approve/{second['request_id']}/options")
    resp = ready.client.post(f"/v1/approve/{second['request_id']}", json={
        "decision": "approve", "hours": 24, "words": second["words"],
        "credential": ready.passkey.get(options)})
    assert resp.status_code == 403
    assert ready.store.request(second["request_id"])["state"] == "pending"


def test_deny(ready):
    req = new_request(ready)
    assert ready.decide(req["request_id"], decision="deny").get_json()["state"] == "denied"
    got = ready.poll(req["request_id"], req["secret"]).get_json()
    assert got["state"] == "denied" and "certificates" not in got
    assert ready.decide(req["request_id"]).status_code == 409


def test_approve_page_separates_deny_from_approve(ready):
    req = new_request(ready)
    page = ready.client.get(f"/approve/{req['request_id']}").data.decode()
    assert "Words match: approve with passkey" in page
    assert "Deny this request" in page
    assert page.index("approve with passkey") < page.index("do not want to grant access")
    assert page.index("do not want to grant access") < page.index('class="deny"')


def test_poll_needs_the_one_time_secret(ready):
    req = new_request(ready)
    ready.decide(req["request_id"])
    assert ready.poll(req["request_id"], "wrong").status_code == 404
    assert ready.client.get(f"/v1/requests/{req['request_id']}").status_code == 404
    assert ready.poll(req["request_id"], req["secret"]).status_code == 200


# -- fingerprint words -------------------------------------------------------
def test_fingerprint_mismatch_is_refused(ready):
    req = new_request(ready)
    resp = ready.decide(req["request_id"], words="abandon ability able about")
    assert resp.status_code == 409
    assert ready.store.request(req["request_id"])["state"] == "pending"
    assert ready.store.certs_for_request(req["request_id"]) == []


def test_fingerprint_words_are_stable_and_spec_shaped(ready, tmp_path):
    words = fingerprint_words(ready.pub)
    assert len(words.split()) == 4 and all(w in wordlist() for w in words.split())
    assert fingerprint_words(ready.pub + " another-comment") == words
    _, other = ready.device_key(tmp_path, "other")
    assert fingerprint_words(other) != words


def test_fingerprint_known_vector():
    # Fixed key so the firmware implementation can check itself against this value.
    # Ed25519 public key bytes 0x00..0x1f.
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
    assert fingerprint_words(key) == "green accident celery spice"


def test_words_comparison_ignores_case_and_spacing(ready):
    req = new_request(ready)
    resp = ready.decide(req["request_id"], words="  " + req["words"].upper().replace(" ", "   "))
    assert resp.status_code == 200


# -- passkeys ----------------------------------------------------------------
def test_unregistered_passkey_cannot_approve(ready):
    req = new_request(ready)
    stranger = SoftPasskey(RP_ID, ORIGIN)
    options = ready.client.post(f"/v1/approve/{req['request_id']}/options").get_json()
    options["allowCredentials"] = []
    resp = ready.client.post(f"/v1/approve/{req['request_id']}", json={
        "decision": "approve", "hours": 24, "words": req["words"], "credential": stranger.get(options)})
    assert resp.status_code == 403


def test_user_verification_required(ready):
    ready.passkey.user_verified = False
    req = new_request(ready)
    assert ready.decide(req["request_id"]).status_code == 403


def test_wrong_origin_rejected(ready):
    req = new_request(ready)
    options = ready.client.post(f"/v1/approve/{req['request_id']}/options").get_json()
    resp = ready.client.post(f"/v1/approve/{req['request_id']}", json={
        "decision": "approve", "hours": 24, "words": req["words"],
        "credential": ready.passkey.get(options, origin="https://evil.example.net")})
    assert resp.status_code == 403


def test_setup_token_is_single_use(gate):
    passkey = SoftPasskey(RP_ID, ORIGIN)
    token = gate.store.create_setup_token(600)
    options = gate.client.post("/v1/register/options", json={"token": token}).get_json()
    ok = gate.client.post("/v1/register", json={"token": token, "name": "Android",
                                                "credential": passkey.create(options)})
    assert ok.status_code == 201
    assert gate.client.post("/v1/register/options", json={"token": token}).status_code == 403


def test_setup_token_expires(gate):
    token = gate.store.create_setup_token(600)
    gate.clock.advance(601)
    assert gate.client.post("/v1/register/options", json={"token": token}).status_code == 403


def test_no_passkey_means_no_approval(gate, tmp_path):
    _, pub = gate.device_key(tmp_path)
    req = gate.request(pub).get_json()
    assert gate.client.post(f"/v1/approve/{req['request_id']}/options").status_code == 409


def test_second_passkey_can_approve(ready):
    backup = ready.register(name="YubiKey")
    req = new_request(ready)
    resp = ready.decide(req["request_id"], passkey=backup)
    assert resp.status_code == 200
    assert "approved from YubiKey" in ready.audit.sent[-1]


# -- revocation --------------------------------------------------------------
def test_revoke_blocks_new_requests_and_lists_issued_certs(ready, tmp_path):
    from gate.cli import main
    req = new_request(ready)
    ready.decide(req["request_id"])
    certs = ready.poll(req["request_id"], req["secret"]).get_json()["certificates"]
    for cert in certs.values():
        assert not ready.ca.check_revoked(cert)

    ready.store.revoke("cardputer1", "lost")
    ready.ca.build_krl(ready.store.revoked_certs())
    for cert in certs.values():
        assert ready.ca.check_revoked(cert)
    assert ready.request(ready.pub).status_code == 403

    # another device's certificate is unaffected
    _, other_pub = ready.device_key(tmp_path, "other")
    other = ready.request(other_pub, device_id="other").get_json()
    ready.decide(other["request_id"])
    other_cert = ready.poll(other["request_id"], other["secret"]).get_json()["certificates"]["terminal"]
    assert not ready.ca.check_revoked(other_cert)


def test_revoke_stops_a_pending_approval(ready):
    req = new_request(ready)
    ready.store.revoke("cardputer1", "lost")
    assert ready.decide(req["request_id"]).status_code == 409
    assert ready.poll(req["request_id"], req["secret"]).get_json()["state"] == "revoked"


def test_krl_served_to_servers(ready):
    resp = ready.client.get("/v1/krl")
    assert resp.status_code == 200 and resp.data.startswith(b"SSHKRL\n\0")
    pub = ready.client.get("/v1/ca/terminal.pub").get_data(as_text=True)
    assert pub.startswith("ssh-ed25519 ") and "lablink-terminal-ca" in pub
    assert ready.client.get("/v1/ca/root.pub").status_code == 404


def test_ca_keys_are_private(ready):
    for profile in ("terminal", "wake"):
        assert (ready.ca.key_path(profile).stat().st_mode & 0o777) == 0o600
    assert (ready.config.ca_dir.stat().st_mode & 0o777) == 0o700


# -- rate limits -------------------------------------------------------------
def test_ten_requests_per_device_per_hour(ready):
    for _ in range(10):
        assert ready.request(ready.pub).status_code == 201
        ready.clock.advance(1)
    assert ready.request(ready.pub).status_code == 429
    assert ready.request(ready.pub, device_id="second", ip="192.0.2.78").status_code == 201
    # someone else using this device's name can't lock the real one out, and vice versa
    assert ready.request(ready.pub, ip="192.0.2.77").status_code == 201
    ready.clock.advance(3600)
    assert ready.request(ready.pub).status_code == 201


def test_rate_limit_per_source_address(ready):
    ready.config.device_rate_limit = 100
    ready.config.max_pending = ready.config.max_pending_source = 100
    for i in range(30):
        assert ready.request(ready.pub, device_id=f"d{i}").status_code == 201
    assert ready.request(ready.pub, device_id="fresh").status_code == 429
    assert ready.request(ready.pub, device_id="fresh", ip="192.0.2.99").status_code == 201


def test_pending_cap(ready):
    ready.config.max_pending = 3
    for i in range(3):
        assert ready.request(ready.pub, device_id=f"d{i}", ip=f"192.0.2.{i}").status_code == 201
    assert ready.request(ready.pub, device_id="d9", ip="192.0.2.9").status_code == 429


def test_forwarded_for_only_trusted_from_the_proxy(ready):
    via_proxy = ready.client.post("/v1/requests", json={
        "device_id": "a", "public_key": ready.pub, "profiles": ["wake"]},
        headers={"X-Forwarded-For": "198.51.100.7"}, environ_base={"REMOTE_ADDR": "127.0.0.1"})
    direct = ready.client.post("/v1/requests", json={
        "device_id": "b", "public_key": ready.pub, "profiles": ["wake"]},
        headers={"X-Forwarded-For": "198.51.100.7"}, environ_base={"REMOTE_ADDR": "192.0.2.8"})
    assert ready.store.request(via_proxy.get_json()["request_id"])["source_ip"] == "198.51.100.7"
    assert ready.store.request(direct.get_json()["request_id"])["source_ip"] == "192.0.2.8"


# -- PRF test endpoint ---------------------------------------------------------
def test_prf_report_needs_a_real_assertion_and_never_takes_the_secret(ready):
    options = ready.client.post("/v1/prf-test/options").get_json()
    cred = ready.passkey.get(options)
    resp = ready.client.post("/v1/prf-test", json={"credential": cred, "prf_present": True, "prf_length": 32})
    assert resp.get_json() == {"works": True, "present": True, "length": 32}
    assert "PRF test on Android: WORKS" in ready.audit.sent[-1]
    # the same assertion cannot be replayed
    assert ready.client.post("/v1/prf-test", json={"credential": cred, "prf_present": True,
                                                    "prf_length": 32}).status_code == 409


def test_security_headers(ready):
    resp = ready.client.get("/")
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["Cache-Control"] == "no-store"


# -- security review, 2026-12-18 ------------------------------------------------
def test_pending_cap_per_source(ready):
    for i in range(10):
        assert ready.request(ready.pub, device_id=f"d{i}").status_code == 201
    assert ready.request(ready.pub, device_id="d9").status_code == 429
    assert ready.request(ready.pub, device_id="d9", ip="192.0.2.9").status_code == 201


@pytest.mark.parametrize("field", ["device_id", "device_name"])
def test_trailing_newline_is_refused(ready, field):
    data = {"device_id": "cardputer1", "device_name": "LabLink", "public_key": ready.pub,
            "profiles": ["terminal"], field: "cardputer1\n"}
    assert ready.client.post("/v1/requests", json=data).status_code == 400


def test_an_odd_old_device_id_is_revoked_and_does_not_break_the_krl(ready, tmp_path):
    """A row saved before the newline fix must still revoke, along with everything after it."""
    certs = []
    for device_id in ("cardputer1\n", "normal"):
        serial, key_id = ready.store.next_serial("r", device_id, "terminal", ready.clock() + 3600)
        certs.append(ready.ca.sign("terminal", ready.pub, key_id, serial, 1))
        ready.store.revoke(device_id, "lost")
    ready.ca.build_krl(ready.store.revoked_certs())
    assert all(ready.ca.check_revoked(cert) for cert in certs)


def test_decide_refuses_a_swapped_key_or_words(ready):
    req = new_request(ready)
    row = ready.store.request(req["request_id"])
    rid = req["request_id"]
    assert not ready.store.decide(rid, "approved", "x", 1, "ssh-ed25519 other", row["words"])
    assert not ready.store.decide(rid, "approved", "x", 1, row["public_key"], "other words")
    assert ready.store.decide(rid, "approved", "x", 1, row["public_key"], row["words"])


def test_concurrent_reads_never_mix_rows(ready):
    import threading
    ids = [ready.store.create_request(f"d{i}", f"n{i}", f"key{i}", f"words{i}", ["terminal"],
                                      f"192.0.2.{i}", 300)[0] for i in range(4)]
    bad = []

    def reader(i):
        for _ in range(3000):
            try:
                row = ready.store.request(ids[i])
                if (row["id"], row["public_key"], row["words"]) != (ids[i], f"key{i}", f"words{i}"):
                    bad.append(i)
            except Exception as exc:  # noqa: BLE001
                bad.append(repr(exc))

    threads = [threading.Thread(target=reader, args=(i,)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not bad, (len(bad), bad[:3])


def test_failed_begin_releases_the_lock(ready):
    import sqlite3
    import threading
    other = sqlite3.connect(str(ready.config.db_path), isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    ready.store.db.execute("PRAGMA busy_timeout=50")
    with pytest.raises(sqlite3.OperationalError):
        ready.store.create_setup_token(60)
    other.execute("ROLLBACK")
    thread = threading.Thread(target=ready.store.create_setup_token, args=(60,), daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive()


def test_audit_log_rotates(tmp_path, monkeypatch):
    from gate import audit as module
    monkeypatch.setattr(module, "MAX_BYTES", 200)
    log = module.Audit(tmp_path / "audit.jsonl")
    for n in range(60):
        log.event("x", n=n)
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["audit.jsonl"] + [f"audit.jsonl.{n}" for n in range(1, 6)]
    assert '"n": 59' in (tmp_path / "audit.jsonl").read_text()


def test_wal_checkpoint_truncates(tmp_path):
    from gate.store import Store
    store = Store(tmp_path / "gate.db")
    for _ in range(200):
        store.create_setup_token(600)
    wal = tmp_path / "gate.db-wal"
    assert wal.exists() and wal.stat().st_size > 0
    store.checkpoint_wal()
    assert wal.stat().st_size == 0


def test_wal_checkpoint_loop_checkpoints_then_stops(tmp_path):
    from gate import store as module
    store = module.Store(tmp_path / "gate.db")
    calls = []
    store.checkpoint_wal = lambda: calls.append(1)

    class Stop:
        def __init__(self):
            self.n = 0

        def wait(self, interval):
            assert interval == module.WAL_CHECKPOINT_INTERVAL
            self.n += 1
            return self.n > 1

    store._wal_checkpoint_loop(Stop())
    assert calls == [1]
