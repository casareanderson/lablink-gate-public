"""Gate behind an SSO proxy: browser routes need Remote-User; machine routes don't."""
import pytest

SSO = {"Remote-User": "owner"}


@pytest.fixture
def sso(ready):
    ready.config.require_remote_user = True
    return ready


@pytest.mark.parametrize("path", ["/", "/setup", "/prf-test", "/approve/abc", "/static/gate.js"])
def test_browser_pages_need_the_sso_header(sso, path):
    assert sso.client.get(path).status_code == 401
    assert sso.client.get(path, headers=SSO).status_code in (200, 404)


@pytest.mark.parametrize("path", ["/v1/approve/x/options", "/v1/approve/x", "/v1/register/options",
                                  "/v1/register", "/v1/prf-test/options", "/v1/prf-test"])
def test_browser_actions_need_the_sso_header(sso, path):
    assert sso.client.post(path, json={}).status_code == 401


def test_machine_routes_stay_open(sso):
    req = sso.request(sso.pub)
    assert req.status_code == 201
    body = req.get_json()
    assert sso.poll(body["request_id"], body["secret"]).status_code == 200
    assert sso.client.get("/v1/krl").status_code == 200
    assert sso.client.get("/v1/ca/wake.pub").status_code == 200
    assert sso.client.get("/healthz").status_code == 200


def test_prefix_lookalikes_are_not_machine_routes(sso):
    assert sso.client.get("/v1/requestsX").status_code == 401
    assert sso.client.get("/v1/krl-extra").status_code == 401


def test_header_only_trusted_from_the_proxy(sso):
    resp = sso.client.get("/", headers=SSO, environ_base={"REMOTE_ADDR": "192.0.2.8"})
    assert resp.status_code == 401


def test_approval_records_the_sso_user(sso):
    req = sso.request(sso.pub).get_json()
    rid = req["request_id"]
    options = sso.client.post(f"/v1/approve/{rid}/options", headers=SSO).get_json()
    resp = sso.client.post(f"/v1/approve/{rid}", headers=SSO, json={
        "decision": "approve", "hours": 1, "words": req["words"],
        "credential": sso.passkey.get(options)})
    assert resp.status_code == 200
    assert "approved from Android as owner" in sso.audit.sent[-1]
    assert '"sso_user": "owner"' in sso.config.audit_path.read_text()


def test_sso_alone_cannot_approve(sso):
    """Authelia is a second lock, not a replacement: the passkey is still required."""
    req = sso.request(sso.pub).get_json()
    rid = req["request_id"]
    sso.client.post(f"/v1/approve/{rid}/options", headers=SSO)
    resp = sso.client.post(f"/v1/approve/{rid}", headers=SSO, json={
        "decision": "approve", "hours": 1, "words": req["words"], "credential": {"id": "x"}})
    assert resp.status_code == 403
