import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gate.app import create_app  # noqa: E402
from gate.audit import Audit  # noqa: E402
from gate.ca import CA  # noqa: E402
from gate.config import Config  # noqa: E402
from gate.store import Store  # noqa: E402
from tests.softauthn import SoftPasskey  # noqa: E402

RP_ID = "gate.example.net"
ORIGIN = "https://gate.example.net:8443"


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class Gate:
    """Test harness: the app, its parts, and helpers that act like the device and the phone."""

    def __init__(self, tmp_path: Path, source_addresses=None,
                 wake_command="/usr/local/bin/lablink-wake --manual", **config):
        self.clock = Clock()
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.config = Config(rp_id=RP_ID, origin=ORIGIN, data_dir=tmp_path,
                             source_addresses=source_addresses or ["192.0.2.0/24", "198.51.100.0/24"],
                             wake_command=wake_command,
                             trusted_proxies=["127.0.0.1"], **config)
        self.store = Store(self.config.db_path, clock=self.clock)
        self.audit = Audit(self.config.audit_path)
        self.ca = CA(self.config)
        self.ca.init()
        self.ca.build_krl([])
        self.app = create_app(self.config, self.store, self.audit, self.ca)
        self.client = self.app.test_client()
        self.passkey = None

    # phone side
    def register(self, name="Android", passkey=None, prf=True):
        passkey = passkey or SoftPasskey(RP_ID, ORIGIN)
        token = self.store.create_setup_token(600)
        options = self.client.post("/v1/register/options", json={"token": token}).get_json()
        resp = self.client.post("/v1/register", json={"token": token, "name": name,
                                                      "credential": passkey.create(options),
                                                      "prf_enabled": prf})
        assert resp.status_code == 201, resp.get_json()
        self.passkey = self.passkey or passkey
        return passkey

    def decide(self, request_id, decision="approve", hours=24, words=None, passkey=None):
        passkey = passkey or self.passkey
        options = self.client.post(f"/v1/approve/{request_id}/options")
        if options.status_code != 200:
            return options
        if words is None:
            words = self.store.request(request_id)["words"]
        return self.client.post(f"/v1/approve/{request_id}", json={
            "decision": decision, "hours": hours, "words": words,
            "credential": passkey.get(options.get_json())})

    # device side
    def device_key(self, tmp_path: Path, name="device"):
        key = tmp_path / name
        if not key.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "secret-comment",
                            "-f", str(key)], check=True)
        return key, key.with_suffix(".pub").read_text().strip()

    def request(self, public_key, device_id="cardputer1", profiles=("terminal", "wake"), ip="192.0.2.50"):
        return self.client.post("/v1/requests", json={
            "device_id": device_id, "device_name": "LabLink", "public_key": public_key,
            "profiles": list(profiles)}, environ_base={"REMOTE_ADDR": ip})

    def poll(self, request_id, secret):
        return self.client.get(f"/v1/requests/{request_id}",
                               headers={"Authorization": f"Bearer {secret}"})


@pytest.fixture
def gate(tmp_path):
    return Gate(tmp_path / "data")


@pytest.fixture
def ready(gate, tmp_path):
    """A gate with one registered passkey and a device key pair."""
    gate.register()
    gate.key_path, gate.pub = gate.device_key(tmp_path)
    return gate
