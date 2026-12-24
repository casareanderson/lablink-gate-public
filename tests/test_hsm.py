"""CA keys on a PKCS#11 token, tested with SoftHSM (skipped when it is not installed).

Needs: apt-get install softhsm2 opensc. The login test also needs root and GATE_E2E=1.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from gate.ca import SigningError
from gate.config import Config
from tests.conftest import Gate
from tests.test_sshd_e2e import issue, ssh, sshd_gate  # noqa: F401 - sshd_gate is a fixture

MODULE = next((str(p) for p in [*Path("/usr/lib").glob("**/softhsm/libsofthsm2.so")]), "")
needs_softhsm = pytest.mark.skipif(
    not (MODULE and shutil.which("softhsm2-util") and shutil.which("pkcs11-tool")),
    reason="install softhsm2 and opensc")
PIN = "482913"


@pytest.fixture
def token(tmp_path, monkeypatch):
    """A software token with both CA keys. Returns prepare(data_dir) -> Config settings."""
    store = tmp_path / "token"
    store.mkdir()
    (tmp_path / "softhsm.conf").write_text(f"directories.tokendir = {store}\n")
    monkeypatch.setenv("SOFTHSM2_CONF", str(tmp_path / "softhsm.conf"))
    quiet = {"check": True, "capture_output": True}
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", "lablink",
                    "--pin", PIN, "--so-pin", "12345678"], **quiet)
    for number in ("01", "02"):
        subprocess.run(["pkcs11-tool", "--module", MODULE, "--login", "--pin", PIN, "--keypairgen",
                        "--key-type", "EC:prime256v1", "--id", number, "--label", f"ca{number}"], **quiet)
    keys = subprocess.run(["ssh-keygen", "-D", MODULE], check=True, capture_output=True,
                          text=True).stdout.splitlines()
    assert len(keys) == 2
    pin_file = tmp_path / "pin"
    pin_file.write_text(PIN + "\n")

    def prepare(data_dir):
        ca = Path(data_dir) / "ca"
        ca.mkdir(parents=True)
        for profile, key in zip(("terminal", "wake"), keys):
            (ca / f"{profile}_ca.pub").write_text(key + "\n")
        return {"ca_pkcs11_module": MODULE, "ca_pkcs11_pin_file": pin_file}

    prepare.pin_file = pin_file
    return prepare


@needs_softhsm
def test_approval_signs_on_the_token_and_leaves_no_key_file(token, tmp_path):
    data = tmp_path / "data"
    gate = Gate(data, **token(data))
    gate.register()
    _, gate.pub = gate.device_key(tmp_path)
    certs = issue(gate, ["terminal", "wake"], tmp_path)
    for profile in ("terminal", "wake"):
        path = tmp_path / f"{profile}-cert.pub"
        path.write_text(certs[profile] + "\n")
        shown = subprocess.run(["ssh-keygen", "-L", "-f", str(path)], check=True,
                               capture_output=True, text=True).stdout
        assert "using ecdsa-sha2-nistp256" in shown
    assert sorted(p.name for p in (data / "ca").iterdir()) == ["terminal_ca.pub", "wake_ca.pub"]
    assert not gate.ca.check_revoked(certs["terminal"])
    gate.store.revoke("cardputer1", "lost")
    gate.ca.build_krl(gate.store.revoked_certs())
    assert gate.ca.check_revoked(certs["terminal"]) and gate.ca.check_revoked(certs["wake"])


@needs_softhsm
def test_a_token_that_cannot_sign_gives_a_clear_error_and_no_certificate(token, tmp_path):
    data = tmp_path / "data"
    gate = Gate(data, **token(data))
    gate.register()
    _, pub = gate.device_key(tmp_path)
    token.pin_file.write_text("000000\n")
    req = gate.request(pub, profiles=("terminal",)).get_json()
    resp = gate.decide(req["request_id"], hours=1)
    assert resp.status_code == 503
    assert "could not sign" in resp.get_data(as_text=True)
    assert "certificates" not in (gate.poll(req["request_id"], req["secret"]).get_json() or {})
    assert "sign_failed" in gate.config.audit_path.read_text()
    with pytest.raises(SigningError) as error:
        gate.ca.sign("terminal", pub, "x", 1, 1)
    assert "000000" not in str(error.value)


@needs_softhsm
def test_token_certificate_logs_in_and_is_refused_once_revoked(token, sshd_gate, tmp_path):  # noqa: F811
    if os.environ.get("GATE_E2E") != "1" or os.geteuid() != 0 or not shutil.which("sshd"):
        pytest.skip("set GATE_E2E=1 and run as root with OpenSSH installed")
    gate = sshd_gate(["127.0.0.1/32"], prepare=token)
    certs = issue(gate, ["terminal", "wake"], tmp_path)
    assert ssh(gate, certs["terminal"]).stdout.strip() == "TERMINAL-OK"
    assert ssh(gate, certs["wake"], command="id").stdout.strip() == "WOKE"
    gate.store.revoke("cardputer1", "lost")
    gate.ca.build_krl(gate.store.revoked_certs())
    assert ssh(gate, certs["terminal"]).returncode == 255


def hsm_config(tmp_path, **changes):
    values = {"rp_id": "gate.example.net", "origin": "https://gate.example.net:8443", "data_dir": tmp_path,
              "source_addresses": ["192.0.2.0/24"], "wake_command": "/bin/true",
              "ca_pkcs11_module": "/usr/lib/token.so", "ca_pkcs11_pin_file": tmp_path / "pin", **changes}
    return Config(**values)


def test_module_and_pin_file_must_be_set_together(tmp_path):
    with pytest.raises(ValueError, match="both"):
        hsm_config(tmp_path, ca_pkcs11_pin_file=None)
    with pytest.raises(ValueError, match="both"):
        hsm_config(tmp_path, ca_pkcs11_module="")


def test_start_refuses_missing_wrong_or_leftover_keys(tmp_path):
    from gate.ca import CA
    ca = CA(hsm_config(tmp_path))
    with pytest.raises(ValueError, match="missing"):
        ca.init()
    for profile in ("terminal", "wake"):
        (tmp_path / "ca" / f"{profile}_ca.pub").write_text("ssh-ed25519 AAAA\n")
    with pytest.raises(ValueError, match="must be one of"):
        ca.init()
    (tmp_path / "ca" / "terminal_ca").write_text("private")
    with pytest.raises(ValueError, match="move it off"):
        ca.init()
    assert (tmp_path / "ca" / "terminal_ca").read_text() == "private"   # never deleted
