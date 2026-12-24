"""End to end with real OpenSSH: gate-issued certificates against a throwaway sshd.

Opt-in (needs root to run sshd): GATE_E2E=1 python -m pytest tests/test_sshd_e2e.py
The sshd listens on 127.0.0.1 only, uses a temporary host key and config, and is
stopped after each test. It changes nothing on the machine running it.
"""
import os
import shutil
import socket
import subprocess
import time

import pytest

from tests.conftest import Gate

pytestmark = pytest.mark.skipif(
    os.environ.get("GATE_E2E") != "1" or os.geteuid() != 0 or not shutil.which("sshd"),
    reason="set GATE_E2E=1 and run as root with OpenSSH installed")

SSHD = shutil.which("sshd") or "/usr/sbin/sshd"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def sshd_gate(tmp_path):
    def start(source_addresses, prepare=None):
        data = tmp_path / f"data-{len(started)}"
        gate = Gate(data, source_addresses=source_addresses, wake_command="/bin/echo WOKE",
                    **(prepare(data) if prepare else {}))
        gate.register()
        srv = tmp_path / f"sshd-{len(started)}"
        srv.mkdir()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(srv / "hostkey")], check=True)
        (srv / "ca.pub").write_text(gate.ca.public_key("terminal") + "\n" + gate.ca.public_key("wake") + "\n")
        (srv / "principals").mkdir()
        # what the server-side draft puts in AuthorizedPrincipalsFile (both on one user here)
        (srv / "principals" / "root").write_text("restrict,pty lablink-terminal\nrestrict lablink-wake\n")
        port = free_port()
        conf = srv / "sshd_config"
        conf.write_text("\n".join([
            f"Port {port}", "ListenAddress 127.0.0.1", f"HostKey {srv / 'hostkey'}", "PidFile none",
            "UsePAM no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PubkeyAuthentication yes", "AuthorizedKeysFile none", "StrictModes no",
            "PermitRootLogin prohibit-password",
            f"TrustedUserCAKeys {srv / 'ca.pub'}",
            f"AuthorizedPrincipalsFile {srv / 'principals'}/%u",
            f"RevokedKeys {gate.config.krl_path}", "LogLevel VERBOSE", ""]))
        subprocess.run([SSHD, "-t", "-f", str(conf)], check=True)
        proc = subprocess.Popen([SSHD, "-D", "-e", "-f", str(conf)], stderr=subprocess.PIPE, text=True)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        started.append(proc)
        gate.port = port
        gate.key_path, gate.pub = gate.device_key(tmp_path, f"device-{len(started)}")
        return gate

    started = []
    yield start
    for proc in started:
        proc.terminate()
        proc.wait(timeout=5)


def issue(gate, profiles, tmp_path):
    req = gate.request(gate.pub, profiles=profiles).get_json()
    assert gate.decide(req["request_id"], hours=1).status_code == 200
    certs = gate.poll(req["request_id"], req["secret"]).get_json()["certificates"]
    return certs


def ssh(gate, cert, command="echo TERMINAL-OK", tmp_path=None):
    cert_file = gate.key_path.parent / (gate.key_path.name + "-cert.pub")
    if cert is None:
        cert_file.unlink(missing_ok=True)
    else:
        cert_file.write_text(cert + "\n")
    args = ["ssh", "-F", "/dev/null", "-p", str(gate.port), "-i", str(gate.key_path),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
    if cert is not None:
        args += ["-o", f"CertificateFile={cert_file}"]
    return subprocess.run(args + ["root@127.0.0.1", command], capture_output=True, text=True, timeout=20)


def test_terminal_certificate_logs_in(sshd_gate, tmp_path):
    gate = sshd_gate(["127.0.0.1/32"])
    certs = issue(gate, ["terminal"], tmp_path)
    result = ssh(gate, certs["terminal"])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "TERMINAL-OK"


def test_wake_certificate_runs_only_the_forced_command(sshd_gate, tmp_path):
    gate = sshd_gate(["127.0.0.1/32"])
    certs = issue(gate, ["wake"], tmp_path)
    result = ssh(gate, certs["wake"], command="id; echo SHOULD-NOT-RUN")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "WOKE"


def test_plain_key_without_certificate_is_refused(sshd_gate, tmp_path):
    gate = sshd_gate(["127.0.0.1/32"])
    result = ssh(gate, None)
    assert result.returncode == 255


def test_source_address_outside_the_allowed_networks_is_refused(sshd_gate, tmp_path):
    gate = sshd_gate(["192.0.2.0/24"])
    certs = issue(gate, ["terminal"], tmp_path)
    assert ssh(gate, certs["terminal"]).returncode == 255


def test_revoked_certificate_is_refused(sshd_gate, tmp_path):
    gate = sshd_gate(["127.0.0.1/32"])
    certs = issue(gate, ["terminal"], tmp_path)
    assert ssh(gate, certs["terminal"]).returncode == 0
    gate.store.revoke("cardputer1", "lost")
    gate.ca.build_krl(gate.store.revoked_certs())
    result = ssh(gate, certs["terminal"])
    assert result.returncode == 255
