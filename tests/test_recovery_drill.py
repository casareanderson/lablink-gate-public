"""Disaster drill: the gate's disk dies. New CA, swap the servers' trust, re-enrol the passkey.

Real OpenSSH, like test_sshd_e2e.py: a throwaway sshd on 127.0.0.1 with its own temporary
config. The server side mirrors a real install: its own copies of the CA public keys and
the KRL (the gate's files are gone when its disk dies).

Opt-in (needs root to run sshd): GATE_E2E=1 python -m pytest tests/test_recovery_drill.py
"""
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.conftest import ORIGIN, RP_ID, Gate
from tests.test_sshd_e2e import SSHD, free_port, issue, ssh

pytestmark = pytest.mark.skipif(
    os.environ.get("GATE_E2E") != "1" or os.geteuid() != 0 or not shutil.which("sshd"),
    reason="set GATE_E2E=1 and run as root with OpenSSH installed")

ROOT = Path(__file__).resolve().parents[1]


def gate_cli(data_dir: Path, *args) -> str:
    env = {**os.environ, "GATE_DATA": str(data_dir), "GATE_RP_ID": RP_ID, "GATE_ORIGIN": ORIGIN,
           "GATE_SOURCE_ADDRESSES": "127.0.0.1/32", "GATE_WAKE_COMMAND": "/bin/echo WOKE"}
    env.pop("GATE_DISCORD_WEBHOOK_FILE", None)
    out = subprocess.run([sys.executable, "-m", "gate", *args], cwd=ROOT, env=env,
                         capture_output=True, text=True, check=True)
    return out.stdout


def trust(srv: Path, gate: Gate) -> None:
    """What the owner does on each server: install the CA public keys and the KRL."""
    (srv / "ca.pub").write_text(gate.ca.public_key("terminal") + "\n" + gate.ca.public_key("wake") + "\n")
    shutil.copyfile(gate.config.krl_path, srv / "lablink.krl")


def start_sshd(srv: Path):
    port = free_port()
    (srv / "principals").mkdir(exist_ok=True)
    (srv / "principals" / "root").write_text("restrict,pty lablink-terminal\nrestrict lablink-wake\n")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(srv / "hostkey")], check=True)
    conf = srv / "sshd_config"
    conf.write_text("\n".join([
        f"Port {port}", "ListenAddress 127.0.0.1", f"HostKey {srv / 'hostkey'}", "PidFile none",
        "UsePAM no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
        "PubkeyAuthentication yes", "AuthorizedKeysFile none", "StrictModes no",
        "PermitRootLogin prohibit-password",
        f"TrustedUserCAKeys {srv / 'ca.pub'}",
        f"AuthorizedPrincipalsFile {srv / 'principals'}/%u",
        f"RevokedKeys {srv / 'lablink.krl'}", "LogLevel VERBOSE", ""]))
    subprocess.run([SSHD, "-t", "-f", str(conf)], check=True)
    proc = subprocess.Popen([SSHD, "-D", "-e", "-f", str(conf)], stderr=subprocess.DEVNULL)
    import socket
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    return proc, port


def test_gate_disk_dies_and_is_rebuilt(tmp_path):
    srv = tmp_path / "server"
    srv.mkdir()

    # 1. The working setup: old gate, server trusts its CA, a pass works.
    old = Gate(tmp_path / "gate-data-old", source_addresses=["127.0.0.1/32"],
               wake_command="/bin/echo WOKE")
    old.register()
    old.key_path, old.pub = old.device_key(tmp_path, "device")
    trust(srv, old)
    proc, port = start_sshd(srv)
    try:
        old.port = port
        old_certs = issue(old, ["terminal", "wake"], tmp_path)
        assert ssh(old, old_certs["terminal"]).returncode == 0
        old_terminal_ca = old.ca.public_key("terminal")

        # 2. The disk dies: CA keys, database, KRL and passkeys are gone.
        shutil.rmtree(old.config.data_dir)

        # 3. New gate on a fresh disk, with the real commands.
        new_dir = tmp_path / "gate-data-new"
        printed = gate_cli(new_dir, "init")
        assert "terminal CA: ssh-ed25519" in printed and "Created: terminal, wake" in printed
        assert (new_dir / "ca" / "terminal_ca").exists() and (new_dir / "lablink.krl").exists()
        assert "One-time setup token" in gate_cli(new_dir, "setup-token")
        assert "Created" not in gate_cli(new_dir, "init")          # init never replaces a CA
        new = Gate(new_dir, source_addresses=["127.0.0.1/32"], wake_command="/bin/echo WOKE")
        assert new.ca.public_key("terminal") != old_terminal_ca
        new.register()                                             # 4. re-enrol the passkey
        new.key_path, new.pub, new.port = old.key_path, old.pub, port
        new_certs = issue(new, ["terminal", "wake"], tmp_path)

        # Before the servers are told: the OLD CA still works, the new one doesn't.
        assert ssh(new, old_certs["terminal"]).returncode == 0
        assert ssh(new, new_certs["terminal"]).returncode == 255

        # 5. Swap the servers' trust to the new CA and its (empty) KRL; reload sshd.
        trust(srv, new)
        proc.send_signal(signal.SIGHUP)
        time.sleep(1.0)

        assert ssh(new, old_certs["terminal"]).returncode == 255   # old CA is now useless
        assert ssh(new, new_certs["terminal"]).returncode == 0
        woke = ssh(new, new_certs["wake"], command="id")
        assert woke.returncode == 0 and woke.stdout.strip() == "WOKE"

        # 6. Revocation works with the new CA.
        new.store.revoke("cardputer1", "drill")
        new.ca.build_krl(new.store.revoked_certs())
        shutil.copyfile(new.config.krl_path, srv / "lablink.krl")
        assert ssh(new, new_certs["terminal"]).returncode == 255
    finally:
        proc.terminate()
        proc.wait(timeout=5)
