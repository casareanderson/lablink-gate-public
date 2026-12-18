"""SSH certificate authority: one Ed25519 CA per profile, signing via ssh-keygen."""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_ssh_public_key

from .config import ALLOWED_HOURS, PROFILES, Config

KEY_ID = re.compile(r"[A-Za-z0-9_:.-]+")
PRINCIPALS = {"terminal": "lablink-terminal", "wake": "lablink-wake"}


def canonical_ed25519(line: str) -> str:
    """Return 'ssh-ed25519 <base64>' or raise ValueError. Comments are dropped."""
    parts = line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValueError("public key must be an ssh-ed25519 OpenSSH line")
    try:
        key = load_ssh_public_key(f"{parts[0]} {parts[1]}".encode())
    except Exception as exc:  # noqa: BLE001 - any parse failure is a bad key
        raise ValueError("public key does not parse") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be Ed25519")
    return f"{parts[0]} {parts[1]}"


def _run(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


class CA:
    def __init__(self, config: Config):
        self.config = config
        self.dir = config.ca_dir

    def key_path(self, profile: str) -> Path:
        assert profile in PROFILES
        return self.dir / f"{profile}_ca"

    def public_key(self, profile: str) -> str:
        return self.key_path(profile).with_suffix(".pub").read_text().strip()

    def init(self) -> list[str]:
        """Create any missing CA key. Returns the profiles created."""
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        created = []
        for profile in PROFILES:
            key = self.key_path(profile)
            if key.exists():
                continue
            _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                  f"lablink-{profile}-ca", "-f", str(key)])
            created.append(profile)
        for profile in PROFILES:
            os.chmod(self.key_path(profile), 0o600)
        return created

    def options(self, profile: str) -> list[str]:
        opts = ["-O", "clear"]
        if profile == "terminal":
            # pty for the shell; port forwarding only so a helper account can
            # offer the jump route (each server narrows it in its principals file).
            opts += ["-O", "permit-pty", "-O", "permit-port-forwarding"]
        else:
            opts += ["-O", f"force-command={self.config.wake_command}"]
        opts += ["-O", "source-address=" + ",".join(self.config.source_addresses)]
        return opts

    def sign(self, profile: str, public_key: str, key_id: str, serial: int, hours: int) -> str:
        if hours not in ALLOWED_HOURS:
            raise ValueError("validity must be 1, 8 or 24 hours")
        pub = canonical_ed25519(public_key)
        with tempfile.TemporaryDirectory(prefix="gate-sign-") as tmp:
            path = Path(tmp) / "device.pub"
            path.write_text(pub + " lablink-device\n")
            _run(["ssh-keygen", "-q", "-s", str(self.key_path(profile)), "-I", key_id,
                  "-n", PRINCIPALS[profile], "-V", f"-5m:+{hours}h", "-z", str(serial),
                  *self.options(profile), str(path)])
            return (Path(tmp) / "device-cert.pub").read_text().strip()

    def build_krl(self, revoked_certs) -> None:
        """Rewrite the KRL from scratch: every certificate of every revoked device."""
        by_profile: dict[str, set[str]] = {p: set() for p in PROFILES}
        for row in revoked_certs:
            # The serial always works. The key ID is added only when it is plain text,
            # so one odd row can never stop the whole list from being built.
            by_profile[row["profile"]].add(f"serial: {int(row['serial'])}\n")
            if KEY_ID.fullmatch(row["key_id"]):
                by_profile[row["profile"]].add(f"id: {row['key_id']}\n")
        target = self.config.krl_path
        with tempfile.TemporaryDirectory(prefix="gate-krl-", dir=str(target.parent)) as tmp:
            out = Path(tmp) / "new.krl"
            first = True
            for profile in PROFILES:
                spec = Path(tmp) / f"{profile}.spec"
                spec.write_text("".join(sorted(by_profile[profile])))
                _run(["ssh-keygen", "-q", "-k", *([] if first else ["-u"]), "-f", str(out),
                      "-s", str(self.key_path(profile)) + ".pub", str(spec)])
                first = False
            os.chmod(out, 0o644)
            os.replace(out, target)

    def check_revoked(self, cert_line: str) -> bool:
        with tempfile.TemporaryDirectory(prefix="gate-q-") as tmp:
            path = Path(tmp) / "c-cert.pub"
            path.write_text(cert_line + "\n")
            result = subprocess.run(["ssh-keygen", "-Q", "-f", str(self.config.krl_path), str(path)],
                                    capture_output=True, text=True)
            return result.returncode != 0
