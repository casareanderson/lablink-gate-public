"""SSH certificate authority: one CA per profile, signing via ssh-keygen.

By default the CA keys are Ed25519 files. With GATE_CA_PKCS11_MODULE set they stay
on a PKCS#11 token (an HSM or a YubiKey) and only their public keys are on disk.
"""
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


class SigningError(RuntimeError):
    """The CA could not sign (for example, the hardware key is unplugged)."""


HSM_KEY_TYPES = ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384")
ASKPASS = Path(__file__).with_name("askpass.sh")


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
        if self.config.ca_pkcs11_module:
            self._check_hsm_files()
            return []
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

    def _check_hsm_files(self) -> None:
        """HSM mode never creates keys and never touches the token here: a restart
        loop with a wrong PIN would otherwise use up the token's PIN tries."""
        for profile in PROFILES:
            key, pub = self.key_path(profile), self.key_path(profile).with_suffix(".pub")
            if key.exists():
                raise ValueError(f"{key} is a private key file; move it off this machine "
                                 "before using a hardware CA (docs/HSM.md)")
            if not pub.exists():
                raise ValueError(f"{pub} is missing; export it from the hardware key (docs/HSM.md)")
            if pub.read_text().split(" ", 1)[0] not in HSM_KEY_TYPES:
                raise ValueError(f"{pub} must be one of: {', '.join(HSM_KEY_TYPES)}")

    def _sign_command(self, profile: str) -> tuple[list[str], dict]:
        key = str(self.key_path(profile))
        if not self.config.ca_pkcs11_module:
            return ["ssh-keygen", "-q", "-s", key], {}
        # ssh-keygen asks askpass.sh for the PIN, so it is never an argument or a
        # value in the environment. No terminal input, and a stuck token times out.
        env = {**os.environ, "SSH_ASKPASS": str(ASKPASS), "SSH_ASKPASS_REQUIRE": "force",
               "GATE_CA_PIN_FILE": str(self.config.ca_pkcs11_pin_file)}
        return (["ssh-keygen", "-q", "-s", key + ".pub", "-D", self.config.ca_pkcs11_module],
                {"env": env, "stdin": subprocess.DEVNULL, "timeout": 20})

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
            command, extra = self._sign_command(profile)
            try:
                _run([*command, "-I", key_id,
                      "-n", PRINCIPALS[profile], "-V", f"-5m:+{hours}h", "-z", str(serial),
                      *self.options(profile), str(path)], **extra)
                return (Path(tmp) / "device-cert.pub").read_text().strip()
            except (subprocess.SubprocessError, OSError) as exc:
                detail = (getattr(exc, "stderr", None) or str(exc)).strip()[-300:]
                raise SigningError(f"the {profile} CA could not sign: {detail}") from exc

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
