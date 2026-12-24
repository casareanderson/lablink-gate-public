"""Gate settings, read from environment variables (see deploy/gate.env.example)."""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

PROFILES = ("terminal", "wake")
ALLOWED_HOURS = (1, 8, 24)


def _list(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass
class Config:
    rp_id: str
    origin: str
    data_dir: Path
    source_addresses: list[str]
    wake_command: str
    rp_name: str = "LabLink Gate"
    discord_webhook_file: Path | None = None
    trusted_proxies: list[str] = field(default_factory=list)
    request_ttl: int = 300            # unapproved requests expire after 5 minutes
    delivery_window: int = 600        # the device may fetch its certificates for 10 minutes
    device_rate_limit: int = 10       # requests per device and source IP per hour
    source_rate_limit: int = 30       # requests per source IP per hour
    max_pending: int = 100            # pending requests across all devices
    max_pending_source: int = 10      # pending requests from one source IP (a device may ask 10 times an hour)
    setup_token_ttl: int = 1800
    require_remote_user: bool = False  # browser routes need the SSO proxy's Remote-User header
    # Plan 2 approvals: fresh SSO login (OIDC) with a passkey, per approval
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret_file: Path | None = None
    oidc_users: list[str] = field(default_factory=list)
    oidc_required_amr: list[str] = field(default_factory=lambda: ["hwk", "swk"])  # Authelia: WebAuthn
    oidc_max_auth_age: int = 60
    # Optional: CA keys on a PKCS#11 token (docs/HSM.md) instead of files
    ca_pkcs11_module: str = ""
    ca_pkcs11_pin_file: Path | None = None

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        if not self.rp_id or not self.origin.startswith("https://"):
            raise ValueError("GATE_RP_ID and an https:// GATE_ORIGIN are required")
        if not self.source_addresses:
            raise ValueError("GATE_SOURCE_ADDRESSES must list at least one network")
        for net in self.source_addresses:
            ipaddress.ip_network(net, strict=False)  # raises on a typo
        if self.oidc_issuer and (not self.oidc_client_id or not self.oidc_users):
            raise ValueError("GATE_OIDC_CLIENT_ID and GATE_OIDC_USERS are required with GATE_OIDC_ISSUER")
        if bool(self.ca_pkcs11_module) != bool(self.ca_pkcs11_pin_file):
            raise ValueError("set both GATE_CA_PKCS11_MODULE and GATE_CA_PKCS11_PIN_FILE, or neither")
        if self.ca_pkcs11_module and not self.ca_pkcs11_module.startswith("/"):
            raise ValueError("GATE_CA_PKCS11_MODULE must be an absolute path")
        if not self.wake_command.startswith("/"):
            raise ValueError("GATE_WAKE_COMMAND must be an absolute path")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "gate.db"

    @property
    def ca_dir(self) -> Path:
        return self.data_dir / "ca"

    @property
    def krl_path(self) -> Path:
        return self.data_dir / "lablink.krl"

    @property
    def audit_path(self) -> Path:
        return self.data_dir / "audit.jsonl"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Config":
        env = dict(os.environ if env is None else env)
        webhook = env.get("GATE_DISCORD_WEBHOOK_FILE")
        return cls(
            rp_id=env.get("GATE_RP_ID", ""),
            origin=env.get("GATE_ORIGIN", ""),
            data_dir=Path(env.get("GATE_DATA", "/data")),
            source_addresses=_list(env.get("GATE_SOURCE_ADDRESSES", "")),
            wake_command=env.get("GATE_WAKE_COMMAND", ""),
            rp_name=env.get("GATE_RP_NAME", "LabLink Gate"),
            discord_webhook_file=Path(webhook) if webhook else None,
            trusted_proxies=_list(env.get("GATE_TRUSTED_PROXIES", "")),
            require_remote_user=env.get("GATE_REQUIRE_REMOTE_USER", "").lower() in ("1", "true", "yes"),
            oidc_issuer=env.get("GATE_OIDC_ISSUER", ""),
            oidc_client_id=env.get("GATE_OIDC_CLIENT_ID", ""),
            oidc_client_secret_file=Path(env["GATE_OIDC_CLIENT_SECRET_FILE"])
            if env.get("GATE_OIDC_CLIENT_SECRET_FILE") else None,
            oidc_users=_list(env.get("GATE_OIDC_USERS", "")),
            oidc_required_amr=_list(env.get("GATE_OIDC_REQUIRED_AMR", "hwk,swk")),
            ca_pkcs11_module=env.get("GATE_CA_PKCS11_MODULE", ""),
            ca_pkcs11_pin_file=Path(env["GATE_CA_PKCS11_PIN_FILE"])
            if env.get("GATE_CA_PKCS11_PIN_FILE") else None,
        )
