"""Command line: init, serve, ca-test, setup-token, revoke, list, krl, passkeys."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from .audit import Audit
from .ca import CA, SigningError
from .config import Config
from .store import Store


def _ts(value) -> str:
    return "-" if value is None else datetime.fromtimestamp(value, timezone.utc).strftime("%m-%d %H:%M")


def _context():
    config = Config.from_env()
    config.data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(config.data_dir, 0o700)
    store = Store(config.db_path)
    audit = Audit(config.audit_path, config.discord_webhook_file)
    return config, store, audit, CA(config)


def cmd_init(args) -> int:
    config, store, audit, ca = _context()
    created = ca.init()
    if not config.krl_path.exists():
        ca.build_krl(store.revoked_certs())
    for profile in ("terminal", "wake"):
        print(f"{profile} CA: {ca.public_key(profile)}")
    if created:
        audit.event("ca_created", profiles=created)
        print("Created:", ", ".join(created), "- back up", config.ca_dir, "offline now.")
    return 0


def cmd_ca_test(args) -> int:
    """Sign a throwaway key once per CA. Run by hand: a wrong PIN uses up a try on the token."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    _, _, _, ca = _context()
    ca.init()
    public = Ed25519PrivateKey.generate().public_key().public_bytes(
        Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    for profile in ("terminal", "wake"):
        try:
            ca.sign(profile, public, "lablink:ca-test", 0, 1)
        except SigningError as exc:
            print(exc, file=sys.stderr)   # stop here: do not spend a second PIN try
            return 1
        print(f"{profile} CA: signing works")
    return 0


def cmd_setup_token(args) -> int:
    config, store, audit, _ = _context()
    token = store.create_setup_token(config.setup_token_ttl)
    audit.event("setup_token", "LabLink Gate: a passkey setup token was created on the console")
    print(f"One-time setup token (valid {config.setup_token_ttl // 60} min):\n  {token}")
    print(f"Open {config.origin}/setup on the LAN and enter it.")
    return 0


def cmd_serve(args) -> int:
    from waitress import serve

    from .app import create_app
    config, store, audit, ca = _context()
    ca.init()
    if not config.krl_path.exists():
        ca.build_krl(store.revoked_certs())
    if not store.credentials():
        token = store.create_setup_token(config.setup_token_ttl)
        print(f"No passkey registered. One-time setup token: {token}  ({config.origin}/setup)",
              flush=True)
    app = create_app(config, store, audit, ca)
    # waitress drops X-Forwarded-For by default (clear_untrusted_proxy_headers), which made
    # every request look like it came from the proxy. Keep it: the app trusts it only when
    # the connection comes from GATE_TRUSTED_PROXIES (app.client_ip), and Caddy replaces any
    # client-sent value with the real peer address.
    serve(app, host=args.host, port=args.port, threads=4, ident="lablink-gate",
          clear_untrusted_proxy_headers=False)
    return 0


def cmd_revoke(args) -> int:
    config, store, audit, ca = _context()
    store.revoke(args.device_id, args.reason)
    ca.build_krl(store.revoked_certs())
    certs = store.certs_for_device(args.device_id)
    audit.event("revoked", f"LabLink device revoked: {args.device_id} "
                f"({len(certs)} certificate(s) in the KRL)",
                device_id=args.device_id, reason=args.reason, certificates=len(certs))
    print(f"Revoked {args.device_id}: no new certificates; {len(certs)} issued certificate(s) "
          f"added to {config.krl_path}. Servers pick it up on their next KRL pull.")
    return 0


def cmd_list(args) -> int:
    _, store, _, _ = _context()
    print("Passkeys:")
    for row in store.credentials():
        prf = {None: "unknown", 0: "no", 1: "yes"}[row["prf_enabled"]]
        print(f"  {row['name']:<16} prf={prf:<7} added {_ts(row['created'])}  id={row['id'][:12]}...")
    print("Revoked devices:")
    for row in store.revoked_devices():
        print(f"  {row['device_id']}  {_ts(row['revoked'])}  {row['reason'] or ''}")
    print("Recent requests:")
    for row in store.recent_requests(args.limit):
        print(f"  {_ts(row['created'])} {row['device_id']:<12} {row['state']:<9} "
              f"{','.join(json.loads(row['profiles'])):<14} {row['hours'] or '-':>3}h "
              f"by {row['decided_by'] or '-'}")
    return 0


def cmd_krl(args) -> int:
    config, store, _, ca = _context()
    ca.build_krl(store.revoked_certs())
    print(f"Rebuilt {config.krl_path}")
    return 0


def cmd_passkey_remove(args) -> int:
    _, store, audit, _ = _context()
    matches = [r for r in store.credentials() if r["id"].startswith(args.id_prefix)]
    if len(matches) != 1:
        print(f"{len(matches)} passkeys match; give a longer prefix", file=sys.stderr)
        return 1
    store.remove_credential(matches[0]["id"])
    audit.event("passkey_removed", f"LabLink Gate: passkey removed ({matches[0]['name']})",
                name=matches[0]["name"])
    print(f"Removed passkey {matches[0]['name']}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="gate", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create the CA keys and an empty KRL").set_defaults(fn=cmd_init)
    sub.add_parser("ca-test", help="check that both CA keys can sign").set_defaults(fn=cmd_ca_test)
    p = sub.add_parser("serve", help="run the web service")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(fn=cmd_serve)
    sub.add_parser("setup-token", help="print a one-time passkey setup token") \
        .set_defaults(fn=cmd_setup_token)
    p = sub.add_parser("revoke", help="revoke a device and all its certificates")
    p.add_argument("device_id")
    p.add_argument("--reason", default="")
    p.set_defaults(fn=cmd_revoke)
    p = sub.add_parser("list", help="passkeys, revoked devices, recent requests")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(fn=cmd_list)
    sub.add_parser("krl", help="rebuild the KRL").set_defaults(fn=cmd_krl)
    p = sub.add_parser("passkey-remove", help="remove a registered passkey")
    p.add_argument("id_prefix")
    p.set_defaults(fn=cmd_passkey_remove)
    args = parser.parse_args(argv)
    return args.fn(args)
