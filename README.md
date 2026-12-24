# LabLink Gate

Passkey-approved, short-lived SSH certificates for the
[LabLink](https://github.com/casareanderson/cardputer-homelab-remote) handheld
(M5Stack Cardputer).

The device makes a fresh Ed25519 key in RAM and asks the gate for access. The
gate shows an approval page; you check that four words match the device screen
and approve with your passkey (for example an Android phone: fingerprint or
screen lock). The device then receives OpenSSH user certificates valid for 1, 8
or 24 hours. A lost device stops working on its own within a day, and
`gate revoke` stops it at once.

Status: **early release.** Used with LabLink 2026.12.10.1: phone approval and
certificate login for wake and SSH were tested on hardware. Run it on your home
network only, never on the internet. The device side is documented in LabLink's
`docs/PASSKEY-GATE.md`; the API it uses is [docs/GATE-API.md](docs/GATE-API.md).

## What it does
- **Behind SSO.** Every page and action signs in through the SSO portal
  (Authelia forward-auth) first. Only machine routes skip the portal: the
  device API (`/v1/requests…`), the servers' `/v1/krl` and `/v1/ca/*`, and
  `/healthz`. The gate refuses browser routes without the portal's
  `Remote-User` header and records that user on every approval.
- **Approval by a fresh passkey sign-in (plan 2).** With `GATE_OIDC_ISSUER` set,
  the gate is an OIDC client of the SSO portal. Every approval starts a new
  login (`prompt=login`, `max_age=0`, PKCE); the gate accepts it only if the ID
  token is for this request (nonce), signed in the last 60 seconds
  (`auth_time`) and by passkey (`amr` has `hwk` or `swk`; a one-time code or
  password alone is refused). An open SSO session never approves anything.
  Without `GATE_OIDC_ISSUER` the gate uses its own passkey tap. **That is the
  live setting:** Authelia v4.39 re-asks only the password on `prompt=login` and
  keeps the old passkey `amr`, so SSO approval can't prove a fresh passkey
  (see docs/DESIGN.md).
- **Gate passkey (plan 3, PRF).** The vault secret comes from the WebAuthn PRF
  extension, which only the site running the WebAuthn call receives, so the
  gate keeps one WebAuthn call of its own for vault enrol/restore and the PRF
  test. Register it at `/setup` with a one-time token from the gate console.
- **Approval page.** Device name, the 4 fingerprint words, profiles, source
  address, expiry. Approve or deny, then sign in with your passkey (Android
  phone: fingerprint or screen lock). The words you saw are sent with the
  approval and must match the request's key.
- **Backup passkey: use a hardware key.** A synced passkey (Google Password
  Manager) is not an independent backup: it goes with the Google account.
  Register a FIDO2 hardware security key with `hmac-secret` (for example a
  YubiKey 5) in the SSO portal **and** at the gate's `/setup`, and run
  `/prf-test` with it too.
- **SSH CA.** Separate Ed25519 CAs for `terminal` and `wake`. Certificates:
  - principals `lablink-terminal` or `lablink-wake` only;
  - `wake`: `force-command=<wake helper>`, no pty, forwarding, agent or X11;
  - `terminal`: pty and port forwarding (servers narrow it per account);
  - `source-address` limited to the configured networks;
  - key ID `lablink:<device-id>:<request-id>`, unique serial;
  - valid from 5 minutes ago (clock skew) to 1, 8 or 24 hours from now.
- **Limits.** Requests expire after 5 minutes; each is approved at most once;
  each passkey challenge is single use; 10 requests per device per hour, 30 per
  source address, 20 pending in total. Certificates can be collected for 10
  minutes after approval.
- **Audit.** Every request, approval, denial, issue, revocation and passkey
  change goes to `audit.jsonl` and, as one short line, to Discord.
- **Revocation.** `gate revoke <device-id>` refuses new requests from that
  device and puts all its certificates in a KRL, served at `/v1/krl`. Servers
  pull it every 5 minutes (`server/krl-pull/`).

## Run it
See [docs/DEPLOY.md](docs/DEPLOY.md). Short version: copy the `deploy/*.example`
files, set the hostname, networks, wake command, Cloudflare DNS token and
Discord webhook, then `docker compose -p lablink-gate up -d --build` from
`deploy/`. The gate is LAN only: reach it away from home over the home VPN.
**To approve while travelling, your phone must be on the VPN too** (see
[Away from home](docs/DEPLOY.md#away-from-home)).

Commands (inside the container: `docker exec -it lablink-gate-gate-1 gate …`):

| Command | Does |
|---|---|
| `gate setup-token` | one-time token (30 min) to register a passkey at `/setup` |
| `gate ca-test` | check that both CA keys can sign |
| `gate list` | passkeys (with PRF support), revoked devices, recent requests |
| `gate revoke <device-id> [--reason …]` | stop a device and revoke its certificates |
| `gate krl` | rebuild the KRL |
| `gate passkey-remove <id-prefix>` | remove a passkey |

## Optional: hardware CA key
The CA keys can live on a YubiKey 5 or another HSM instead of in files.
Experimental, off by default: [docs/HSM.md](docs/HSM.md).

## Servers
Example server changes (`Match User` blocks, principals files, a KRL timer), to
review and adapt: [server/APPLY.md](server/APPLY.md).

## Tests
```sh
python -m pip install -r requirements.lock pytest
python -m pytest -q          # software passkey, fake OIDC provider (sshd and SoftHSM tests skip if not set up)
sudo GATE_E2E=1 python -m pytest -q tests/test_sshd_e2e.py   # 5 tests against a real sshd on 127.0.0.1
```
The unit tests use a software passkey (`tests/softauthn.py`) so the real
WebAuthn verification runs. The end-to-end tests start a throwaway sshd on
loopback with a temporary config and check terminal login, the wake
forced command, source-address refusal, plain-key refusal and revocation.

## Design and API
[docs/GATE-API.md](docs/GATE-API.md): the device and server API (what the
firmware implements). [docs/DESIGN.md](docs/DESIGN.md): flow, the approval
sign-in, passkeys, the 4-word algorithm and the threat notes.
