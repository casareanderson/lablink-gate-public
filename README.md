# LabLink Gate

Passkey-approved, short-lived SSH certificates for the
[LabLink](https://github.com/casareanderson/cardputer-homelab-remote) handheld
(M5Stack Cardputer).

![The approval page: check the four words, approve with a passkey](docs/approve-page.png)

The device makes a fresh Ed25519 key in RAM and asks the gate for access. The
gate shows an approval page; you check that four words match the device screen
and approve with your passkey (for example an Android phone: fingerprint or
screen lock). The device then receives OpenSSH user certificates valid for 1, 8
or 24 hours. A lost device stops working on its own within a day, and
`gate revoke` stops it at once.

Run it on your home network only, never on the internet. Status: **early
release** — phone approval and certificate login for wake and SSH were tested
on hardware with LabLink 2026.12.10.1.

## Contents

- [What it does](#what-it-does)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Status, limits and results](#status-limits-and-results)
- [Licence and credits](#licence-and-credits)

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
  each passkey challenge is single use; 10 requests per device and source IP
  per hour, 30 per source IP, 100 pending across all devices (10 per source
  IP). Certificates can be collected for 10 minutes after approval.
- **Audit.** Every request, approval, denial, issue, revocation and passkey
  change goes to `audit.jsonl` and, as one short line, to Discord (when a
  webhook is configured).
- **Revocation.** `gate revoke <device-id>` refuses new requests from that
  device and puts all its certificates in a KRL, served at `/v1/krl`. Servers
  pull it every 5 minutes (`server/krl-pull/`).

## Screenshots

![The approval page with a real pending request: device cardputer1, terminal + wake, the four words office coast kit giggle, approve or deny](docs/approve-page.png)
*The approval page with a real pending request (captured 2026-12-28): check the four words, then approve with a passkey or deny.*

![Real `gate init` output on a fresh data dir: the two CA keys are created](docs/gate-cli.png)
*`gate init` on a fresh data dir — it creates the two CAs and tells you to back up the keys (captured 2026-12-28).*

## Quick start

From a fresh clone, on a machine on your home network. You need Python 3.11+.

```sh
git clone https://github.com/casareanderson/lablink-gate-public.git
cd lablink-gate-public
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r requirements.lock

export GATE_RP_ID=gate.example.net
export GATE_ORIGIN=https://gate.example.net:8443
export GATE_SOURCE_ADDRESSES=192.0.2.0/24
export GATE_WAKE_COMMAND=/usr/local/bin/lablink-wake --manual
export GATE_DATA="$PWD/data"

python -m gate init          # creates the two CAs and an empty KRL
python -m gate setup-token   # one-time token to register your passkey
python -m gate serve         # web UI + machine API on 0.0.0.0:8080
```

Success looks like: `setup-token` prints a one-time token (30 minutes), `python
-m gate list` prints the passkeys / revoked devices / recent requests sections,
and `curl -s http://127.0.0.1:8080/healthz` returns `{"ok": true}`. Open
`http://<host>:8080/setup` on the LAN and register your passkey.

For the full LAN deployment — Caddy TLS on 8443, Cloudflare DNS-01,
Authelia forward-auth, Discord audit messages — follow
[docs/DEPLOY.md](docs/DEPLOY.md). The Docker compose setup is in `deploy/`.

## Usage

The console script is `gate` (or `python -m gate` from the repo root).

| Command | Does |
|---|---|
| `gate init` | create the CA keys and an empty KRL |
| `gate serve [--host 0.0.0.0] [--port 8080]` | run the web service |
| `gate setup-token` | one-time token (30 min) to register a passkey at `/setup` |
| `gate list [--limit 20]` | passkeys (with PRF support), revoked devices, recent requests |
| `gate revoke <device-id> [--reason …]` | stop a device and revoke its certificates |
| `gate krl` | rebuild the KRL |
| `gate passkey-remove <id-prefix>` | remove a passkey |

Real output from a fresh data dir (2026-12-28):

```sh
$ python -m gate init
terminal CA: ssh-ed25519 AAAA… lablink-terminal-ca
wake CA: ssh-ed25519 AAAA… lablink-wake-ca
Created: terminal, wake - back up /data/ca offline now.

$ python -m gate list
Passkeys:
Revoked devices:
Recent requests:
```

A device asks for access through the machine API; the approval page is the
browser route shown in the screenshot above. The device API is documented in
[docs/GATE-API.md](docs/GATE-API.md); the device side in LabLink's
`docs/PASSKEY-GATE.md`. Example server changes (principals files, a KRL timer)
are in [server/APPLY.md](server/APPLY.md).

## Configuration

The gate reads these environment variables (`gate/config.py`; the deploy
example is `deploy/gate.env.example`).

| Variable | Default | What it does |
|---|---|---|
| `GATE_RP_ID` | — required | WebAuthn relying-party ID; must be the gate's real hostname |
| `GATE_ORIGIN` | — required | `https://` origin of the gate, e.g. `https://gate.example.net:8443` |
| `GATE_SOURCE_ADDRESSES` | — required | comma-separated networks certificates are valid from |
| `GATE_WAKE_COMMAND` | — required | absolute path of the wake helper; goes into every wake certificate as `force-command` |
| `GATE_DATA` | `/data` | where the SQLite DB, CA keys, KRL and `audit.jsonl` live |
| `GATE_RP_NAME` | `LabLink Gate` | name shown in passkey prompts |
| `GATE_DISCORD_WEBHOOK_FILE` | (off) | path to a file holding the Discord webhook URL; audit events go there one short line each |
| `GATE_TRUSTED_PROXIES` | (off) | comma-separated proxy addresses whose `X-Forwarded-For` is trusted |
| `GATE_REQUIRE_REMOTE_USER` | `off` | `1` / `true` / `yes` makes browser routes require the SSO proxy's `Remote-User` header |
| `GATE_OIDC_ISSUER` | (off) | SSO approval mode (experimental, off): the OIDC issuer URL |
| `GATE_OIDC_CLIENT_ID` | (off) | OIDC client id |
| `GATE_OIDC_CLIENT_SECRET_FILE` | (off) | file holding the OIDC client secret |
| `GATE_OIDC_USERS` | (off) | comma-separated allowed usernames |
| `GATE_OIDC_REQUIRED_AMR` | `hwk,swk` | accepted authentication method reference values (WebAuthn) |

The compose deployment adds `GATE_LAN_IP`, `GATE_DATA_DIR`, `AUTHELIA_ADDR` and
`GATE_ALLOWED_CLIENTS` (`deploy/compose.yaml`), and `caddy.env` sets `GATE_HOST`
and the Cloudflare `CF_API_TOKEN` (Zone:DNS:Edit on one zone only). The fixed
operational limits below are constants in `gate/config.py`, not environment
settings.

## How it works

```mermaid
sequenceDiagram
    participant D as Device (Cardputer)
    participant G as Gate
    participant P as Approver's phone
    participant C as SSH CA (on the gate)
    participant S as Server (sshd)

    D->>G: POST /v1/requests (fresh Ed25519 key, profiles)
    G->>D: request id + 4 fingerprint words
    D->>P: show the same 4 words on the device screen
    P->>G: open /approve/<id>, approve with a passkey
    G->>G: words match? passkey valid? limits ok?
    G->>C: sign a short-lived user certificate (1/8/24 h)
    G->>D: certificate (via poll on /v1/requests/<id>)
    D->>S: ssh with the certificate
    S->>G: pull /v1/krl every 5 minutes (revocations)
```

The device key exists only in RAM on the device, never in the gate's store. The
gate keeps an audit line for every request, approval, denial, issue,
revocation and passkey change. The 4-word algorithm and the threat notes are in
[docs/DESIGN.md](docs/DESIGN.md).

Project structure:

```text
gate/        the web app: app.py, ca.py, config.py, store.py, audit.py, cli.py
deploy/      Dockerfile, compose.yaml, Caddyfile, env examples
docs/        GATE-API.md, DESIGN.md, DEPLOY.md, screenshots
server/      example sshd changes and the KRL pull script (APPLY.md)
tests/       unit tests plus a software passkey and real-sshd e2e tests
```

## Status, limits and results

Measured 2026-12-28 on a local run of this repository:

- Unit suite: `92 passed, 6 skipped` (the 6 skipped are the opt-in e2e tests).
- End-to-end with `GATE_E2E=1` against a real `sshd` on loopback:
  `6 passed` — terminal login, the wake forced command, source-address refusal,
  plain-key refusal, and revocation (tests/test_sshd_e2e.py,
  tests/test_recovery_drill.py).
- Production latency and throughput: **not measured.**

Limits, from `gate/config.py`:

| Limit | Value |
|---|---|
| Request lifetime (unapproved) | 5 minutes |
| Certificate collection window after approval | 10 minutes |
| Requests per device and source IP | 10 per hour |
| Requests per source IP | 30 per hour |
| Pending requests across all devices | 100 |
| Pending requests from one source IP | 10 |
| Certificate validity | 1, 8 or 24 hours (from 5 minutes in the past) |
| Setup token lifetime | 30 minutes |

What it does not do, on purpose:

- It is not reachable from the internet. Reach it away from home over the home
  VPN only — and the approving phone must be on the VPN too
  (docs/DEPLOY.md#away-from-home).
- SSO approvals are off. Authelia v4.39 cannot prove a fresh passkey on
  `prompt=login`, so the gate uses its own passkey tap (plan 3). See
  docs/DESIGN.md.
- Not tested on an iPhone or with Tailscale yet (docs/DEPLOY.md). LabLink has
  its own WireGuard client; there is no Tailscale client in LabLink.
- Not a public certificate authority: the CAs are for your own servers only.

## Licence and credits

MIT — see [LICENSE](LICENSE). Dependencies are pinned in
`requirements.lock`. The device firmware is a separate project
([LabLink](https://github.com/casareanderson/cardputer-homelab-remote)).
Optional and experimental: keep the CA keys on a hardware key such as a
YubiKey 5, on the
[`optional-hsm-ca` branch](https://github.com/casareanderson/lablink-gate-public/blob/optional-hsm-ca/docs/HSM.md).
