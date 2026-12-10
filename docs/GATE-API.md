# Gate API (device and servers)

The machine-facing API: what the LabLink firmware and the servers' KRL timer
use. Browser routes (approval page, `/setup`, `/prf-test`, `/oidc/callback`)
are described in [DESIGN.md](DESIGN.md).

Base URL: `https://<gate host>:8443` (example: `https://gate.example.net:8443`).
TLS with a public CA certificate (Let's Encrypt via DNS-01), so the device
checks it against its normal root store. JSON in and out, UTF-8, request bodies
at most 64 KiB, `Content-Type: application/json` on POST.

## Who can call it
- **Network:** the reverse proxy answers **403** to any client address outside
  `GATE_ALLOWED_CLIENTS` (home LAN, VPN range, overlay). The gate is never
  published to the internet.
- **No SSO:** these routes skip the SSO portal (the device can't complete a
  browser login). They are protected by the single-use request ID, the
  one-time poll secret, the 5-minute expiry and the rate limits. They can
  create requests but never approve them.
- Every other path needs the portal; a device that hits one gets a redirect to
  the portal (302) or **401**.

| Method | Path | Used by |
|---|---|---|
| `POST` | `/v1/requests` | device: ask for access |
| `GET` | `/v1/requests/<request_id>` | device: poll for the decision and certificates |
| `GET` | `/v1/ca/terminal.pub`, `/v1/ca/wake.pub` | servers: CA public keys |
| `GET` | `/v1/krl` | servers: revocation list |
| `GET` | `/healthz` | monitoring |

## Errors
Always JSON `{"error": "<message for the screen>"}`:

| Status | Meaning | Device should |
|---|---|---|
| 400 | bad input (field format, key type, profile) | show the message; it is a firmware bug |
| 403 | device revoked, or client network not allowed | show "revoked / not allowed"; don't retry |
| 404 | unknown request ID or wrong poll secret | start a new request |
| 409 | request no longer pending | start a new request |
| 429 | rate limit | wait and retry later (see limits) |
| 5xx | gate trouble | retry with back-off |

## `POST /v1/requests`
Make a **fresh Ed25519 key pair in RAM** first (never stored, wiped on reboot or
lock). Then:

```json
{
  "device_id": "cardputer1",
  "device_name": "LabLink",
  "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI…",
  "profiles": ["terminal", "wake"],
  "purpose": "ssh"
}
```

| Field | Rule |
|---|---|
| `device_id` | `^[A-Za-z0-9_-]{1,32}$`; stable per device; what `gate revoke` names |
| `device_name` | 1–32 letters, digits, spaces, `. ' - _`; shown on the approval page; defaults to `device_id` |
| `public_key` | one OpenSSH `ssh-ed25519` public key line; any comment is dropped |
| `profiles` | non-empty list, no repeats, from `terminal`, `wake` |
| `purpose` | optional, only `ssh` |

Reply **201**:

```json
{
  "request_id": "…",
  "secret": "…",
  "words": "green accident celery spice",
  "approve_url": "https://gate.example.net:8443/approve/<request_id>",
  "expires_in": 300
}
```

- Show `approve_url` as a QR code and `words` in large text. The owner checks
  the words on the phone match the device screen.
- `words` must equal what the device computes itself from its own public key
  (algorithm below). If they differ, show an error and don't continue: the
  reply didn't come from the gate the device thinks it did, or the key was
  swapped.
- Keep `secret` in RAM only; it is shown once and is needed to poll.

## `GET /v1/requests/<request_id>`
Header `Authorization: Bearer <secret>`. Poll every 2–3 s.

```json
{"state": "pending", "expires_in": 241}
```

`state` is one of:

| State | Meaning |
|---|---|
| `pending` | waiting for the owner; `expires_in` counts down from 300 |
| `approved` | the reply also has `hours` (1, 8 or 24) and `certificates` |
| `denied` | the owner said no; stop polling |
| `expired` | nobody decided within 5 minutes, or the certificates weren't collected within 10 minutes of approval; start again |

Approved:

```json
{
  "state": "approved",
  "expires_in": 0,
  "hours": 8,
  "certificates": {
    "terminal": "ssh-ed25519-cert-v01@openssh.com AAAA…",
    "wake": "ssh-ed25519-cert-v01@openssh.com AAAA…"
  }
}
```

- One certificate per requested profile, for the request's public key. Keep
  them in RAM with the private key; wipe all three on reboot or lock.
- The certificates can be fetched again for 10 minutes after approval (a
  dropped reply is fine), then the request reads `expired`.
- A wrong secret or unknown ID gives **404**, never a hint which one was wrong.

## The certificates
| | `terminal` | `wake` |
|---|---|---|
| Principal | `lablink-terminal` | `lablink-wake` |
| Extensions | `permit-pty`, `permit-port-forwarding` | none |
| Force command | none | the wake helper (servers can't change it) |
| Source address | `GATE_SOURCE_ADDRESSES` | same |
| Validity | 5 minutes ago (clock skew) to `hours` from approval | same |
| Key ID | `lablink:<device_id>:<request_id>` | same |
| Signed by | terminal CA | wake CA (a separate key) |

The device doesn't need a correct clock: the servers check validity. If the
servers refuse a fresh certificate, the usual causes are the source address
(the device's address as the server sees it isn't in the list) or a server
that hasn't trusted the CA yet.

## `GET /v1/ca/<profile>.pub`
`text/plain`, one OpenSSH public key line: the CA key servers put in
`TrustedUserCAKeys`. `profile` is `terminal` or `wake`; anything else is 404.

## `GET /v1/krl`
`application/octet-stream`: an OpenSSH KRL for both CAs, revoking by key ID.
Servers fetch it every 5 minutes (`server/lablink-krl-pull.*`) and check it
with `ssh-keygen -Q -l -f <file>` before replacing the live copy. 404 until the
first KRL is built.

## `GET /healthz`
`{"ok": true}`. No details.

## Limits
| Limit | Value |
|---|---|
| Request lifetime | 300 s |
| Certificate pick-up window after approval | 600 s |
| Requests per `device_id` | 10 per hour |
| Requests per client address | 30 per hour |
| Pending requests in total | 20 |
| Approvals per request | 1 |

On 429, wait at least a minute before trying again; don't loop.

## The 4-word fingerprint
The device must compute this itself and compare it with `words`:

```
blob   = base64-decode(second field of the OpenSSH public key line)   # SSH wire format
digest = SHA-256(blob)
n      = first 6 bytes of digest as a big-endian integer, shifted right by 4   # 44 bits
words  = BIP-39 English list[(n >> 33) & 2047], [(n >> 22) & 2047], [(n >> 11) & 2047], [n & 2047]
```

Lower case, single spaces. Test vector: the Ed25519 public key whose 32 bytes
are `00 01 … 1f`
(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f`)
gives **`green accident celery spice`**.

## Device flow, end to end
1. Make the key pair in RAM.
2. `POST /v1/requests`; on 201 check `words` against your own computation.
3. Show the QR code and the words.
4. Poll until `approved`, `denied` or `expired` (or the user cancels).
5. On `approved`: keep the certificates in RAM and log in with key +
   certificate (`terminal` for the shell, `wake` for the wake helper).
6. On reboot, lock or expiry: wipe the key and certificates; next time start
   from 1.
