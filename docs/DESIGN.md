# Design

## Flow
1. Device: fresh Ed25519 key pair in RAM. `POST /v1/requests`:
   ```json
   {"device_id": "cardputer1", "device_name": "LabLink",
    "public_key": "ssh-ed25519 AAAA…", "profiles": ["terminal", "wake"]}
   ```
   Reply `201`: `request_id`, `secret` (one-time, for polling), `words`,
   `approve_url`, `expires_in` (300).
2. Device shows a QR code for `approve_url` and the 4 words in large text.
3. Owner opens the page (behind the SSO portal), checks the words, picks
   1/8/24 h and taps approve or deny. Then a fresh passkey sign-in:
   - **SSO mode (`GATE_OIDC_ISSUER` set, plan 2):** the page posts
     `{decision, hours, words}` to `POST /v1/approve/<id>/sso`; the gate checks
     the words, stores the decision with a new `state`, `nonce` and PKCE
     verifier, and returns the portal's authorize URL (`prompt=login`,
     `max_age=0`). After the sign-in the portal sends the browser to
     `GET /oidc/callback`. The gate burns the `state` (single use, 10 min),
     exchanges the code, verifies the ID token (signature from the portal's
     JWKS, asymmetric algorithms only, issuer, audience, expiry) and then
     requires: `nonce` = this request's; `auth_time` after the approve tap and
     at most 60 s old; `amr` contains `hwk` or `swk` (Authelia's WebAuthn
     values; `otp`, `pwd`, `sms` alone are refused); the userinfo `sub`
     matches and `preferred_username` is in `GATE_OIDC_USERS`. Only then is the
     decision recorded. The gate's own passkey routes for approval answer 409.

   > **Not safe with Authelia v4.39.x (tested 10 Dec 2026), so it is off.** For
   > `prompt=login`, Authelia re-asks only the password: it updates the first-factor
   > time but keeps the session's earlier WebAuthn `amr`, and `auth_time` is the
   > latest factor. The ID token then says "fresh, with a passkey" after a password-only
   > sign-in, so the gate's checks can't tell. The reauth flow also failed to complete
   > on Android. Use the gate's own passkey tap (leave `GATE_OIDC_ISSUER` empty) until
   > an Authelia release re-runs the second factor on `prompt=login`; re-test then.
   - **Gate passkey tap (no OIDC configured; the live setting):** the page calls
     `POST /v1/approve/<id>/options`, runs WebAuthn `get` with the gate's own
     passkey, then posts `{decision, hours, words, credential}` to
     `POST /v1/approve/<id>`.
4. Device polls `GET /v1/requests/<id>` with `Authorization: Bearer <secret>`:
   `{"state": "pending"|"approved"|"denied"|"expired"|"revoked", "expires_in": n}`;
   when approved also `"hours"` and `"certificates": {"terminal": "ssh-ed25519-cert-v01@openssh.com …", "wake": "…"}`.
   Poll every 2–3 s. Certificates can be collected for 10 minutes.
5. Device logs in with key + certificate. On reboot or lock both are wiped.

Errors are JSON `{"error": "…"}` with 400 (bad input), 403 (revoked, passkey
failed), 404 (unknown request or wrong secret), 409 (not pending, expired,
words mismatch), 429 (rate limit).

## The 4-word fingerprint (firmware must match)
```
blob   = base64-decode(second field of the OpenSSH public key line)   # wire format
digest = SHA-256(blob)
n      = first 6 bytes of digest as a big-endian integer, shifted right by 4   # 44 bits
words  = BIP-39 English list[(n >> 33) & 2047], [(n >> 22) & 2047], [(n >> 11) & 2047], [n & 2047]
```
Joined with single spaces, lower case. Test vector: the Ed25519 public key
whose 32 bytes are `00 01 … 1f`
(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f`)
gives **`green accident celery spice`**.

## Server trust material
- `GET /v1/ca/terminal.pub`, `GET /v1/ca/wake.pub`: CA public keys.
- `GET /v1/krl`: the OpenSSH KRL (binary), revoked by key ID per CA.

Full request and response details: [GATE-API.md](GATE-API.md).

## Passkeys
- **Plan 2 (approvals):** the passkeys live **in the SSO portal** (Authelia →
  settings → Two-Factor Authentication → WebAuthn). For example an Android
  phone with Google Password Manager. Make the passkey the default 2FA method.
- **Plan 3 (vault):** the gate's own passkey, registered at `/setup` with a
  one-time token from `gate setup-token` (also printed on first start).
  Resident key and user verification required. The page asks for the PRF
  extension at registration and records whether it was enabled. The same phone
  is fine; it is a separate credential for this site.
- **Backup:** a synced copy in the same Google account is not independent.
  Recommended: a FIDO2 hardware security key with `hmac-secret` (for example a
  YubiKey 5), registered in the portal and at the gate, with `/prf-test` run
  on it.
- `/prf-test`: runs a WebAuthn `get` with the PRF extension and salt
  `lablink-vault-v1:prf-test`. Only "present" and the output length are sent
  to the gate, never the PRF output. The result is logged and posted to
  Discord. This answers the plan-3 question (PRF vs. escrow fallback).

## Threat notes
- **The CA keys are the crown jewels.** They never leave the gate's data
  volume (`ca/`, mode 0600, directory 0700, owned by the container user). Keep
  an offline backup; anyone with them can mint LabLink certificates, limited
  only by the server-side principals files and `source-address`.
- **Two locks for people.** The SSO portal (Authelia, two-factor) guards every
  page and action as an outer layer; each approval then needs a fresh passkey
  sign-in. Caddy strips client-sent `Remote-*` headers, and the gate trusts
  `Remote-User` only from the proxy address.
- **Approval needs the passkey every time.** An open portal session never
  approves a device: the login is forced (`prompt=login`, `max_age=0`), and the
  gate itself checks `auth_time` (≤ 60 s, after the tap) and `amr` (passkey), so
  it does not rely on the portal honouring those parameters. `state` is single
  use and `nonce` binds the login to one request, so a login made for one
  request can't approve another. In fallback mode each approval is a fresh
  WebAuthn assertion bound to that request's challenge, cleared on first use.
- **If the SSO portal is down,** nothing can be approved and the device is
  locked out until it is back. The owner's normal SSH stays the break-glass.
- **Words bind the approval to the key.** The page posts the words it showed;
  the gate refuses if they don't match the request's key.
- **The gate is LAN only.** Bind the port to the LAN address, no router
  forward, no tunnel, no public proxy. `X-Forwarded-For` is trusted only from
  the configured proxy address.
- **Revocation latency** = the servers' pull interval (5 min). Certificates
  also expire on their own (≤ 24 h).
- **Break-glass**: the owner's normal SSH access is untouched. The device has
  no fallback key by design.
