# Deploy

The gate must run on a box that stays up while the main server sleeps, and it
must not be reachable from the internet.

1. DNS: point the gate's hostname at the gate box's LAN address in the LAN
   resolver (a rewrite, not a public record). Away from home, reach it over
   WireGuard using the same resolver.
2. Certificate: Caddy gets it by DNS-01 (Cloudflare plugin). Give it a token
   with **Zone:DNS:Edit on this zone only**. No inbound port is opened.
3. Files in `deploy/` (none of these are committed):
   - `gate.env` from `gate.env.example`: hostname, origin, networks, wake command;
   - `caddy.env` from `caddy.env.example`: hostname, Cloudflare token (mode 0600);
   - `secrets/discord_webhook`: the webhook URL (mode 0600, readable by uid 10001).
4. SSO: an Authelia access rule must cover the gate's hostname (a `*.<domain>`
   two_factor rule does), and its session cookie domain must include it.
   For plan 2 approvals, register the gate as an OIDC client in Authelia:
   ```yaml
   identity_providers:
     oidc:
       clients:
         - client_id: 'lablink-gate'
           client_name: 'LabLink Gate'
           client_secret: '<pbkdf2 hash of the secret>'   # authelia crypto hash generate pbkdf2 --random
           public: false
           authorization_policy: 'two_factor'
           require_pkce: true
           pkce_challenge_method: 'S256'
           redirect_uris: ['https://gate.example.net:8443/oidc/callback']
           scopes: ['openid', 'profile']
           response_types: ['code']
           grant_types: ['authorization_code']
           token_endpoint_auth_method: 'client_secret_basic'
           consent_mode: 'implicit'
   ```
   Put the plain secret in `secrets/oidc_client_secret` (mode 0400, uid 10001)
   and set `GATE_OIDC_ISSUER`, `GATE_OIDC_CLIENT_ID`,
   `GATE_OIDC_CLIENT_SECRET_FILE` and `GATE_OIDC_USERS` in `gate.env`. The
   gate container must reach the portal's public URL (its name resolves to a
   LAN address at home). Then test, signed in with a one-time code: an
   approval must be refused; signed in with the passkey: it must succeed.
5. `GATE_LAN_IP=<gate LAN address> GATE_DATA_DIR=<persistent dir> AUTHELIA_ADDR=<authelia host:port>
   GATE_ALLOWED_CLIENTS="<LAN> <WireGuard> <overlay>" docker compose -p lablink-gate up -d --build`
   The data dir must be writable by uid 10001 (`chown 10001 <dir>`; mode 0700).
6. Passkeys. Plan 2: in Authelia (settings → WebAuthn), on the phone;
   make it the default 2FA method. Plan 3: `docker logs lablink-gate-gate-1`
   shows a one-time setup token; open `https://<host>:8443/setup` on the LAN on
   the phone, register, then run `/prf-test`. **Backup: a hardware security
   key** (FIDO2 with `hmac-secret`, e.g. a YubiKey 5), registered in Authelia
   and at `/setup` with a fresh `gate setup-token`, PRF-tested too. A second
   synced copy of the phone's passkey is not a backup.
7. Back up `<data dir>/ca/` offline (password manager or an encrypted USB key).
   It is not in any repo.

Check: `curl -s https://<host>:8443/healthz`; from outside the LAN the name must
not resolve or connect.

## Away from home

The gate is LAN only, so away from home both the device and the phone that
approves must come in over the home VPN.

- **To approve while travelling, your phone must be on the VPN too.** The
  approval page and the SSO sign-in are only reachable through it.
- **Firewall on the VPN router:** allow each VPN peer (device and phone) to the
  gate's LAN address on the gate port (8443). If the SSO portal's name resolves
  to a LAN address at home, allow the phone to that address on 443 as well.
  Check the gate host's own firewall too; on a Docker host, a published port goes
  through FORWARD, not INPUT.
- **DNS:** VPN peers must resolve the gate's name from the home resolver (the one
  holding the LAN rewrite), not the hotspot's. Set the VPN profile's DNS to the
  router's tunnel address and make sure those queries reach the resolver with the
  rewrite. Watch for DNS-rebind protection on the router: dnsmasq drops answers
  that point at private addresses unless the queries go straight to the
  rewriting resolver or the domain is allowed (`rebind_domain`).
- **Android Private DNS** (Settings → Network → Private DNS) overrides the VPN's
  DNS when set to a hostname; set it to Automatic or Off while travelling.
- **Phone VPN profile:** split tunnel is enough. Route only the router's tunnel
  address (DNS), the gate and, if needed, the SSO portal's LAN address.
- **Allowed clients:** `GATE_ALLOWED_CLIENTS` (Caddy) must include the VPN range.
- **Certificates:** `GATE_SOURCE_ADDRESSES` must include the address the servers
  see for the device on the VPN.

### iPhone

The approval page is an ordinary web page with a passkey, so an iPhone needs no
app and no different setup: open `/setup` in Safari and save the passkey with
Face ID or Touch ID. **Not tested on an iPhone yet.** Run `/prf-test` there
before relying on the passkey for the vault. If the gate's name does not
resolve, try with iCloud Private Relay off for that network. A passkey in iCloud
Keychain is synced, so it is not an independent backup either.

### Tailscale for the phone

Any VPN that reaches the gate's LAN address works for the phone (WireGuard,
NetBird or Tailscale). **Not tested with Tailscale yet.** The Cardputer keeps
its own WireGuard tunnel: there is no Tailscale client in LabLink.

1. On a box at home that stays up, run a Tailscale subnet router. Advertise only
   what the phone needs, not the whole LAN: the gate, the DNS resolver and, if
   its name resolves to a LAN address, the SSO portal, each as a `/32`.
   `tailscale up --advertise-routes=<gate>/32,<resolver>/32`
   (IP forwarding must be on), then approve the routes in the admin console.
2. DNS in the admin console: add the home resolver as a custom nameserver,
   restricted to the gate's hostname, so nothing else changes on the phone.
3. Limit it in the tailnet policy: the phone may reach only the gate on 8443,
   the resolver on 53 and, if needed, the portal on 443.
4. `GATE_ALLOWED_CLIENTS`: a subnet router hides the phone behind its own LAN
   address by default, so the LAN range already covers it. The gate then logs
   the router's address, not the phone's. With `--snat-subnet-routes=false`, add
   `100.64.0.0/10` and a return route.

Do not use Tailscale Funnel for the gate: it would put it on the internet.
