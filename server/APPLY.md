# Server trust: apply guide

**Draft. Apply on one server first, keep an open root session, and run
`sshd -t` before every reload.** Nothing here touches your own account: every
setting sits in a `Match User` block for the LabLink accounts only.

Accounts in this plan:
- terminal server: the LabLink terminal user (principal `lablink-terminal`);
- wake helper: the wake user (principal `lablink-wake`) and the jump user
  (principal `lablink-terminal`, port forwarding to the server's port 22 only).

## 1. Trust the CAs
```sh
curl -fsS https://GATE_HOST:8443/v1/ca/terminal.pub  > /tmp/lablink_ca.pub
curl -fsS https://GATE_HOST:8443/v1/ca/wake.pub     >> /tmp/lablink_ca.pub
# compare both lines with `gate init` output on the gate console, then:
install -o root -g root -m 0644 /tmp/lablink_ca.pub /etc/ssh/lablink_ca.pub
```
Trusting both CAs on every server is fine: the principals file decides which
principal each account accepts, and wake certificates carry their own
force-command.

## 2. Principals files (one per LabLink account)
```sh
install -d -o root -g root -m 0755 /etc/ssh/lablink_principals
# terminal server:
install -m 0644 principals/terminal-user /etc/ssh/lablink_principals/<terminal user>
# wake helper:
install -m 0644 principals/wake-user  /etc/ssh/lablink_principals/<wake user>
sed 's/SERVER_IP/<server LAN address>/' principals/jump-user > /tmp/jump
install -m 0644 /tmp/jump /etc/ssh/lablink_principals/<jump user>
```

## 3. KRL first, then the pull timer
**Install the KRL before enabling the sshd block**: if the file is missing, sshd
refuses public-key logins for the matched users.
```sh
install -m 0755 krl-pull/lablink-krl-pull.sh /usr/local/sbin/
GATE_URL=https://GATE_HOST:8443 /usr/local/sbin/lablink-krl-pull.sh
ssh-keygen -Q -l -f /etc/ssh/lablink.krl >/dev/null && echo "KRL ok"   # empty until a device is revoked
sed 's#https://gate.example.net:8443#https://GATE_HOST:8443#' krl-pull/lablink-krl-pull.service \
    > /etc/systemd/system/lablink-krl-pull.service
install -m 0644 krl-pull/lablink-krl-pull.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now lablink-krl-pull.timer
```

## 4. The sshd block
```sh
sed 's/LABLINK_USERS/<comma-separated LabLink users on this server>/' \
    sshd_config.d/60-lablink-gate.conf > /etc/ssh/sshd_config.d/60-lablink-gate.conf
sshd -t && sshd -T -C user=<lablink user>,host=x,addr=<device address> | grep -iE 'trustedusercakeys|revokedkeys|authorizedprincipalsfile'
sshd -T -C user=<your own user>,host=x,addr=<your address> | grep -iE 'trustedusercakeys|revokedkeys'   # must say none
systemctl reload ssh
```
`AllowUsers` and the existing `from=` rules stay as they are.

## 5. Test from a laptop before the device
Make a key, request through the API, approve on the phone, log in with the
certificate (`tests/test_sshd_e2e.py` shows the exact ssh options). Then
`gate revoke <test device>`, wait for the timer (or run the pull script), and
check the same certificate is refused.

## 6. A week later
Remove the device's old `authorized_keys` lines (the 8 Dec `wake_key` and
`terminal_key`).

## Roll back
`rm /etc/ssh/sshd_config.d/60-lablink-gate.conf && sshd -t && systemctl reload ssh`,
`systemctl disable --now lablink-krl-pull.timer`. The old keys keep working
until step 6.
