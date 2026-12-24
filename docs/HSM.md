# Optional: CA keys on a hardware key

By default the two CA keys are files in `<data dir>/ca/`. This option keeps them on
a PKCS#11 token instead: a YubiKey 5 (PIV) or another HSM with P-256 keys. The gate
asks the token to sign and never sees the private keys.

> **Status: experimental.** The signing code is tested with SoftHSM, including real
> `sshd` logins and revocation. It has **not** been tested with a physical key, and a
> P-256 CA has not been tested with LabLink on a Cardputer. Reports are welcome.

## What it does and does not stop
- **Stops** someone copying the CA keys from the disk or a backup and using them elsewhere.
- **Does not stop** someone who controls the gate box: the PIN is a file on it, so they
  can ask the token to sign while it is plugged in. A touch policy would stop that,
  but then someone must touch the key for every approval.

## Rules
- Use **P-256** (or P-384) keys. OpenSSH 10.0, which the gate image uses, does not
  support Ed25519 keys on PKCS#11 tokens. Device keys stay Ed25519.
- A PIV key locks after a few wrong PINs (3 by default). The gate never tries the PIN
  at start-up, only when it signs. If signing fails, fix the cause before trying again.
- The keys can't be exported, so there is no backup. If the token dies, make new CA
  keys and replace them on the servers. Keep your normal SSH access.

## Set up a YubiKey 5
On a trusted computer, with `ykman`. **These commands replace whatever is in slots 9a
and 9c.** Change the default PIN, PUK and management key first.

```sh
for s in 9a 9c; do
  ykman piv keys generate --algorithm ECCP256 --touch-policy NEVER $s $s.pem
  ykman piv certificates generate --subject "CN=lablink-$s" $s $s.pem
done
ssh-keygen -D /path/to/opensc-pkcs11.so    # prints the public keys
```

Compare the output with `ssh-keygen -i -m PKCS8 -f 9a.pem` to see which is which:
9a = terminal, 9c = wake.

## Switch over without locking yourself out
1. Save the 9a line as `terminal_ca.pub` and the 9c line as `wake_ca.pub`.
2. On every server, **add** the new line to the matching `TrustedUserCAKeys` file. Keep
   the old one for now. Check with `sshd -t`, then reload sshd.
3. Move the old `ca/` folder off the gate, still encrypted, as your way back. Put the
   two new `.pub` files in `<data dir>/ca/`.
4. Put the PIN in `deploy/secrets/ca_pin` (mode 0400, owner uid 10001).
5. Plug the key in and start the gate with `hsm/compose.hsm.yml` (commands at the top
   of that file).
6. Run `docker exec lablink-gate-gate-1 gate ca-test`. It signs once with each CA.
7. Approve a request from the device, then test SSH and wake.
8. Only then remove the old CA lines from the servers. Until you do, certificates
   signed by the old keys still work, and the gate's new KRL can't revoke them. They
   expire within 24 hours.

To go back: put the old `ca/` folder back and start the gate without the extra file.

## Without Docker
Set `GATE_CA_PKCS11_MODULE` (absolute path to the module) and `GATE_CA_PKCS11_PIN_FILE`.
