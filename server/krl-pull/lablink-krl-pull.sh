#!/bin/sh
# Pull the LabLink revocation list from the gate and install it atomically.
# Never deletes or empties the installed KRL: on any failure the last good copy stays.
set -eu
GATE_URL="${GATE_URL:?set GATE_URL, e.g. https://gate.example.net:8443}"
DEST="${DEST:-/etc/ssh/lablink.krl}"
tmp="$(mktemp "${DEST}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
if ! curl -fsS --max-time 15 --proto '=https' "$GATE_URL/v1/krl" -o "$tmp"; then
    logger -t lablink-krl "pull failed; keeping the installed KRL"
    exit 1
fi
if [ "$(head -c 8 "$tmp" | od -An -c | tr -d ' ')" != 'SSHKRL\n\0' ] \
   || ! ssh-keygen -Q -l -f "$tmp" >/dev/null 2>&1; then
    logger -t lablink-krl "downloaded file is not a valid KRL; keeping the installed KRL"
    exit 1
fi
if [ -f "$DEST" ] && cmp -s "$tmp" "$DEST"; then
    exit 0
fi
chmod 0644 "$tmp"
mv -f "$tmp" "$DEST"
trap - EXIT
logger -t lablink-krl "installed a new KRL ($(ssh-keygen -Q -l -f "$DEST" | grep -c '^id:') revoked certificate IDs)"
