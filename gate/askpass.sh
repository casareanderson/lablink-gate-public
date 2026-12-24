#!/bin/sh
# SSH_ASKPASS helper: gives ssh-keygen the PIN of the hardware CA key.
exec cat -- "$GATE_CA_PIN_FILE"
