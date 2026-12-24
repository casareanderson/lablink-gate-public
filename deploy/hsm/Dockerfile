# The gate image plus the PKCS#11 module for smart-card style keys (YubiKey PIV and others).
# Build the normal image first: deploy/compose.yaml builds lablink-gate:local.
FROM lablink-gate:local
USER root
# libpcsclite1 is needed but is not pulled in by opensc-pkcs11: without it the module fails to load
RUN apt-get update \
 && apt-get install -y --no-install-recommends opensc-pkcs11 libpcsclite1 \
 && rm -rf /var/lib/apt/lists/*
# a path that is the same on amd64 and arm64
RUN ln -s "$(find /usr/lib -name opensc-pkcs11.so | head -1)" /usr/local/lib/ca-pkcs11.so
USER gate
