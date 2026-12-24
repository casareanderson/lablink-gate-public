# The smart-card daemon. It is the only container that sees the USB device.
# Same base as the gate image, so both sides use the same pcsc-lite version.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN apt-get update \
 && apt-get install -y --no-install-recommends pcscd libccid \
 && rm -rf /var/lib/apt/lists/*
CMD ["pcscd", "--foreground", "--disable-polkit"]
