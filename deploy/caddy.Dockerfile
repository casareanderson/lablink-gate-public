# Caddy with the Cloudflare DNS plugin, for a DNS-01 certificate (no inbound port needed).
FROM caddy:2-builder AS build
RUN xcaddy build --with github.com/caddy-dns/cloudflare
FROM caddy:2
COPY --from=build /usr/bin/caddy /usr/bin/caddy
