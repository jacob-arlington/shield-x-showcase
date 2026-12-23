# Local Docker environment

The production-like PHP 8.3 Apache image is defined in
`wordpress/php8.3-apache/Dockerfile`. The top-level `docker-compose.yml` is
the normal Windows development configuration and keeps WordPress runtime files
inside Docker named volumes. `C:\WordPress` is a backup/out-of-scope directory
for this project and must not be used as the live WordPress docroot.

To run the portable, self-contained sample environment, use:

```sh
docker compose -f docker/docker-compose.yml up --build
```

Then complete the normal WordPress installer at `https://localhost:8080` and
activate **Xerotact SHIELD-X Security**. Mailpit is available at
`http://127.0.0.1:8025`.
Mailpit captures live sign-in and recovery links. Keep its inbox on loopback.

## HTTPS tunnel origin

The development hostname is always `https://localhost:8080` with no port in
the public URL. Cloudflare provides the free browser-facing certificate. Caddy
terminates TLS inside Docker and proxies requests to WordPress; the Cloudflare
Tunnel TLS origin is the loopback-only `SHIELDX_TLS_PORT` (default `8443`). Its
local CA is stored under `docker/caddy/data/` and must be supplied to a
locally-managed tunnel with `originServerName: localhost:8080` and `caPool`
rather than disabling TLS verification. If the hostname is configured as a
remotely-managed Cloudflare Tunnel, set those same values in the Cloudflare
dashboard or API. The HTTP compatibility route preserves the public HTTPS
scheme until that remote origin mapping has been updated.
