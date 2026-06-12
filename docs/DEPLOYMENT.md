# EarthSync Deployment

This document covers production hardening beyond the local/dev `docker compose up`
flow described in the README. The data EarthSync serves is public citizen-science
data, but the deployment still needs transport security (TLS), correct reverse-proxy
header trust, and (optionally) per-station ingest authentication.

## Secrets

Generate every secret with `openssl rand -hex 32` and supply them via the
environment (the production `docker-compose.yml` fails fast on unset values):

| Variable | Purpose |
|----------|---------|
| `JWT_SECRET` | JWT signing key (`EARTHSYNC_JWT_SECRET`) |
| `API_INGEST_KEY` | Shared station ingest key (`EARTHSYNC_API_INGEST_KEY`) |
| `DB_PASSWORD` | PostgreSQL/TimescaleDB password |
| `REDIS_PASSWORD` | Redis password |

At startup `config.validate_production_secrets()` rejects known placeholders and
any secret shorter than 32 bytes.

## Per-station ingest keys (optional)

By default all stations share `API_INGEST_KEY` and any station can submit data or
calibration for any `station_id`. To bind keys to stations, set
`STATION_API_KEYS` to a JSON object mapping `station_id -> key`:

```bash
STATION_API_KEYS='{"det-001":"<rand-hex>","det-002":"<rand-hex>"}'
```

When set:

- A request authenticated with a station's key may only ingest/calibrate **that**
  station; a mismatched path/body `station_id` is rejected with **403**.
- The shared `API_INGEST_KEY` keeps working as a station-unbound migration
  fallback (it may submit any `station_id`), so you can roll keys out gradually.

The map is passed through to the server in `docker-compose.yml` as
`EARTHSYNC_STATION_API_KEYS` (defaults to `{}`).

## TLS termination (nginx)

`web/nginx.conf` serves plaintext on `:80` out of the box for local/dev. The file
ships a **disabled-by-default** TLS scaffold. To enable HTTPS:

1. **Obtain a certificate + key.** Use a real CA cert (e.g. Let's Encrypt) in
   production. For local TLS testing:

   ```bash
   mkdir -p certs
   openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
     -keyout certs/privkey.pem -out certs/fullchain.pem \
     -subj "/CN=localhost"
   ```

2. **Mount the cert + key** into the `web` container and expose `443`. In
   `docker-compose.yml` under the `web` service:

   ```yaml
   ports:
     - "${CLIENT_PORT:-3080}:80"
     - "443:443"
   volumes:
     - ./certs/fullchain.pem:/etc/nginx/certs/fullchain.pem:ro
     - ./certs/privkey.pem:/etc/nginx/certs/privkey.pem:ro
   ```

   The nginx config expects the cert at `/etc/nginx/certs/fullchain.pem` and the
   key at `/etc/nginx/certs/privkey.pem`.

3. **Uncomment the TLS blocks** in `web/nginx.conf`:
   - the `return 301 https://$host$request_uri;` line in the `:80` server block
     (redirects all plaintext traffic to HTTPS), and
   - the entire `listen 443 ssl;` server block at the bottom of the file (which
     also sets `Strict-Transport-Security` / HSTS — only safe once HTTPS is live).

4. **Rebuild the web image** so the updated config is baked in
   (`docker compose build web`).

### Security headers

The `:80` (and the TLS) server block already sets, unconditionally:

- `server_tokens off` (no nginx version leak)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- a SPA `Content-Security-Policy` (`default-src 'self'`; `connect-src` also allows
  `ws:`/`wss:` for the live feed)

HSTS is set only in the TLS block (sending it over plaintext is unsafe).

### Access-log token scrubbing

The WebSocket endpoint accepts an optional JWT. The preferred transport is the
`Sec-WebSocket-Protocol` subprotocol header (`authorization, <JWT>`), which proxies
do **not** log. A deprecated `?token=<JWT>` query-string fallback also works; to keep
it from being written to disk, nginx uses a custom `log_format no_query` that logs
`$uri` (path only) instead of `$request` (which embeds the query string). Anonymous
(no-token) connections remain allowed — the data is public.

## Reverse-proxy header trust

The server trusts `X-Forwarded-*` only from `EARTHSYNC_TRUSTED_PROXIES`
(default `127.0.0.1`, `::1`) so the rate limiter and WS connection cap see the real
client IP rather than the proxy's. Set this to the actual proxy/CDN egress IPs when
fronting EarthSync with an external load balancer.
