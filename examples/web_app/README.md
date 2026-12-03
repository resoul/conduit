# `web_app` Example

Full-stack multi-module Conduit web service combining HTTP routing, JWT guards, cookies & forms, multipart uploads, database models/migrations, `.env` loading, durable cache/WAL locks, and declarative `app` lifecycle.

## Files

- `config.cdt` — `WebConfig` / `ServiceConfig`, `.env` loader (`env.load_dotenv`), `@validation.regex`
- `db.cdt` — `User` `@db.table` model, `migration`s, declarative `query`, PostgreSQL/MySQL `cdt.db` demo
- `uploads.cdt` — `req.form()`, `http.cookie()` / `set_cookie` / `clear_cookie` / `req.cookie()`, `req.multipart()` + `path.safe_join` + `fs.write_bytes`
- `main.cdt` — `AuthApi` router (`compress`, `rate_limit`), `guard require_jwt`, `app WebService`, offline self-test, live `serve` / `db` entrypoints
- `docker-compose.yml` — optional local PostgreSQL & MariaDB containers

## Commands

Run type checks and built-in self-test:

```bash
conduit check examples/web_app/main.cdt
conduit run examples/web_app/main.cdt
```

Inspect routes & OpenAPI 3.0.3 schema:

```bash
conduit routes examples/web_app/main.cdt
conduit openapi examples/web_app/main.cdt --server http://127.0.0.1:8080
```

Run live server under capability sandbox:

```bash
JWT_SECRET="0123456789abcdef0123456789abcdef" \
AUTH_EMAIL="ada@conduit.dev" \
AUTH_PASSWORD_HASH="<argon2id-hash>" \
conduit run --sandbox \
  --allow-net=127.0.0.1:8080 \
  --allow-read=.env,/tmp/conduit_web_app_live \
  --allow-write=/tmp/conduit_web_app_live \
  --allow-env=JWT_SECRET,AUTH_EMAIL,AUTH_PASSWORD_HASH,AUTH_ROLE,SERVICE_NAME,PORT,BIND_ADDR \
  examples/web_app/main.cdt -- serve
```
