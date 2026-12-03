# `worker_queue` Example

Multi-module Redis queue & background worker pool demonstrating `cdt.redis`, declarative `worker` pools, `cdt.chan`, Lua distributed locks, Thompson NFA `cdt.regex`, `@validation.regex`, and `cdt.fs` batch file utilities (`glob`, `walk`, `copy`, `create_temp_dir`).

## Files

- `jobs.cdt` — `Job` validation model, `JobPayload` tagged union, `cdt.regex` secret redaction & ticket extraction, `cdt.fs` file archiving
- `main.cdt` — `PayloadWorker`, `cdt.chan` fan-out, `cdt.redis` queues/locks, `defer r.close()`
- `docker-compose.yml` — optional Redis 7 container

## Commands

Run type checks:

```bash
conduit check examples/worker_queue/main.cdt
```

Run live worker against local Redis:

```bash
docker compose -f examples/worker_queue/docker-compose.yml up -d
conduit run --sandbox --allow-net=127.0.0.1:16379 --allow-env=REDIS_URL examples/worker_queue/main.cdt
```
