# `cdt.metrics`

Zero-dependency process-wide **Prometheus metrics registry** (text exposition format `0.0.4`) with lock-free unlabeled counters/gauges, labeled metric series, configurable histograms, strict name/label validation, and cardinality bounds.

```conduit
import * as metrics from "cdt.metrics"

export func main() -> Void | metrics.MetricsError {
    reqs := metrics.counter("jobs_processed_total", "Total background jobs processed")?
    depth := metrics.gauge("queue_depth", "Current pending items")?
    lat := metrics.histogram("job_duration_seconds", "Job duration in seconds", [0.01, 0.05, 0.25, 1.0])?

    reqs.inc(Map.from([("kind", "email")]))?
    reqs.add(2, Map.from([("kind", "email")]))?
    depth.set(5)?
    depth.dec()?
    lat.observe(0.032, Map.from([("kind", "email")]))?

    print(metrics.render())
}
```

## Module Functions

| Function | Signature | Description |
| :--- | :--- | :--- |
| `counter` | `metrics.counter(name: String, help?: String) -> Counter \| MetricsError` | Registers or retrieves a monotonic counter by `name`. Re-registering with a different metric type returns `MetricsError(kind: "type_conflict", ...)`. |
| `gauge` | `metrics.gauge(name: String, help?: String) -> Gauge \| MetricsError` | Registers or retrieves a gauge by `name`. |
| `histogram` | `metrics.histogram(name: String, help?: String, buckets?: [Float]) -> Histogram \| MetricsError` | Registers or retrieves a histogram (defaults to HTTP latency buckets `[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]`). Bucket bounds must be finite and strictly increasing (`"invalid_buckets"`). |
| `render` | `metrics.render() -> String` | Renders all registered metrics in Prometheus exposition format (`version=0.0.4`). |
| `reset` | `metrics.reset() -> Void` | Clears all registered metrics from the process registry. |

## Methods

| Type | Method | Signature | Description |
| :--- | :--- | :--- | :--- |
| `Counter` | `inc` | `c.inc(labels?: Map<String, String>) -> Void \| MetricsError` | Increments by `1`. |
| `Counter` | `add` | `c.add(n: Float \| Int, labels?: Map<String, String>) -> Void \| MetricsError` | Increments by finite non-negative `n` (`n < 0` returns `"invalid_value"`). |
| `Gauge` | `set` | `g.set(v: Float \| Int, labels?: Map<String, String>) -> Void \| MetricsError` | Sets gauge to finite value `v`. |
| `Gauge` | `inc` / `dec` | `g.inc(labels?)` / `g.dec(labels?) -> Void \| MetricsError` | Increments or decrements by `1`. |
| `Gauge` | `add` | `g.add(delta: Float \| Int, labels?: Map<String, String>) -> Void \| MetricsError` | Adds finite signed `delta`. |
| `Histogram` | `observe` | `h.observe(v: Float \| Int, labels?: Map<String, String>) -> Void \| MetricsError` | Observes finite value `v`, updating cumulative `_bucket` counts, `_sum`, and `_count`. |

## Validation & Cardinality Guardrails

* Metric and label names must match `[a-zA-Z_][a-zA-Z0-9_]*` (`1..=128` bytes).
* Label names starting with `__` are reserved and rejected (`"invalid_label"`), and `"le"` is reserved on histograms.
* Label values and `# HELP` lines are automatically escaped per Prometheus `0.0.4` rules.
* Each metric caps distinct label combinations at `4096` series (`"cardinality_limit"`) to prevent unbounded memory growth.

## Built-in HTTP & `app` Metrics

Enabling `metrics "/metrics"` on a `router` or `app` automatically exposes `metrics.render()` as `text/plain; version=0.0.4; charset=utf-8` and records:
* `http_requests_total{method,path,status}` (using route patterns such as `"/users/:id"`, `"/assets/*"`, `"__unmatched__"`, or `"__middleware__"` to keep cardinality bounded)
* `http_request_duration_seconds` (`_bucket`, `_sum`, `_count`)
* `http_in_flight_requests`
* `http_rejected_total{reason}` (`"max_conns"`, `"max_conns_per_ip"`, `"queue_full"`, `"rate_limit"`, `"overload"`, `"bad_request"`, `"handler_error"`)

## Built-in Task & `app` Shutdown Metrics

* `conduit_tasks_active` — Gauge of currently active runtime tasks (`spawn`, cron job executions, WebSocket handler tasks).
* `conduit_tasks_completed_total`, `conduit_tasks_cancelled_total`, `conduit_tasks_rejected_total` — Counters for finished, cancelled/aborted, and `CONDUIT_MAX_TASKS`/OS-spawn-rejected tasks.
* `conduit_app_shutdown_tasks_unfinished_total` — Counter incremented when `app` shutdown hits the bounded join cleanup reserve with tasks still unfinished.

## Built-in gRPC Metrics

* `conduit_grpc_connections_active`, `conduit_grpc_streams_active` — Gauges of active HTTP/2 gRPC connections and in-flight streams.
* `conduit_grpc_requests_total{service,method,status}` — Counter of completed gRPC calls (bounded to schema `service`/`method` names and gRPC status codes; never carries task/request IDs or dynamic `:path` strings).
* `conduit_grpc_request_duration_seconds{service,method}` — Histogram of gRPC RPC durations.
* `conduit_grpc_shutdown_workers_unfinished_total` — Counter incremented when gRPC server shutdown hits its cleanup deadline with worker threads still running.
