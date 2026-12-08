# OOF Query Patterns & Pitfalls

Apply these patterns whenever writing DuckDB SQL, Cloudflare Basin SQL, or PromQL against OOF telemetry.

---

## 1. DuckDB vs. Cloudflare Basin SQL Dialect

`unmapped` (OCSF), `attributes` (GenAI), and `Tags` (FOCUS) are stored as JSON columns. Extract fields using the syntax for your query engine:

| Operation | DuckDB SQL | Cloudflare Basin SQL |
| :--- | :--- | :--- |
| Extract string | `json_extract_string(unmapped, '$.key')` | `json_get_str(unmapped, 'key')` |
| Extract integer | `TRY_CAST(json_extract(unmapped, '$.key') AS BIGINT)` | `json_get_int(unmapped, 'key')` |
| Extract float | `CAST(json_extract(unmapped, '$.key') AS DOUBLE)` | `json_get_float(unmapped, 'key')` |
| Extract boolean | `CAST(json_extract(unmapped, '$.key') AS BOOLEAN)` | `json_get_bool(unmapped, 'key')` |
| Check JSON key exists | `json_extract(unmapped, '$.key') IS NOT NULL` | `json_get(unmapped, 'key') IS NOT NULL` |

---

## 2. Mandatory Deduplication & Anti-Double-Count Rules

### A. GitHub Actions (`siem.ocsf_event_log_activity`)
- **Why**: GitHub webhooks can be redelivered, and deployments using both `vector-github-actions` (Webhook) and `github-actions-direct` (Action) emit two streams for the same job.
- **Pattern**:
  1. Partition or filter by `metadata.product.name` so Webhook (`'Vector'`) and Direct Action rows are never summed together.
  2. For Webhook `workflow_job` rows, deduplicate by `(metadata.product.name, TRY_CAST(json_extract(unmapped, '$.job_id') AS BIGINT))` keeping `ROW_NUMBER() ... ORDER BY time DESC = 1`.

### B. Cloudflare Account Audit Logs (`siem.ocsf_event_log_activity`)
- **Why**: Checkpointed polling uses an overlap window (`DEFAULT_OVERLAP_MS = 5000`) to avoid missing boundary events.
- **Pattern**: Deduplicate by `metadata.original_event_uid` (`PARTITION BY metadata.original_event_uid ORDER BY time DESC`, keep `rn = 1`).

### C. FOCUS Cost & Usage (`finops.focus_cost_and_usage`)
- **Why**: Daily or manual reruns append new snapshots for the same billing day, and Cloudflare analytics uses `list_price_estimate` while GitHub Billing uses `billed_usage`.
- **Pattern**:
  1. Extract `charge_day = DATE_TRUNC('day', ChargePeriodStart)`, `snapshot_ts_ms = COALESCE(TRY_CAST(json_extract(Tags, '$.snapshot_ts_ms') AS BIGINT), 0)`, `dataset = COALESCE(json_extract_string(Tags, '$.dataset'), ServiceName)`, and `cost_basis = COALESCE(json_extract_string(Tags, '$.cost_basis'), 'billed_usage')`.
  2. Keep only rows matching `MAX(snapshot_ts_ms)` per `(ProviderName, BillingAccountId, dataset, charge_day)`.
  3. Never sum `billed_usage` and `list_price_estimate` rows into a single total without grouping by `cost_basis`.

### D. AI Coding Agents (`ai.genai_usage`)
- **Why**: Codex emits both request (`codex.api_request`, `codex.websocket_request`) and stream usage (`codex.sse_event`, `codex.websocket_event`) rows; tool approval (`*.tool_decision`) is separate from tool execution (`*.tool_result`).
- **Pattern**:
  - Count requests conditionally on `event_name IN ('claude_code.api_request', 'claude_code.api_error', 'codex.api_request', 'codex.websocket_request', 'pi.assistant_message', 'antigravity.planner_response')`.
  - Average HTTP/turn latency separately from `codex.websocket_request` send latency.
  - For tool metrics, filter `operation_name = 'execute_tool' AND event_name NOT IN ('codex.tool_decision', 'claude_code.tool_decision') AND gen_ai.tool_name IS NOT NULL`.

---

## 3. Cross-Table Correlation (AI <-> Host SIEM / APM)

Join coding-agent actions or OTLP spans with host OCSF logs via `trace_id`:

```sql
SELECT
  u.time_dt AS ai_time,
  u.service.name AS agent,
  u.gen_ai.tool_name,
  s.time_dt AS host_time,
  s.device.hostname AS host,
  s.log_name,
  s.severity,
  s.message
FROM ai.genai_usage AS u
INNER JOIN siem.ocsf_event_log_activity AS s
  ON u.trace_id = s.metadata.correlation_uid
WHERE u.trace_id IS NOT NULL
ORDER BY u.time DESC
LIMIT 200;
```

---

## 4. Estimating Ingestion Volume & Log Explosions

When investigating Basin / R2 ingestion cost spikes, inspect approximate payload volume by `log_provider`, `device.hostname`, and `log_name`:

```sql
SELECT
  log_provider,
  device.hostname AS host,
  log_name,
  COUNT(*) AS event_count,
  ROUND(SUM(
    COALESCE(LENGTH(message), 0) + COALESCE(LENGTH(CAST(unmapped AS VARCHAR)), 0)
  ) / 1048576.0, 4) AS approx_payload_mib
FROM siem.ocsf_event_log_activity
WHERE class_uid = 1008
GROUP BY 1, 2, 3
ORDER BY approx_payload_mib DESC, event_count DESC
LIMIT 50;
```

---

## 5. Prometheus PromQL Idioms Under Strict Allowlists

Because OOF's `prometheus-pull` drops unallowlisted metrics and labels:

1. **Always check scrape health first**:
   ```promql
   up
   ```
2. **Distinguish genuine `0` from scrape failure or missing metric**:
   ```promql
   (cloudflared_tunnel_ha_connections == 0) and on(job) (up == 1)
   ```
3. **Check GraphQL exporter health before trusting zone zeroes**:
   ```promql
   cloudflare_graphql_scrape_success == 0
   ```
4. **Use `rate()` / `increase()` on `*_total` counters, not raw counter values**:
   ```promql
   sum by (job, component_id, error_type) (increase(vector_component_errors_total[15m])) > 0
   ```
5. **Check eBPF / pipeline blind spots (dropped events)**:
   ```promql
   sum by (instance) (increase(tetragon_ringbuf_perf_event_lost_total[15m])) > 0
   ```
6. **Verify allowed labels before grouping**: `metric_relabel_configs` (`action: labelkeep`) removes labels not on the allowlist. If a `by (...)` query collapses into a single empty series, inspect the target's `labelkeep` regex.
