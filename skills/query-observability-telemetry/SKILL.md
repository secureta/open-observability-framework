---
name: query-observability-telemetry
description: >-
  Use this skill when investigating incidents, hunting security events, analyzing
  CI/CD, AI coding-agent usage, FinOps costs, or querying logs and Prometheus
  metrics collected with the Open Observability Framework (OOF).
---

# Query & Investigate Open Observability Telemetry

Use this skill to translate an operational or security question into accurate SQL (DuckDB / Cloudflare Basin SQL) or PromQL queries against OOF's three Apache Iceberg tables and local Prometheus TSDB without hitting double-counting, schema, or filtering pitfalls.

## Core Data Stores

| Store | Schema / Standard | Typical Retention | What Lives Here |
| :--- | :--- | :--- | :--- |
| `siem.ocsf_event_log_activity` | OCSF v1.3.0 `Event Log Activity` (`class_uid = 1008`, `activity_id = 99`) | Short-to-medium (e.g. 30d) | Host `systemd-journald`, OTLP logs, GitHub Actions webhooks/direct events, Cloudflare Audit Logs, Cloudflare Logpush, plus custom platform logs (Talos, Kubernetes, IncusOS, Router Syslog) |
| `ai.genai_usage` | OpenTelemetry GenAI SemConv (`capture_content: none`) | Short-to-medium (e.g. 30d) | Metadata-only coding-agent usage (Claude Code, Codex CLI, Antigravity, Pi): tokens, estimated cost, latency, tool calls, session/repo metadata |
| `finops.focus_cost_and_usage` | FOCUS v1.0 (43 standard columns) | Longer (e.g. 90d+) | Daily/periodic billing & usage snapshots for Cloudflare (R2, Pipelines) and GitHub (Actions, Packages, Shared Storage) |
| Local Prometheus TSDB | Prometheus `/metrics` with strict metric & label allowlists | Short (e.g. 15d) | Time-series operational metrics (`up`, `cloudflared`, Cloudflare GraphQL Analytics, CoreDNS, Cilium Hubble, Tetragon, Trivy Operator, ARC, Vector) |

## Investigation Workflow

1. **Identify the right store and source first**
   - Read [references/telemetry-catalog.md](./references/telemetry-catalog.md) to check which table, `log_provider`, `log_name`, and `unmapped` / `attributes` / `Tags` keys correspond to the target signal.
   - If the deployment has an environment-specific overlay catalog (custom `log_provider` names, noise filters, retention overrides, or Prometheus allowlists), read that overlay before assuming a missing log means nothing happened.

2. **Check product-specific log structure and noise characteristics**
   - Read [references/product-telemetry-notes.md](./references/product-telemetry-notes.md) when investigating a specific platform or product (Linux `systemd-journald`, IncusOS, Talos Linux, Kubernetes Events / API Audit, Router Syslog / Asuswrt, Cloudflare, AI Coding Agents, or K8s security/CI metrics).
   - Verify whether high-volume benign chatter (e.g. Tailscale `magicsock: new contact`, Talos `machined` read-only polling, `auditd` `type=EOE`) is dropped at collection time.

3. **Apply mandatory query safeguards before running SQL or PromQL**
   - Read [references/query-patterns.md](./references/query-patterns.md) before writing or modifying queries.
   - Always apply:
     - **Deduplication** where retries/re-polls occur (GitHub Actions `unmapped.job_id`, Cloudflare Audit `metadata.original_event_uid`, FOCUS latest `Tags.snapshot_ts_ms`).
     - **Double-count prevention** for `ai.genai_usage` (separate Codex `api_request`/`websocket_request` from `sse_event`/`websocket_event`; exclude `tool_decision` from tool execution counts).
     - **Cost-basis separation** for FOCUS (`billed_usage` vs. `list_price_estimate`).
     - **SQL dialect parity** (DuckDB `json_extract_string(col, '$.k')` vs. Basin SQL `json_get_str(col, 'k')`).
     - **Prometheus zero vs. scrape-failure distinction** (`(metric == 0) and on(job) (up == 1)`).

4. **Start from tested query templates**
   - Reuse existing queries under [adapters/storage/cloudflare-basin-iceberg/queries/](../../adapters/storage/cloudflare-basin-iceberg/queries/):
     - Host SIEM & APM trace pivot: `siem_hunting.sql`
     - GitHub Actions CI & security alerts: `github_actions_monitoring.sql` / `.basin.sql`
     - Cloudflare Audit & Logpush: `cloudflare_monitoring.sql` / `.basin.sql`
     - AI coding-agent usage & SIEM pivot: `ai_coding_agents.sql`
     - FinOps & ingestion volume drivers: `finops_monitoring.sql` / `.basin.sql`

## Symptom-to-Store Quick Map

| Question / Symptom | Primary Store | Key Filter / Starting Point |
| :--- | :--- | :--- |
| Host service crash, SSH/sudo auth, kernel error | `siem.ocsf_event_log_activity` | `severity_id >= 3` and `log_name` / `actor.process.name` (do not assume `log_provider = 'systemd-journald'`; check `_TRANSPORT` values too) |
| CI job failure, slow queue, security alert | `siem.ocsf_event_log_activity` | `log_provider = 'github-actions'`, separate `metadata.product.name`, dedupe by `unmapped.job_id` |
| Cloudflare config change or failed admin action | `siem.ocsf_event_log_activity` | `log_provider = 'cloudflare-audit-logs'`, dedupe by `metadata.original_event_uid` |
| Edge HTTP 5xx, WAF blocks, Access denials | `siem.ocsf_event_log_activity` | `log_provider = 'cloudflare-logpush'`, filter `unmapped.cloudflare_dataset` |
| Tunnel down vs. metrics scrape broken | Prometheus TSDB | `up` and `(cloudflared_tunnel_ha_connections == 0) and on(job) (up == 1)` |
| AI coding-agent token/cost/tool failure | `ai.genai_usage` | Group by `service.name`, `gen_ai.provider_name`, model; exclude `tool_decision` |
| Correlate AI agent action with host activity | `ai.genai_usage` JOIN `siem.ocsf_event_log_activity` | `u.trace_id = s.metadata.correlation_uid` |
| Cloud/CI bill spike or log volume explosion | `finops.focus_cost_and_usage` + `siem.ocsf_event_log_activity` | Latest `Tags.snapshot_ts_ms` per `(ProviderName, BillingAccountId, dataset, charge_day)`; payload size by `log_provider` |
