# OOF Telemetry Catalog (Tables, Adapters, and Fields)

This reference summarizes what telemetry each standard OOF adapter produces, how records map into OOF's open schemas, and what data is intentionally excluded.

---

## 1. `siem.ocsf_event_log_activity` (OCSF v1.3.0 `class_uid = 1008`)

Every record uses `category_uid = 1`, `class_uid = 1008`, `activity_id = 99`, `type_uid = 100899`.
Common top-level columns: `time` (epoch ms), `time_dt` (UTC timestamp ms), `severity_id` (`0..6`), `severity`, `log_provider`, `log_name`, `message`, `metadata.*`, `device.*`, `actor.*`, `unmapped` (JSON).

| Adapter | `log_provider` | `log_name` | `metadata.original_event_uid` | `metadata.correlation_uid` | Key `unmapped` Fields | Dedupe / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `vector-journald` / `fluent-bit-journald` (journald) | `_TRANSPORT` (e.g. `journal`, `syslog`, `stdout`, `kernel`, `audit`) or `"systemd-journald"` | `_SYSTEMD_UNIT` -> `SYSLOG_IDENTIFIER` -> `_COMM` | `__CURSOR` | `TRACE_ID` / `OTEL_TRACE_ID` / `trace_id` | Remaining journald fields + `span_id` | `log_provider` is usually `_TRANSPORT`, not `"systemd-journald"`. Filter by `device.hostname`, `log_name`, or `device.os.name` when querying host logs. |
| `vector-journald` / `fluent-bit-journald` (OTLP) | `"opentelemetry"` | `scope.name` -> `resources["service.name"]` | `attributes["event.id"]` -> `span_id` | `trace_id` | `resource`, `attributes`, `span_id` | Unauthenticated local listener: sender `host.*`, `process.*`, `user.*` stay in `unmapped`, never in `device`/`actor`. |
| `vector-github-actions` (Webhook) | `"github-actions"` | `"<owner>/<repo>:<workflow>"` | `X-GitHub-Delivery` | `run_id` | `github_event`, `action`, `repository`, `workflow`, `job`, `run_id`, `run_number`, `run_attempt`, `job_id`, `status`, `conclusion`, `duration_ms`, `queue_duration_ms`, `is_self_hosted`, `is_fork_pr`, `alert_rule`, `html_url`, `dedupe_key` | `metadata.product.name = 'Vector'`. Dedupe webhook retries by `unmapped.job_id` (or `dedupe_key`). |
| `github-actions-direct` (Action) | `"github-actions"` | `"<owner>/<repo>:<workflow>"` | `<run_id>:<run_attempt>:<job>` | `OTEL_TRACE_ID` -> `run_id` | `github_event`, `repository`, `workflow`, `job`, `run_id`, `run_number`, `run_attempt`, `trigger_event`, `is_self_hosted`, `conclusion`, `duration_ms` | Separate from Webhook rows via `metadata.product.name` when both are enabled to prevent double-counting. |
| `cloudflare-audit-logs` | `"cloudflare-audit-logs"` | `"<resource_type>:<action_type>"` or `<action_type>` | Audit log `id` | — | `action_type`, `action_result` (bool), `action_info`, `resource_type`, `resource_id`, `actor_ip`, `actor_type`, `interface`, `owner_id`, `metadata` | Boundary overlap polling means duplicates can occur; always dedupe by `metadata.original_event_uid`. Failed actions map to `severity_id = 4` (`High`); destructive/security resources (`delete`, `revoke`, `token`, `waf`, `access`, `role`, `member`) map to `3` (`Medium`). |
| `vector-cloudflare-logpush` | `"cloudflare-logpush"` | `"cloudflare:<dataset>"` | `RayID` / `ClientRequestID` / event ID | `RayID` (when present) | `cloudflare_dataset` (`http_requests`, `firewall_events`, `dns_logs`, `access_requests`, `gateway_dns`), `request_host`, `edge_status`, `cache_status`, `waf_action`, `waf_source`, `waf_rule_id`, `client_ip`, `client_country`, `access_allowed`, `access_app_uid`, `policy_id`, `dns_query_name`, `resolver_decision` | Destination verification probes (`{"content":"tests"}`) are dropped at ingest. For `firewall_events`, separate enforced actions (`block`, `drop`, `challenge`, etc.) from `log`/`simulate`. |

---

## 2. `ai.genai_usage` (OpenTelemetry GenAI SemConv)

Privacy boundary: **`capture_content: none` by default** — prompts, completions, chain-of-thought (`thinking`), file contents, and tool arguments are stripped before shipping.

Top-level columns: `time` (epoch ms), `time_dt`, `event_name`, `operation_name`, `trace_id`, `span_id`, `session_id`, `status`, `error_type`, `duration_ms`, `service.{name,version,source_protocol}`, `host.{name,workspace,vcs_repository,vcs_ref}`, `gen_ai.{provider_name,request_model,response_model,finish_reason,tool_name,tool_decision,usage.{input_tokens,output_tokens,cache_read_tokens,cache_creation_tokens,reasoning_tokens,total_tokens,cost_usd}}`, `attributes` (JSON).

| Coding Agent | `service.name` | Ingestion Protocol | Key `event_name` Values | `operation_name` | Query Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `claude-code` | Authenticated OTLP/HTTP JSON (`127.0.0.1:4328/v1/logs`) | `claude_code.api_request`, `claude_code.api_error`, `claude_code.tool_result`, `claude_code.tool_decision`, `claude_code.user_prompt` | `chat`, `execute_tool`, `tool_decision`, `session` | Short names (`api_request`, etc.) are canonicalized with `claude_code.` prefix. |
| **Codex CLI** | `codex-cli` | Authenticated OTLP/HTTP JSON (`127.0.0.1:4328/v1/logs`) | `codex.api_request`, `codex.websocket_request`, `codex.sse_event`, `codex.websocket_event`, `codex.tool_result`, `codex.tool_decision`, `codex.conversation_starts` | `chat`, `execute_tool`, `tool_decision`, `session` | Emits both request rows (`api_request`/`websocket_request`) and stream usage rows (`sse_event`/`websocket_event`). Never count all `operation_name = 'chat'` rows as requests. |
| **Antigravity (`agy`)** | `antigravity` | Local JSONL (`transcript.jsonl`) | `antigravity.planner_response`, `antigravity.user_input` | `invoke_agent`, `session` | Multi-tool steps store the primary tool in `gen_ai.tool_name` and the full array in `attributes.tool_names`. |
| **Pi (`pi-coding-agent`)** | `pi` | Local JSONL (`sessions/**/*.jsonl`) | `pi.assistant_message`, `pi.session`, `pi.model_change` | `chat`, `session` | Includes `provider`, `model`, `usage`, `cost`, `stopReason`, and tool names only. |

---

## 3. `finops.focus_cost_and_usage` (FOCUS v1.0)

43 official FOCUS v1.0 columns; zero proprietary top-level fields.

| Provider | `ProviderName` | `ServiceName` Values | `Tags.cost_basis` | `BilledCost` / `EffectiveCost` vs `ListCost` | Key `Tags` Fields |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cloudflare** | `"Cloudflare"` | `"Cloudflare R2"`, `"Cloudflare Pipelines"` | `"list_price_estimate"` | `BilledCost = 0`, `EffectiveCost = 0`; `ListCost` holds list-price usage estimate (before free tier allowances) | `oof_collector`, `cost_basis`, `dataset`, `snapshot_ts_ms`, `snapshot_date`, `bucket` |
| **GitHub** | `"GitHub"` | `"GitHub Actions"`, `"GitHub Packages"`, `"GitHub Shared Storage"` | `"billed_usage"` | `BilledCost` / `EffectiveCost` = `netAmount`; `ListCost` = `grossAmount` | `oof_collector`, `cost_basis`, `dataset`, `snapshot_ts_ms`, `snapshot_date`, `organization`, `repository` |

---

## 4. Prometheus Time-Series Metrics (`prometheus-pull` + Exporters)

Metrics are intentionally separated from OCSF logs and scraped with strict `metric_relabel_configs` allowlists (`action: keep` on `__name__` + `action: labelkeep`).

| Adapter / Target | Default Metrics | Allowed Labels (Baseline) | Notes |
| :--- | :--- | :--- | :--- |
| `cloudflared` (`prometheus-pull`) | `cloudflared_tunnel_ha_connections` | `__name__`, `job` | `instance` is rewritten to logical job name; tunnel IDs, IPs, and edge locations are dropped. Always pair with `up`. |
| `cloudflare-graphql-exporter` | `cloudflare_zone_requests_total`, `cloudflare_zone_requests_cached`, `cloudflare_zone_requests_encrypted`, `cloudflare_zone_threats_total`, `cloudflare_zone_bandwidth_bytes`, `cloudflare_zone_bandwidth_cached_bytes`, `cloudflare_zone_requests_status_{2xx,3xx,4xx,5xx}`, `cloudflare_graphql_scrape_success`, `cloudflare_graphql_scrape_duration_seconds` | `__name__`, `job`, `zone` | Uses `httpRequests1mGroups` on Pro+ plans and `httpRequests1hGroups` on Free plans. Check `cloudflare_graphql_scrape_success == 1` before trusting zero values. |
