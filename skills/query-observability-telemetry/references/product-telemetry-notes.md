# Product & Platform Telemetry Notes

This reference captures practical product-specific knowledge about log formats, systemd units/subsystems, noise characteristics, and useful metrics across platforms commonly integrated with OOF.
Use this alongside [telemetry-catalog.md](./telemetry-catalog.md) and any environment-specific overlay catalog.

---

## 1. IncusOS (`systemd-journal-upload` -> OCSF `1008`)

IncusOS is an immutable Linux OS appliance running Incus. It exports logs via `systemd-journal-upload` using the **systemd Journal Export Format (`application/vnd.fdo.journal`)**, which streams both text `KEY=VALUE` lines and length-prefixed binary fields over HTTP (`Transfer-Encoding: chunked`).

### Key Journal Fields Preserved
- Timestamps: `_SOURCE_REALTIME_TIMESTAMP` (microseconds) -> `__REALTIME_TIMESTAMP` -> receiver `now()`
- Identity & process: `_HOSTNAME`, `_MACHINE_ID`, `_BOOT_ID`, `_SYSTEMD_UNIT`, `SYSLOG_IDENTIFIER`, `_TRANSPORT`, `_PID` / `SYSLOG_PID`, `_UID`, `_COMM`, `_EXE`, `_CMDLINE`
- Severity & locator: `PRIORITY` (`0..7`), `SYSLOG_FACILITY`, `__CURSOR`

### Common IncusOS Units & Log Types (`log_name`)
| Unit / Identifier | What It Covers | What to Look For |
| :--- | :--- | :--- |
| `incus-osd.service` | IncusOS management daemon (OS config, API, storage/network reconciliation, automatic OS updates, A/B slot switches) | Update download/apply status, maintenance-window reboots, API/TLS auth errors, provider registration issues |
| `incus.service` / `incusd` | Incus hypervisor & container/VM lifecycle daemon | Instance start/stop/crash, QEMU/LXC runtime errors, proxy device forwarding, backup/snapshot operations |
| `systemd-networkd.service` | Host NICs, bridges, VLANs, macvlan, DHCP/static addressing | Link carrier up/down, DHCP lease changes, route flaps |
| `systemd-resolved.service` | Host DNS resolution | Upstream DNS timeouts, DNSSEC validation failures |
| `systemd-timesyncd.service` | NTP clock sync | Clock skew warnings (important for TLS and etcd/cluster sync) |
| `systemd-journal-upload.service` | Log forwarder itself | Connection refused/TLS errors to the log receiver (indicates telemetry gaps) |
| `kernel` / ZFS (`zed`, kernel `zfs` messages) | Kernel, storage I/O, ZFS pool health, hardware errors | ZFS scrub/pool degraded alerts, I/O errors, OOM killer, NIC driver resets |
| `audit` / `systemd-logind` / security daemons | Host security & hardware attestation (TPM/Secure Boot) | Unexpected boot/attestation errors or hardware failures |

### Operational Pitfalls
- **Historical backfill on reconnect**: `systemd-journal-upload` may replay older journal entries after a cursor reset or fresh receiver deployment. Dropping events older than the SIEM retention window (e.g. 30 days) prevents unbounded historical backfill.
- **macvlan host-to-guest isolation**: When a guest VM/container shares a physical NIC via `macvlan`, the IncusOS host cannot route directly to the guest over that NIC; host journal shipping must target an address reachable from the host (such as another node or a dedicated bridge/VLAN).

---

## 2. Talos Linux (TCP JSON Logs -> OCSF `1008`)

Talos Linux is an immutable, API-driven Kubernetes OS with no SSH or traditional shell. Nodes stream structured JSON logs over TCP (`talos-time`, `talos-level`, `talos-service`, `msg`, `host`).

### Common `talos-service` Values (`log_name`)
| Service | What It Covers | What to Look For |
| :--- | :--- | :--- |
| `machined` | Core Talos system daemon & gRPC Machine API | Config applies, upgrades, reboots, mutating API calls, disk/mount errors |
| `kubelet` | Kubernetes node agent | Pod sandbox/CNI failures, image pull errors, eviction/pressure events, volume mount errors |
| `etcd` | Control-plane distributed key-value store | Leader elections, slow disk/fsync warnings, peer connectivity loss, quota alarms |
| `apid` / `trustd` | Talos API proxy & PKI/certificate authority | Certificate rotation, mTLS auth failures, node join issues |
| `udevd` / `kernel` | Device management and kernel events | Disk/NIC attach/detach, iSCSI/storage errors, OOM kills |
| `auditd` | Linux kernel audit subsystem | `type=SYSCALL`, `type=EXECVE`, and security-relevant audit records |

### Noise Characteristics
- **Read-only `machined` gRPC polling**: Tools such as `talosctl dashboard` or monitoring poll read-only endpoints (`Processes`, `ServiceList`, `LoadAvg`, `DiskStats`, `Memory`, `CPUFreqStats`, `SystemStat`, `CPUInfo`, `NetworkDeviceStats`) at high frequency. Filtering benign `info`/`debug` `unary Success` lines for these read-only methods keeps storage lean while preserving errors and all mutating/sensitive APIs.
- **`auditd` `type=EOE`**: End-of-event delimiter lines carry no standalone value; dropping `type=EOE` while keeping `SYSCALL` and other audit types significantly reduces volume.

---

## 3. Kubernetes (Events & API Server Audit Logs -> OCSF `1008`)

### Kubernetes Events
- **Structure**: `type` (`Normal` / `Warning`), `reason` (`Scheduled`, `Pulled`, `BackOff`, `FailedScheduling`, `OOMKilled`, `Unhealthy`, etc.), `namespace`, `involvedObject` (`Kind/Name`), `message`.
- **Severity normalization**: `Normal` -> `Informational (1)`, `Warning` -> `Medium (3)`, and critical crash/failure reasons (`OOM`, `BackOff`, `Failed`) are commonly escalated to `High (4)`.
- **Limitation**: Kubernetes Events are ephemeral in etcd (default TTL ~1 hour) and are rate-limited/aggregated by the API server, so shipping them to Iceberg provides durable history.

### Kubernetes API Server Audit Log
- **Metadata-only audit policy**: Production OOF deployments typically log at `Metadata` level (never `Request` or `RequestResponse` for `secrets`/tokens) so secret payloads are never written to disk or shipped to Basin.
- **Key fields**: `stageTimestamp` / `requestReceivedTimestamp`, `auditID` (mapped to `metadata.original_event_uid`), `verb`, `user.username` (`actor.user.name`), `objectRef.{namespace,resource,subresource,name,apiGroup}`, `responseStatus.code`.
- **High-signal hunting targets**:
  - `subresource` in `('exec', 'attach', 'portforward')` -> interactive container access (`High`).
  - `responseStatus.code` in `(401, 403)` or `>= 500` -> auth denials or API server errors.
  - `apiGroup` in `('rbac.authorization.k8s.io', 'admissionregistration.k8s.io')` or `resource = 'secrets'` -> privilege/policy changes and secret access (`Medium`).
  - `verb` in `('delete', 'deletecollection')` -> destructive changes (`Low`+).

---

## 4. Linux `systemd-journald` & Tailscale

- **`log_provider` dispersion**: `vector-journald` and `fluent-bit-journald` set `log_provider` from `_TRANSPORT` (`journal`, `syslog`, `stdout`, `kernel`, `audit`, `driver`) and fall back to `"systemd-journald"` only when `_TRANSPORT` is absent. Never filter Linux host logs exclusively with `WHERE log_provider = 'systemd-journald'`; filter by `device.hostname`, `device.os.name = 'Linux'`, or `log_name` (`_SYSTEMD_UNIT` / `SYSLOG_IDENTIFIER`).
- **Authentication & privilege hunting**: Look at `log_name IN ('sshd.service', 'ssh.service', 'sshd', 'sudo', 'su')` or `actor.process.name IN ('sshd', 'sudo', 'su')`, plus `actor.user.uid = '0'` with non-null `actor.process.cmd_line`.
- **Tailscale chatter**: `tailscaled.service` emits frequent `PRIORITY 6/7` (`Informational`) messages containing `magicsock: new contact` during normal peer endpoint discovery; dropping only those informational lines preserves warnings, errors, and state transitions.

---

## 5. Router Syslog (RFC 3164 / RFC 5424 / Asuswrt)

- **Hostname-omitted RFC 3164 (Asuswrt quirk)**: Many consumer/prosumer routers (notably Asuswrt) send `<PRI>Mon DD HH:MM:SS app[pid]: msg` **without a hostname field**. Standard RFC 3164 parsers misread `app[pid]` as the hostname unless a hostname-omitted fallback regex is used.
- **Timestamp caveat**: RFC 3164 timestamps omit year and timezone; collectors typically preserve the raw string in `metadata.original_time` and use receive time (`now()`) for `time`/`time_dt` unless RFC 5424 versioned timestamps (`<PRI>1 ...`) are present.
- **Common router `log_name` (appname) values**:
  - `dnsmasq` / `dnsmasq-dhcp`: DHCP leases, DNS forwarding issues
  - `kernel`: WAN/LAN link up/down, firewall drops, hardware/driver events
  - `wlceventd` / `hostapd`: Wi-Fi client associations, disassociations, auth failures
  - `rc_service` / `watchdog`: WAN reconnects, service restarts, firmware events
  - `dropbear` / `sshd`: Router admin SSH logins
- **Credential redaction**: Router logs can occasionally include `wpa_passphrase`, `psk`, or PPPoE/DDNS credentials; redaction in VRL should cover `wpa_passphrase` and `psk` in addition to generic `token`/`password`/`secret` patterns.

---

## 6. Cloudflare Telemetry (Audit, Logpush, GraphQL, `cloudflared`)

- **Plan-dependent availability**:
  - `cloudflare-audit-logs`: Available on **all plans** (including Free).
  - `cloudflare-graphql-exporter`: Pro+ plans support `httpRequests1mGroups` (1-minute granularity); Free plans require `httpRequests1hGroups` (hourly granularity, `window >= 60m`).
  - `vector-cloudflare-logpush`: Requires a Cloudflare plan with Logpush enabled.
- **WAF action semantics (`firewall_events`)**: Always distinguish enforced actions (`block`, `drop`, `connectionclose`, `challenge`, `managed_challenge`, `jschallenge`, `l7ddos`) from passive `log`/`simulate` matches.
- **Tunnel health (`cloudflared`)**: `cloudflared_tunnel_ha_connections` normally reports `4` (4 redundant edge connections). Always combine with `up == 1` to distinguish "0 active connections" from "exporter unreachable / scrape failed".

---

## 7. AI Coding Agents (`ai.genai_usage`)

- **Codex CLI dual-event structure**: Codex emits request lifecycle events (`codex.api_request` for HTTP, `codex.websocket_request` for WebSocket send) **alongside** streaming usage events (`codex.sse_event`, `codex.websocket_event`). Counting all `operation_name = 'chat'` rows will double-count requests, and averaging `duration_ms` across HTTP and WebSocket events mixes full response latency with WebSocket frame send latency.
- **Tool approval vs. execution**: Both Claude Code and Codex emit `*.tool_decision` (permission/approval) separately from `*.tool_result` (actual execution). Exclude `tool_decision` when measuring tool call volume, failure rate, and latency.
- **Multi-tool steps (Antigravity)**: A single `antigravity.planner_response` step can invoke multiple tools; `gen_ai.tool_name` holds the primary tool while `attributes.tool_names` holds the full list.
- **Privacy boundary**: Under `capture_content: none`, you can investigate token/cost spikes, model mix, latency, error rates, session duration, workspace/repo, and tool failure rates—not prompt text or command arguments.

---

## 8. Kubernetes Security & CI Prometheus Metrics (Allowlist Pattern)

When scraping cluster components into a lightweight local Prometheus TSDB, keep cardinality bounded by allowlisting only high-signal metrics and low-cardinality labels:

| Component | High-Signal Metrics | Typical Investigation Use |
| :--- | :--- | :--- |
| **CoreDNS** | `coredns_dns_requests_total`, `coredns_dns_responses_total` (`rcode`), `coredns_panics_total` | `NXDOMAIN`/`SERVFAIL` spikes, DNS saturation, resolver panics |
| **Cilium Hubble** | `hubble_drop_total` (`reason`, `protocol`, `direction`), `hubble_policy_verdicts_total` (`verdict`), `hubble_dns_responses_total` (`rcode`), `hubble_tcp_flags_total` | NetworkPolicy drops, unexpected egress blocks, L4/DNS anomalies |
| **Tetragon (eBPF)** | `tetragon_events_total`, `tetragon_policy_events_total` (`policy`, `namespace`), `tetragon_ringbuf_perf_event_lost_total`, `tetragon_errors_total` | Runtime security policy hits (`TracingPolicy`), eBPF ring-buffer drops (blind spots) |
| **Trivy Operator** | `trivy_image_vulnerabilities` (`severity`), `trivy_resource_configaudits`, `trivy_role_rbacassessments`, `trivy_cluster_rbacassessments`, `trivy_image_exposedsecrets` | Critical/High CVE count by namespace/workload, exposed secrets, RBAC/config regressions |
| **GitHub Actions ARC** | `gha_assigned_jobs`, `gha_running_jobs`, `gha_registered_runners`, `gha_desired_runners`, `gha_idle_runners`, `gha_busy_runners`, `controller_runtime_reconcile_errors_total` | Runner scale-set saturation, stuck queued jobs, controller reconciliation failures |
| **Vector (collector health)** | `vector_component_received_events_total`, `vector_component_sent_events_total`, `vector_component_errors_total`, `vector_buffer_events` | Telemetry pipeline drops, Basin sink HTTP errors, buffer backpressure |
