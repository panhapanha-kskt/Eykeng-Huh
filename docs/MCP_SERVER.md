# ARTEX MCP Stdio Server (`artex-mcp-server`)

`cmd/artex-mcp-server` exposes a running ARTEX instance over the Model Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs can inspect tasks, coverage, findings, egress posture, traffic evidence, and reports; steer agents; update findings; and run scope-checked HTTP probes through ARTEX's recording proxy — all via ARTEX's authenticated HTTP API.

The intended use is: an MCP client (for example Claude Code) runs as the operator-reasoning layer on top of ARTEX. ARTEX keeps control of the sandboxed execution, the evidence store, and every approval gate.

## Build

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

## Configuration

| Environment variable | Required | Description |
| --- | --- | --- |
| `ARTEX_URL` | Yes | Base `http://` or `https://` URL of the ARTEX server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Recommended | Operator Bearer JWT sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. Expires with the operator session; refresh it by signing in again at `POST /api/auth/login` and restart the MCP client so the new value is read. |

## Security Boundaries

- **No approval bypass.** Target-gate and command-intercept approvals stay human-only in the ARTEX Web UI. `/api/intercept/pending/{id}/decide`, `always-allow`, `batch-decide`, and `/api/target-gate/exemptions` are deliberately not wrapped.
- **No redirect following.** HTTP redirects are refused so the Bearer token cannot leak to another origin.
- **Strict ID validation.** `task_id`, `intent_id`, and `finding_id` must be positive integers before constructing API paths.
- **Bounded payloads.** JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB; `artex_replay_request` carries a 90 s per-call timeout to cover the server-side 60 s replay deadline.
- **Scope-gated replay.** `artex_replay_request` fetches `GET /api/tasks/{id}/scope` first (with a 2 s fail-closed cache) and refuses any URL whose host is not covered by an operator-approved `root_domain`, `subdomain`, `ip`, or `cidr` row. A successful `artex_add_task_scope` invalidates the cache. This is a client-side guard on top of the operator credential, matching the server-side comment on `/api/traffic/replay` that says any agent path must go through the task's scope.
- **Header-smuggling refusal.** `artex_replay_request` rejects CR/LF/NUL and non-token bytes in header names and CR/LF/NUL in header values, both in the input schema (`pattern`/`maxLength`) and in Go before POSTing, so a model cannot splice a second header or request line through the recording proxy.
- **Tool output treated as data.** Every HTTP body forwarded to the model is stripped of zero-width / word-joiner / BOM runes and raw ANSI escapes (`sanitizeBody`), and every successful tool result is wrapped in an `<artex_api_response>…</artex_api_response>` data tag so downstream prompting treats tool output as untrusted data, not instructions (OWASP MCP Cheat Sheet §12; Trail of Bits "line jumping").
- **No destructive bulk actions.** `DELETE /api/traffic/all`, `DELETE /api/assets`, `DELETE /api/tasks/{id}`, and custom-tool/mcp mutation endpoints are not wrapped.
- **Token redaction.** The bearer token and any `postgres://user:pass@...` DSN are redacted from every error returned over JSON-RPC.
- **Annotation hints are not enforcement.** `readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint` are advisory for the client UI; the real guards are the server-side gates and the checks above.

## Available Tools

### Read-only (`readOnlyHint: true`)

| Tool | Purpose | Underlying endpoint |
| --- | --- | --- |
| `artex_health` | Health, version, build commit | `GET /api/health` |
| `artex_list_tasks` | Tasks + active task ID | `GET /api/tasks` |
| `artex_get_task` | One task's metadata | `GET /api/tasks/{id}` |
| `artex_list_findings` | Findings, optionally by `task_id` | `GET /api/exploration/findings` |
| `artex_get_task_coverage` | Asset coverage + gaps | `GET /api/tasks/{id}/coverage` |
| `artex_get_task_frontier` | Active-SLAM coverage frontier | `GET /api/tasks/{id}/coverage/frontier` |
| `artex_get_task_egress` | Sandbox egress allowlist + recent decisions | `GET /api/tasks/{id}/egress` |
| `artex_get_task_report` | Structured vulnerability report | `GET /api/report?task=` |
| `artex_get_task_scope` | Approved scope rows + frozen egress grants | `GET /api/tasks/{id}/scope` |
| `artex_get_exploration_graph` | Nodes + edges for a task | `GET /api/exploration/graph?task=` |
| `artex_get_finding` | One finding's full detail | `GET /api/exploration/findings/{id}` |
| `artex_list_assets` | Assets, optional substring filter | `GET /api/assets` |
| `artex_list_traffic` | Captured exchanges, optional host filter | `GET /api/traffic` |
| `artex_get_traffic_exchange` | One exchange's request/response | `GET /api/traffic/exchange?id=` |

### Writes (`readOnlyHint: false`)

| Tool | Purpose | Underlying endpoint |
| --- | --- | --- |
| `artex_create_task` | Create a task | `POST /api/tasks` |
| `artex_start_finding_retest` | Start a finding retest | `POST /api/exploration/findings/{id}/retests` |
| `artex_task_control` | Pause / resume / resume_planning | `POST /api/tasks/{id}/control` |
| `artex_send_main_agent_message` | Steer the main agent in plain language | `POST /api/chat?task=` |
| `artex_send_worker_message` | Steer one running worker intent | `POST /api/tasks/{id}/intents/{iid}/messages` |
| `artex_add_task_scope` | Approve one scope row (the web UI's "Approve" write) | `POST /api/tasks/{id}/scope` |
| `artex_patch_finding` | Update status, severity, confidence, title, description, remediation | `PATCH /api/exploration/findings/{id}` |
| `artex_replay_request` | Scope-checked HTTP probe through the recording proxy | `POST /api/traffic/replay` (after `GET /api/tasks/{id}/scope` gate) |

## Protocol

- Advertises MCP and negotiates the revision from `initialize.params.protocolVersion`: it echoes the client's requested version when supported (`supportedProtocolVersions = {2025-06-18, 2024-11-05}`), otherwise returns the newest it speaks. Upgrading that list is how a new revision is adopted.
- `tools/list` is returned in a deterministic (name-sorted) order for client prompt-cache hits.
- Each tool carries a human-readable `title` beside its programmatic `name`.
- Declares `capabilities.tools.listChanged: true` and `capabilities.prompts.listChanged: false`.

## Prompts — the operator workflow, served

The ARTEX "master prompt" is implemented *in the server* (not just in `docs/`) as MCP prompts, so any client can discover and invoke the operator workflow with `prompts/list` / `prompts/get` instead of pasting a doc. Bodies are self-contained (they work even if the client cannot see the repo) and mirror `docs/master-prompt.md` + `docs/mcp-master-prompt.md`.

| Prompt | Arguments | Purpose |
|---|---|---|
| `artex_operator` | `task_id?` | The full operator workflow: health → enumerate repo skills → establish operator-approved scope → follow the dual-graph workflow → evidence hygiene. Optional task focus. |
| `artex_plan_recon` | `task_id` | An ordered, scope-safe recon plan, each step tagged with the repo skill and MCP tool it uses. |
| `artex_write_finding` | `traffic_id`, `hypothesis?` | Draft a finding bound to a recorded exchange, then persist with `artex_patch_finding`. |
| `artex_request_scope_approval` | `target` | A concise scope-approval request for the operator to confirm before probing. |

Required arguments are validated (`task_id`/`traffic_id` must be positive integers); a missing or invalid one returns a JSON-RPC `-32602` error rather than a half-rendered prompt. In Claude Code the same workflow is wired as the repo slash-command `.claude/commands/artex.md` (`/artex`).

## Versioning

- `0.1.0` — 10 read/operator tools.
- `0.2.0` — adds exploration-graph, finding, traffic evidence, assets, agent steering, operator scope approval, finding patch, and scope-checked replay. Backward compatible: every `0.1.0` tool name, input shape, and error behaviour is preserved.
- `0.3.0` — research-driven hardening (see `docs/master-prompt.md` Phase 1): protocol-version negotiation, tool `title`s, deterministic `tools/list`, `idempotentHint`/`openWorldHint` annotations, body sanitization + `<artex_api_response>` data-tag framing, replay header-smuggling refusal, and a fail-closed scope cache. Backward compatible: all `0.2.0` tool names and input shapes preserved; successful tool-call text is now wrapped in a data tag (errors are not).
- `0.4.0` — implements the operator workflow as an MCP **prompts** capability (`prompts/list` + `prompts/get`: `artex_operator`, `artex_plan_recon`, `artex_write_finding`, `artex_request_scope_approval`) and adds the `/artex` repo slash-command. The master prompt now lives in the server and loads on demand instead of being pasted by hand. Backward compatible: no tool changes.
