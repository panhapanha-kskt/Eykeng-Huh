# ARTEX × Claude Code — Master Prompt

A single, self-contained operating manual. It has three phases:

1. **Phase 1 — MCP research.** A research prompt that teaches an agent how to improve the current `artex-mcp-server` from public sources on the internet.
2. **Phase 2 — Agent + dorking research, then "clone + grep + act".** A research prompt for modern agent orchestration and Google-dork recon, plus a strict execution playbook telling Claude Code to read this repository's skills and act as the ARTEX agent following the ARTEX workflow.
3. **Phase 3 — Skill wiring.** Which of this repo's `skills/*` fire at each ARTEX phase, and how Claude invokes them.

The document is the contract. The phases downstream of it are what gets run.

**Companion files:**
- `docs/mcp-opening-turn.md` — the paste-ready opening message for a fresh engagement chat.
- `docs/mcp-master-prompt.md` — the per-turn operating manual (roles, evidence hygiene, hard never-do list) Claude follows while driving ARTEX.
- `docs/MCP_SERVER.md` — the tool reference and security boundaries for `artex-mcp-server`.

---

## Phase 1 — Research prompt: improve the MCP server

You are a senior MCP + Go engineer. Research the internet, then deliver a concrete, ranked improvement list for `cmd/artex-mcp-server/main.go` (JSON-RPC 2.0 over stdio, currently 22 tools, v0.2.0). **Do not invent facts — every non-obvious claim must cite a source URL.**

### Ground truth (already true about this server, don't re-invent)

- Transport: JSON-RPC 2.0 over stdio, line-delimited. 1 MiB request cap, 512 KiB response cap, 30 s default HTTP timeout, 90 s replay timeout.
- Security invariants held today: no redirect following, token redaction in errors via `config.Redact`, positive-int ID validation, `additionalProperties:false` on every input schema, `readOnlyHint`/`destructiveHint` tool annotations, never-expose list covering approval-bypass and destructive bulk endpoints, **client-side scope gate** on `artex_replay_request` that fetches `GET /api/tasks/{id}/scope` and refuses any host not covered by an operator-approved `root_domain|subdomain|ip|cidr` row.
- Backs on ARTEX REST; no ARTEX core changes allowed in Phase 1.

### Research targets (use the web)

1. **MCP protocol state of the art.** Latest stable MCP protocol version, resources, prompts, sampling, roots, elicitation, progress notifications, cancellation, structured content, annotations, output schemas. What's in "2024-11-05" vs. newer revisions, and what a server should advertise today. Cite the spec.
2. **MCP server best practices.** What top servers do that ours doesn't yet — schema design, error shaping, pagination, streaming, idempotency keys, resource URIs, per-tool descriptions for model clarity, tool-name namespacing, rate limiting, response truncation hints, content-type parts (`text` vs `resource` vs `image`).
3. **Comparable pentest MCP servers** (open-source only). Examples to look at: Burp MCP, Nuclei MCP, Metasploit/Meterpreter MCPs, Semgrep MCP, Nmap MCP, any DAST/SAST MCP. For each, list the 3 best ideas in their tool design that we could adopt.
4. **Claude Code MCP integration specifics.** How Claude Code discovers tools, what tool annotations matter for its UI/permission flow, how `progress` notifications render, how streaming content is displayed, how it handles large results, what it caches.
5. **Security gotchas.** Known MCP-server abuses (prompt injection from tool output, confused-deputy, TOCTOU in scope checks, token-in-error leaks). What mitigations are in the wild now.

### Required deliverables (one Markdown report)

1. **Changes to adopt now** — ranked list. Each item: *what*, *why*, *source URL*, *code sketch (Go) or schema diff*, *risk class*.
2. **Changes to adopt later** — ranked list, same format.
3. **Non-adoption list** — patterns that look attractive but don't fit ARTEX (say why).
4. **Concrete improvement candidates for `artex-mcp-server`** (at least 10), each mapped to a tool name or the transport layer.
5. **Security review** of the current design against your sources: list residual risks and proposed mitigations.

### Search suggestions (non-exhaustive)

`site:modelcontextprotocol.io`, `site:github.com "mcp server" pentest`, `"MCP" "resources" "prompts" capabilities 2025`, `"JSON-RPC 2.0" stdio best practices`, `Burp MCP`, `Nuclei MCP`, `Metasploit MCP GitHub`, `Claude Code MCP tool annotations`, `MCP prompt injection tool output`, `"confused deputy" MCP`.

### Constraints

- No hallucinated URLs. No "I think". No marketing pages treated as spec.
- Keep the file under ~200 KB of Markdown.
- Do not change source code; only propose changes in the report.

Save the report to `/tmp/claude-1000/s/517502863514/scratchpad/phase1-mcp-research.md` and return its absolute path plus a one-paragraph TL;DR.

---

## Phase 2 — Research prompt: agent patterns + Google dorking, then clone + grep + act as ARTEX

You are a senior offensive-security architect and LLM-agent engineer. Two halves.

### Half A — Research (use the web, cite every non-obvious claim)

1. **Agent orchestration patterns.** Compare ReAct, Plan-and-Execute, Reflexion, tree-of-thought, multi-agent (planner/critic/executor), and the ARTEX dual-graph model (asset graph + exploration graph). For each, list strengths and failure modes for **website pentesting**. Cite the primary sources.
2. **Google-dork patterns for authorized web pentest recon.** Curated dork families for: exposed admin panels, `.git` / `.env` / backup files, login pages, indexed file-upload endpoints, parameterized pages, default-install pages, status/monitoring pages, disclosed errors, SSO/IdP endpoints, OSINT on org name. Cite the modern references (not 2010 blog posts). Note where a dork is only legal as passive OSINT vs. where it crosses into unauthorized probing.
3. **When a dork result is a lead vs. a finding.** Build the chain: `dork → candidate URL → in-scope check → replay → evidence → finding`.
4. **Public reports** from recent engagements / bug-bounty write-ups that show the agentic-recon → exploit chain end to end. Pull out the transferable moves.

Save the research to `/tmp/claude-1000/s/517502863514/scratchpad/phase2-agent-dorking-research.md` and return its absolute path plus a one-paragraph TL;DR **plus** a fenced ```json``` block `{"dorks": ["<dork_1>", ...]}` with 30–60 curated dorks the operator can stage into scope-safe searches.

### Half B — Execution playbook (what Claude Code will do at engagement time)

Claude Code is the operator-reasoning layer on top of ARTEX. The steps below are a **hard playbook** — do them in order, do not skip, and never invent a step.

1. **Clone + grep the skills.**
   - `git -C /home/Panha/ARTEX rev-parse --show-toplevel` to confirm the checkout, OR `git clone https://github.com/BaaRai/ARTEX /tmp/artex-readonly` if the working tree is unavailable.
   - `find <root>/skills -maxdepth 2 -name 'SKILL.md' -o -name 'skill.md'` to enumerate every skill file.
   - `grep -l -iE 'description:' <root>/skills/*/*.md` then print each skill's name + description.
   - Load the skill names into working memory; these are the legal playbooks for a worker's behaviour. **Do not invent a skill name.**
2. **Health-check the MCP.** Call `artex_health` via MCP. If it fails, stop and tell the operator to fix the token or the panel.
3. **Establish scope.** Call `artex_list_tasks`, pick (or create with `artex_create_task`) the engagement task. Call `artex_get_task_scope`. If the scope is empty, ask the operator which hosts are authorized, then `artex_add_task_scope` one row per host they confirm (nothing else).
4. **Follow the ARTEX workflow** (docs/ARCHITECTURE.md §3):
   1. **Goal decomposition** — the main agent does this inside ARTEX. Claude Code's job here is to *steer*, not to re-plan. Send one steering message via `artex_send_main_agent_message` naming the first objective in plain language.
   2. **Planning** — the planner emits intents; read them with `artex_get_exploration_graph`.
   3. **Execution** — workers run. Claude Code watches via `artex_list_tasks`, `artex_get_task_frontier`, `artex_list_traffic`. When a worker stalls or goes off-track, send `artex_send_worker_message` with one directive line.
   4. **Facts and findings** — read `artex_list_findings` and `artex_get_finding`. For each finding, verify evidence with `artex_get_traffic_exchange` before reporting it.
   5. **Prove the goal / ship the report** — the internal agent calls `prove_goal` when goals are met. Claude Code pulls the deliverable with `artex_get_task_report` and, when the operator asks, drafts the human summary.
5. **Direct probing** — use `artex_replay_request` **only** for single deterministic requests that (a) confirm a hypothesis faster than a worker can, or (b) unblock a stalled worker. The client-side scope gate will refuse out-of-scope hosts; never try to widen scope to make a probe pass without operator authorization.
6. **Google dorking** — when in recon, emit a short list of dorks from the Phase-2A catalogue that are *passive* (querying a search engine for already-indexed pages). Show the list to the operator; only pursue hits that are in-scope for the current task. Never run a dork as a live probe against the target.
7. **Evidence hygiene** — every finding Claude Code surfaces must cite an exchange ID. No exchange ID → it's a lead, not a finding.
8. **No approval bypass** — target-gate and intercept decisions live in the ARTEX web UI. Do not attempt to decide them through MCP.

### Required deliverables (Phase 2 as a whole)

- The two research files above.
- A short "opening-turn script" the operator can paste into a new chat with Claude Code to start an engagement against a website. Store it as `/home/Panha/ARTEX/docs/mcp-opening-turn.md`.

### Constraints

- Do not fetch unauthorized targets during research. All recon examples are illustrative.
- No hallucinated skill names. Only use skills this repo actually ships.
- Never leak the operator's personal details to external services.

---

## Phase 3 — Skill wiring (the link you asked for)

When Claude Code drives ARTEX for a **website** pentest, it consults these repo skills at the phases named. A skill is "consulted" by reading its `SKILL.md` and then either (a) steering the internal agent with a directive that invokes the skill, or (b) performing a scope-checked direct probe that mirrors the skill's workflow.

| ARTEX phase | Primary skill(s) | Why |
| --- | --- | --- |
| Planning & Scoping | `ai-pentesting` (meta-workflow) · `third-party-code-review` (gate on any PoC download) | `ai-pentesting` names the five phases and oracle verification rules; `third-party-code-review` gates every cloned PoC through operator approval. |
| Recon & Vuln Discovery | `api-recon` · `bbot-recon` · `nuclei-scan` · (Phase-2 dorks) | `api-recon` maps the frontend/backend surface; `bbot-recon` fans out subdomains and archived URLs; `nuclei-scan` converts templates to evidence-backed facts; dorks feed passive leads only. |
| Controlled Exploitation | `api-security` · `playwright-cli` · `finding-evidence` | `api-security` attacks the mapped API surface (BOLA, IDOR, BFLA, JWT, GraphQL); `playwright-cli` drives the UI for auth flows and DOM-side confirms; `finding-evidence` is the discipline — verbatim evidence bound to captured traffic. |
| Post-Exploitation & Impact Chaining | `finding-evidence` · `api-security` (follow-up roles) | Chain facts/findings; do not invent cross-account impact without a second identity. |
| Reporting, Remediation & Retest | `finding-evidence` · `ai-pentesting` (§5 reporting) | Every verdict cites an exchange ID. Retest through `artex_start_finding_retest`. |
| Code artifacts surface | `codeaudit` · `gsc-sast` | If the operator hands Claude source or deps, run code-audit; use `gsc-sast` when a GSC instance is wired. |
| Binary / mobile artifacts | `rea` · `ghidra` · `android-surface` | Only if the task inherits a binary/APK. |

### Skill-invocation rules

- **Never invoke a skill by guessing its name.** Only use the names enumerated by the clone+grep step in Phase 2B.
- **Cite the skill when you follow it.** Every multi-step Claude Code turn that matches a skill names the skill in its preamble.
- **The skill wins on conflicts.** If this master prompt and a skill disagree, the skill is canonical.
- **One skill at a time.** Do not stack two skills for one step; choose the narrower one.

### Skill-to-MCP-tool quick map

| Skill operation | Fastest MCP path |
| --- | --- |
| "Enumerate endpoints" (`api-recon`) | Steer main agent → watch `artex_get_exploration_graph` + `artex_list_traffic` |
| "Run nuclei against in-scope host" (`nuclei-scan`) | Steer main agent; never run nuclei from Claude Code directly |
| "Confirm IDOR with two identities" (`api-security`) | `artex_replay_request` twice (once per identity), then `artex_patch_finding` with both exchange IDs cited |
| "Record a finding" (`finding-evidence`) | `artex_get_traffic_exchange` to verify → steer agent to `report_finding` → `artex_get_finding` to confirm |
| "Retest a fix" | `artex_start_finding_retest` |
| "Read the deliverable" | `artex_get_task_report` |

---

## Opening turn for the operator

Paste this into a new Claude Code chat when starting an engagement:

> Engagement: `<target host(s)>`, authorized by `<you>` under these constraints: `<constraints>`. I want you to act as the ARTEX operator using the master prompt at `docs/master-prompt.md`. Health-check MCP, enumerate this repo's skills, establish scope with me before any probe, follow the ARTEX workflow, and cite an exchange ID on every finding.
