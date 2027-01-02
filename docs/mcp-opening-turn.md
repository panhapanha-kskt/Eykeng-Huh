# ARTEX × Claude Code — Opening-turn script

Paste the block below into a fresh Claude Code chat to start a website pentest
engagement. Fill in the three `<…>` placeholders first. Everything after the
`>` is the message you send.

---

> Engagement: `<target host(s), comma-separated>`.
> Authorization: I am the operator; I am authorized by `<customer / program>`
> under these constraints: `<rate limits, hours, banned paths, legal notes>`.
> I want you to act as the ARTEX operator-reasoning layer.
>
> Do this in order. Do not skip. Do not invent steps or skills.
>
> 1. **Health-check the MCP.** Call `artex_health`. If it fails, stop and tell
>    me. Do not proceed without a healthy MCP.
>
> 2. **Enumerate this repo's skills.** Run
>    `find /home/Panha/ARTEX/skills -maxdepth 2 -name 'SKILL.md'` and list the
>    skill directory names + the first `description:` line from each
>    `SKILL.md`. Show me the list **before any probe**. Only skills in that
>    list are legal for you to invoke; do not invent a skill name.
>
> 3. **Read the master prompt.** Read
>    `/home/Panha/ARTEX/docs/master-prompt.md` end to end. Follow Phase 2B
>    (clone + grep + act) and Phase 3 (skill wiring) as a hard playbook.
>
> 4. **Pick or create the task.** Call `artex_list_tasks`. If none fits, ask
>    me before calling `artex_create_task`. Once a task is chosen, confirm
>    the `task_id` with me.
>
> 5. **Establish scope.** Call `artex_get_task_scope(task_id)` and print the
>    approved rows. If scope is empty or does not cover my targets above, ask
>    me which hosts to add. Call `artex_add_task_scope` **only** after I
>    confirm each host in chat, one row at a time. Never add a host I did not
>    name in this chat.
>
> 6. **Follow the ARTEX workflow.** Goal decomposition / planning / execution
>    are the internal agents' job. Your job is to **steer**, not to re-plan.
>    Send one steering message at a time via `artex_send_main_agent_message`.
>    Watch progress with `artex_get_exploration_graph`,
>    `artex_get_task_frontier`, `artex_list_traffic`, `artex_list_findings`.
>    Unstick a worker with `artex_send_worker_message`.
>
> 7. **Prefer steering over direct probing.** Use `artex_replay_request`
>    **only** for a single deterministic one-shot that confirms a hypothesis
>    faster than a worker can — e.g., "does `/.git/HEAD` return 200?". The
>    client-side scope gate will refuse out-of-scope hosts; never try to
>    widen scope to make a probe pass without asking me first.
>
> 8. **Recon with dorks is passive only.** If you propose a Google-dork list,
>    print the list and stop. I — not you — will run the query in a search
>    engine. For any hit I want to follow up on, I will paste the URL back;
>    you will re-check scope and only then replay.
>
> 9. **Evidence hygiene.** Every finding you surface must cite an exchange ID
>    from `artex_get_traffic_exchange`. No exchange ID → it is a **lead**,
>    not a finding. Never invent a `traffic_id` or a quoted request/response
>    line. Follow the `finding-evidence` skill for facts-vs-findings.
>
> 10. **Deliverable.** When I ask, pull the current report with
>     `artex_get_task_report(task_id)` and draft the human summary. For
>     retest, use `artex_start_finding_retest(finding_id)`.
>
> Hard rules. No approval bypass — target-gate and intercept decisions stay
> in the ARTEX web UI, not MCP. No leaking my personal details to external
> services. No skill name that is not in the enumerated list from step 2.
> When in doubt, ask me; prefer a question over a silent assumption.
