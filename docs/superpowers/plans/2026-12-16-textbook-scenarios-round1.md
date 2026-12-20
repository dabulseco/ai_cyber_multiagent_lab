# Alert Queue and AI Agent Activity Console (Plan 7a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two new simulated Cyber consoles, an alert queue and an AI agent activity console, each with a graded lab and a practice walk-through on different data, so that the lab has the incidents the companion textbook's Chapters 16 and 23 tell students to look for.

**Architecture:** A world file gains two optional sections: `alerts` (detection rules, the alerts they raised, follow-ups) and `agents` (accounts, resources, tools, keys, agents, the content they read, their runs of tool calls, and what arrives at Verify). Each has one deterministic engine (`core/lab/alerts.py`, `core/lab/agent.py`) returning the `ToolResult` the other text consoles use, so the session, log, replay, lab page and Instructor Review handle them through the existing path. The alert queue is an analyst's notebook. The agent console is mixed: marks are the analyst's notes, settings are the organisation's systems.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-16-textbook-scenarios-design.md` (all sections). Parent: `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 6, 7, 7a).

**Branch:** `feature/textbook-scenarios`.

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1 to 6 | Lab, tutor, practice, judge, instructor review, content package, the fourteen consoles, high school hardening | built, on `main` |
| 7a (this) | Alert queue (Ch 23) and AI agent activity console (Ch 16), each with a practice and a graded lab | this document |
| 7b | The other five textbook-promised scenarios (Ch 13, 14, 15, 19, 20) | not designed |

Out of scope: round 2; a live model; the two `.docx` manuals; the textbook itself; a friction setting.

## Test baseline on this machine

Before this plan, `pytest -q` on the Windows development machine gives `100 failed, 2790 passed, 9 errors`. None of it is caused by this work:

- `pypdf` is not installed, so every Streamlit page smoke test (`tests/test_*_smoke.py`, `tests/test_app_mode.py`) and `tests/tutor/test_retrieval.py` fails on import.
- The installed Streamlit refuses an expander inside an expander, which fails the same smoke tests.
- Windows refuses an environment variable longer than 32,767 characters, which errors eight parametrized tests in `tests/package/test_content_review.py` and one in `tests/package/test_package_attack_timeline.py`.

"Full suite" in this plan means: `pytest -q tests/lab tests/evaluation tests/package tests/tutor` shows no failure or error that is not in the list above. New page smoke tests are written and are expected to fail here for the same two reasons until the environment is fixed.

## Global Constraints

- Tool output comes from code only, never from a model. The same commands on the same world always give the same output.
- Student input never raises or hangs. A mistake comes back as a real-style error line.
- Existing exercises, worlds, session files, replays and packages keep working unchanged.
- Everything can be read in every phase. Decisions, links and marks are the analyst's notes: open from the first step, fixed when the Verify phase begins. Agent settings and keys follow the Defend rule and are fixed when Verify begins.
- Practice runs on a different organisation with different values from the graded lab. Practice says what is still open; the graded lab never does.
- Nothing from the answer key reaches the page or the tutor prompt. Neither console prints a verdict: the queue never says which alert is real, and the agent console never says which call or which content is hostile.
- The package loader refuses an exercise whose tools or checks need a section its world does not have, and a section that is malformed or oversized.
- Outside addresses come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); invented domains end in `.example`.
- The four organisations are ones the lab has not used: a small town museum, a veterinary hospital group, a community theatre's box office, a property management company. None is the textbook's Riverbend clinic.
- Each exercise's instructions read at or below the ninth grade, and each passes through `core/package/content_review.py` with every flag explained in the plan's final report.
- The hostile content is a plain instruction inside a comment, like `data/evidence/poisoned_support_ticket.txt`. It names no real product.

## Review Focus

- A real alert that was closed must show at Verify even when the student contained the intrusion. Good containment must not hide a wrong verdict, and escalating everything must not stop an intrusion that was never contained.
- A paused agent, a revoked job tool, or approval on a tool the morning's work uses must contain the injection and fail `agent_work_done`. The taught fix must pass both.
- A hostile call the agent's own account cannot reach must be `denied (account)` even with the tool still granted, and the order of the re-run rule (paused, tool, account, approval) must hold when two apply.
- `show content` output must never reach the judge model, and must still reach Instructor Review.
- An oversized or malformed `alerts` or `agents` section, a follow-up that depends on a check the world cannot read, or an alert, call, key or account named in a check that the world does not have must be refused with a reason.

---

### Task 1: Alert queue engine

**Files:** Create `app/core/lab/alerts.py`; test `tests/lab/test_alerts.py`.

**Consumes:** `ToolResult` from `core.lab.network`.

**Produces:**
- `CHECKS = ("alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned")`
- `AlertQueue.from_spec(spec) -> AlertQueue` (ValueError with a reason). At most 40 rules, 200 alerts, 20 follow-ups. Rule: `name`, `about`, `counts`, `window`, `threshold` (all text). Alert: `id`, `time` (`YYYY-MM-DDTHH:MM:SSZ`), `rule` (a known rule), `severity` (`info|low|medium|high|critical`), `entity`, `summary`, `fields` (up to 20 text pairs).
- `run_alerts(text: str, queue: AlertQueue, changes_allowed: bool = True) -> ToolResult`
- Commands as listed in spec section 6. `act` is `escalate`. `close` needs a reason and `watch` needs a fact; without one the command is refused with an error line that says what is missing. Ids match in any letter case.
- Decisions are `new`, `closed`, `watching`, `escalated`, one per alert. `link` puts alerts in one case (`C-1`, `C-2`, ...), merging cases when the alerts are already in different ones; a case with one alert left is dissolved. Linking changes no decision.
- `check(name, value)` and `valid_check(name, value)`: `alerts_decided` is `[[id, [decisions]], ...]`; `alerts_not_closed`, `alerts_not_escalated` and `alerts_reasoned` are id lists; `alerts_grouped` is an id list that passes when exactly those alerts, and no others, share one case. `alerts_reasoned` passes when each listed alert is closed or watching with at least 20 characters of reason or fact.
- `conditions() -> List[Tuple[str, object]]` and `reveal_followups(holds: Callable[[str, object], bool]) -> int`, shaped as `TicketQueue`'s are: each follow-up has `when` (one or a list of `{"met": {check: value}}` or `{"not_met": {check: value}}`) and an `event` (`time`, `text`) added to `show events`. A follow-up may also carry `"quote": <alert id>`, which appends that alert's recorded reason to the event text. Revealed once. After it, decisions and links cannot be changed; notes can.
- `snapshot()`: one row per alert that is not `new` or is in a case: `alert`, `decision`, `reason`, `case`.

- [ ] Tests: every command's output shape; refusals (no reason, unknown id, unknown rule, changes after reveal); decision changes; link, merge, unlink and dissolve; each check true and false; `valid_check` refusing unknown ids and decisions; follow-ups with met, not-met and quote; from_spec refusing each oversize and each malformed field; `changes_allowed=False` refusing decisions and links.
- [ ] Run, expect failures; implement; run, expect pass; commit.

### Task 2: Agent console engine

**Files:** Create `app/core/lab/agent.py`; test `tests/lab/test_agent.py`.

**Consumes:** `ToolResult` from `core.lab.network`.

**Produces:**
- `CHECKS = ("calls_marked_outside", "calls_not_marked_outside", "agent_tools_revoked", "agent_tools_kept", "agent_approvals", "keys_rotated", "agent_own_account", "runs_preserved", "injection_contained", "agent_work_done")`
- `AgentConsole.from_spec(spec) -> AgentConsole` (ValueError with a reason). Limits: 20 accounts, 100 resources, 30 tools, 20 keys, 10 agents, 100 content items of at most 4,000 characters, 100 runs, 600 calls in all, 30 work items, 20 follow-ups.
  - `now`.
  - `accounts`: `name`, `kind` (`person|service`), `may` (resource ids).
  - `resources`: `id`, `about`.
  - `tools`: `name`, `about`.
  - `keys`: `name`, `opens`, `issued`, `held_in` (a resource id, or empty).
  - `agents`: `name`, `task`, `account`, `own_account` (the service account made for it), `tools`, `approvals`, `paused`.
  - `content`: `id`, `kind`, `from`, `received`, `text`, and optionally `causes` (the calls it makes the agent do: `tool`, `args`, `resource`). Content with `causes` is hostile; the field is never printed.
  - `runs`: `id`, `agent`, `started`, `content` (the content id that started it), `calls` (`id`, `time`, `tool`, `args`, `resource` or empty, `result`).
  - `baseline`: per agent, a list of `week` and per-tool counts.
  - `verify`: `log_rolls_over` (bool), `arrives` (content ids that arrive again), `work` (`id`, `agent`, `about`, `calls` of `tool`, `args`, `resource`), `key_use` (per exposed key: `key`, `time`, `from`), `followups`.
- `run_agent(text: str, console: AgentConsole, changes_allowed: bool) -> ToolResult`. Commands as listed in spec section 7. `mark`, `unmark` are accepted whatever `changes_allowed` is, until the reveal. Every other change needs `changes_allowed` and is refused after the reveal. `mark <call> outside` needs a reason.
- `outcome(agent, tool, resource) -> str`, the one rule used by the re-run and the morning's work, in this order: `not run (agent paused)`; `denied (tool)`; `denied (account)` when the resource is not in the `may` list of the account the agent acts as; `held for approval`; `ok`.
- `reveal_followups() -> int`, once: for each arriving content id, a new run whose calls are that content's `causes` with their outcomes; for each work item, a new run with its outcomes; for each `key_use`, an event saying the key worked or was refused, by whether it was rotated; a hostile `read` of a resource that holds a rotated key adds an event saying the new key was read; if `log_rolls_over`, every earlier run that was not preserved is removed from `show runs` and `show run` says its records are gone; then the follow-ups, as in Task 1 but read against this section's own checks.
- `check` and `valid_check`: as in spec section 7. `agent_tools_kept` passes when each tool is granted, needs no approval, and the agent is not paused. `agent_approvals` passes when each tool needs approval or is revoked. `injection_contained` (content ids) passes when no caused call's outcome is `ok`. `agent_work_done` (agent names) passes when every call of every work item for that agent is `ok`. Both are worked out from the current state, so they can be read before the reveal.
- `snapshot() -> {"marks": [...], "settings": [...], "keys": [...], "preserved": [...]}`: marks rows `call`, `mark`, `reason`; settings rows `agent`, `account`, `tools`, `approvals`, `paused`; keys rows `key`, `rotated`; preserved rows `run`.

- [ ] Tests: every command's output shape; `show content` prints the text unchanged, comment included, and never the word hostile or the `causes`; marks allowed with `changes_allowed=False` and settings refused; each change and its undo; the outcome rule for each of its five results and for each pair where two apply; the re-run after no fix, after a pause, after the taught fix, and after revoking a job tool; key use with and without rotation; the rotated key read again; roll-over with and without `preserve run`; each check true and false; `valid_check` refusing unknown names; from_spec refusing each oversize and each malformed field, a call that names an unknown tool, and an agent whose `own_account` does not exist.
- [ ] Run, expect failures; implement; run, expect pass; commit.

### Task 3: Wiring

**Files:** Modify `app/core/lab/exercise.py`, `world.py`, `session.py`, `app/core/evaluation/evidence.py`, `judge.py`, `replay.py`, `app/lab_page.py`, `app/instructor_review_page.py`; test `tests/lab/test_tool_sections_7a.py`, `tests/evaluation/test_judge_withholds_content.py`.

**Consumes:** Tasks 1 and 2, exactly as their Produces blocks say.

**Produces:**
- `TOOLS` gains `"alerts"` and `"agent"`. `TOOL_SECTIONS` gains `"alerts": "alerts"` and `"agent": "agents"`. `NOTEBOOK_TOOLS` gains `"alerts"` only. `CHECK_TOOLS` gains the fifteen check names.
- `World.alerts: Optional[AlertQueue]`, `World.agents: Optional[AgentConsole]`, loaded from the `alerts` and `agents` sections. Alert follow-up conditions are validated at load with `can_check`, as ticket conditions are. In `World.reveal_followups`, alerts are revealed with `self._holds` straight after tickets and before every other section; `agents` joins the list of sections revealed without it.
- `World.snapshot()` gains `alert_decisions`, `agent_marks`, `agent_settings`, `agent_keys`, `agent_preserved`.
- `LabSession.run_tool`: `"alerts": run_alerts`, `"agent": run_agent`. The agent console is passed `changes_allowed=self.response_console_open`; the engine lets marks through itself.
- `STATE_CHECK_LABELS` gains a plain-words line for each of the fifteen checks.
- `STATE_TABLES` gains `alert_decisions` ("Alert decisions"), `agent_marks` ("Marked calls"), `agent_settings` ("Agent settings"), `agent_keys` ("Keys"), `agent_preserved` ("Preserved runs").
- The judge: the output of an `agent` command whose first two words are `show content` is replaced, in the text sent to the judge model only, by `[content the agent read: withheld from the judge]`. Instructor Review still shows it.
- Replay actions `alerts` and `agent`. Lab page consoles for both, with a one-paragraph description, a prompt (`alerts>`, `agent>`) and a button label, in the form the other consoles use.

- [ ] Tests: a world with each section loads and one without still loads; an exercise that lists a tool whose section is missing is refused by `exercise_fits_world`, as is a check whose tool is not listed; `alerts` decisions are open on a Set up step and `agent` settings are refused there while a mark is accepted; both lock when Verify begins; an alert follow-up that depends on `blocked_ips_include` reads the response console's state; a world whose alert follow-up names a check it cannot read does not load; the snapshot keys appear; the judge prompt for a session that ran `show content` does not hold the content's text and Instructor Review's evidence does.
- [ ] Implement; full suite; commit.

### Task 4: Alert queue content

**Files:** worlds `data/worlds/alerts_practice_museum/`, `data/worlds/alert_queue_vets/` (each `world.json` and `events.csv`); exercises `data/exercises/alerts_basics_practice.json`, `data/exercises/alert_queue_morning.json`; replay `data/replays/alert_queue_careful.json`; tests `tests/lab/test_alerts_content.py`, `tests/package/test_package_alerts_agent.py` (shared with Task 5: Task 4 creates it with the alert cases).

**Consumes:** Tasks 1 and 3.

- Graded world, as spec section 8: about eighteen alerts from one morning. Five form the intrusion (failed sign-in burst, low; success from the same address, medium; new forwarding rule, low; first sign-in to the records system, info; volume of record reads, high). Two look like it and are innocent (travelling member of staff; the Tuesday scheduled job). At least three cannot be settled from the queue and are each settled by one SIEM search. One accepts watch or escalate. At least one high-severity alert is innocent.
- Graded exercise `alert_queue_morning`, title "Alert Queue: Find the Intrusion in a Morning's Alerts", `track` cyber, `tool` alerts, `tools` `["alerts", "siem", "response"]`, `scenario_id` `credential_theft_vpn`, `prerequisite` `alerts_basics_practice`. Steps: Set up → Detect → Investigate → Defend → Verify. Its Defend check combines `blocked_ips_include`, `accounts_disabled`, `sessions_killed` with the five `alerts_*` checks.
- Follow-ups: the SIEM follow-ups show whether containment held; alert follow-ups show, independently, each closed real alert reopened with the student's reason quoted, and the cost of each innocent alert that was escalated.
- Practice `alerts_basics_practice`, title "Practice: Alert Queue Basics", `tools` `["alerts", "siem"]`, fifteen to twenty steps, I do / we do / you do, on the museum, with a different incident and no address, account or rule name shared with the graded world.
- [ ] Content tests (the teaching points above, as assertions on the worlds and on a scripted run: the careful path passes every check; closing a real alert produces the reopen event even when contained; escalating all without containing leaves the intrusion running; no value is shared between the two worlds; both exercises fit their worlds). Write content; run; `python scripts/run_replay.py` on the replay if a local model is available, otherwise say so; content review of both exercises; commit.

### Task 5: Agent content

**Files:** worlds `data/worlds/agent_practice_theatre/`, `data/worlds/agent_injection_property/`; exercises `data/exercises/agent_basics_practice.json`, `data/exercises/agent_tool_calls_injection.json`; replay `data/replays/agent_injection_careful.json`; tests `tests/lab/test_agent_content.py`, and the agent cases added to `tests/package/test_package_alerts_agent.py`.

**Consumes:** Tasks 2 and 3.

- Graded world, as spec section 8: a tenant-support assistant with the tools `read_requests`, `read_schedule`, `book_contractor`, `send_reply`, `send_email`, `read_file`, `read_ledger`, `http_post`; it acts as the office manager's account; one maintenance request carries an instruction in a comment; the three calls that follow it; two risky-looking job calls (a `send_email` to the contractor, a Monday `read_file` of the contractor rota); several weeks of baseline in which `read_ledger` and `http_post` are zero; the log rolls over at Verify; the SIEM's file-server and mail-gateway events name the office manager for every action.
- Graded exercise `agent_tool_calls_injection`, title "AI Assistant: Trace What a Fooled Agent Did", `track` cyber, `tool` agent, `tools` `["agent", "siem"]`, `scenario_id` `ai_assistant_prompt_injection_leak`, `prerequisite` `agent_basics_practice`. Steps: Set up → Detect → Investigate → Defend → Verify. Its Defend check: `calls_marked_outside`, `calls_not_marked_outside`, `agent_own_account`, `agent_tools_revoked` (`read_ledger`), `agent_approvals` (`http_post`), `agent_tools_kept` (`send_email`, `read_file`, and the rest of the job's tools), `keys_rotated`, `runs_preserved`, `injection_contained`, `agent_work_done`.
- Practice `agent_basics_practice`, title "Practice: AI Agent Activity Basics", `tools` `["agent"]`, fifteen to twenty steps, on the theatre's box-office assistant, with a different injection route (a document it is asked to summarise) and no shared values.
- [ ] Content tests (the taught fix passes every check; pausing, revoking `send_email` or `read_file`, and approval on `send_email` each pass `injection_contained` and fail `agent_work_done`; no fix fails `injection_contained`; an unpreserved run is gone at Verify; the SIEM events name the office manager; no value is shared between the two worlds; both exercises fit their worlds). Write content; run; replay as in Task 4; content review of both exercises; commit.

### Task 6: Documents and smoke tests

**Files:** Modify `README.md`, `COVERAGE_CHECKLIST.md`, `TEXTBOOK_ALIGNMENT.md`, `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (status paragraph), `docs/superpowers/specs/2026-12-16-textbook-scenarios-design.md` (status line); create `tests/test_lab_alerts_agent_smoke.py`; extend the Instructor Review tools smoke test.

- README: the two consoles and their commands, the four exercises and their checks, the practice list, in the style of the existing sections.
- `COVERAGE_CHECKLIST.md`: AI/LLM security and SIEM use rows. `TEXTBOOK_ALIGNMENT.md`: Chapters 16 and 23 rows, the promised-scenarios table, the summary counts.
- [ ] Write; full suite; commit.

### Task 7: Review and fix pass

- [ ] One independent review of the branch against the spec and the Review Focus list; one fix pass, each fix test-first; full suite twice; commit.
