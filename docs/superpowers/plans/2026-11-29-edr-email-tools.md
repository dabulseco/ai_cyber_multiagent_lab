# EDR Console and Email Header Analyzer (Plan 4b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two more simulated Cyber tools, each with a graded lab and a practice walk-through on different data: an endpoint detection and response (EDR) console for the ransomware scenario, and a mail console with a header analyzer for the invoice fraud scenario.

**Architecture:** A world file gains two optional sections, `edr` (machines, their processes, alerts) and `mail` (messages with full headers, domain and address lookups). Each has one deterministic engine (`core/lab/edr.py`, `core/lab/mail.py`) that returns the `ToolResult` the scanner and firewall already use, so the session, the log, the replay, the lab page and Instructor Review handle them through the path built in Plan 4a. Containment is checked from the state the student leaves, with one "stopped" check and one "did not break what is needed" check per tool.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 6, 7, 7a, 11 step 4).

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1, 1b, 2, 3a, 3b, 4a | Lab, tutor, practice, judge, instructor review, content package, scanner and firewall | built, on `main` |
| 4b (this) | EDR console (ransomware) and mail console with header analyzer (invoice fraud), each with a practice | this document |
| 4c | Packet viewer (insider exfiltration) and vulnerability report with CVSS triage (supply chain) | not written |
| 4d | ATT&CK mapping board and forensic timeline builder | not written |
| 5, 6 | IT track; high school hardening | not written |

Out of scope: a friction setting (see Plan 4a; still the instructor's decision). File quarantine, memory dumps and remote shell in the EDR. Attachment or link detonation in the mail console. Giving tool output to the judge. Course notes for the tutor's knowledge base.

## Global Constraints

- Tool output comes from code only, never from a model. The same commands on the same world always give the same output.
- Student input never raises. A mistake comes back as a real-style error line.
- Existing exercises, worlds, session files, replays and packages keep working unchanged.
- Everything can be read in every phase. State can be changed only in the Defend and Verify phases.
- Practice runs on a different organisation with different values from the graded lab. Practice says what is still open; the graded lab never does.
- Nothing from the answer key reaches the page or the tutor prompt. Neither tool prints a verdict ("malicious", "spoofed"): the student concludes that from the evidence.
- The package loader refuses an exercise whose tools or checks need a section its world does not have, and a section that is malformed or oversized.
- External addresses in new content come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Review Focus

- A killed process that its launcher restarts must come back under a new process ID, and the "stopped" check must follow the program file, not the ID.
- Isolating or blocking everything must fail the "kept" check: in practice with a plain message, in the graded lab only in the logged evidence.
- A fraudulent message that passes SPF, DKIM and DMARC must print as passing; the analyzer must not hint that it is fraudulent.
- Blocking one address at a lookalike domain must not count as blocking the sender.
- Odd input to both consoles: empty text, very long text, unknown machines, process IDs and message IDs, non-ASCII digits, control characters in packaged content, an oversized packaged section.

---

### Task 1: EDR engine

**Files:** Create `app/core/lab/edr.py`; test `tests/lab/test_edr.py`.

**Consumes:** `ToolResult`, `clip`, `_text`, `digits`, `NAME_RE` from `core.lab.network`.

**Produces:**
- `Endpoints.from_spec(spec) -> Endpoints` (ValueError naming the problem). Limits: 100 machines, 200 processes per machine, 300 alerts, 20 follow-ups.
- `run_edr(text: str, endpoints: Endpoints, changes_allowed: bool) -> ToolResult`
- Commands: `help`, `show hosts`, `show alerts [<host>]`, `show alert <id>`, `show processes <host> [all]`, `show process <host> <pid>`, `show connections <host>`, `isolate host <host>`, `release host <host>`, `kill process <host> <pid>`.
- `Endpoints.check(name, value) -> Optional[bool]` for `hosts_isolated` (list of machine names), `hosts_kept_online` (list of machine names), `processes_stopped` (list of `[machine, program path]`); `Endpoints.valid_check(name, value) -> bool`.
- `Endpoints.reveal_followups() -> int`: once; each follow-up has `when` (`{"host_online": name}`, `{"host_isolated": name}` or `{"process_running": [machine, path]}`) and an `alert` that is added if the condition holds.
- `Endpoints.snapshot() -> List[dict]`: one row per machine with `host`, `isolated`, `killed` (text).
- `show processes` lists running processes; `all` adds the ones that have exited. A process with `restarted_by` comes back with a new process ID when it is killed while that launcher is still running on the machine. A process marked `protected` cannot be killed.

- [ ] Tests: every command's output; every error; changes refused when locked; restart behaviour; the three checks; follow-ups under each condition; malformed and oversized specs refused; control characters stripped.
- [ ] Run, expect failures; implement; run, expect pass; commit.

### Task 2: Mail engine

**Files:** Create `app/core/lab/mail.py`; test `tests/lab/test_mail.py`.

**Produces:**
- `Mailbox.from_spec(spec) -> Mailbox` (ValueError). Limits: 300 messages, 8 hops per message, 100 lookups, 20 follow-ups.
- `run_mail(text: str, mailbox: Mailbox, changes_allowed: bool) -> ToolResult`
- Commands: `help`, `list [from <text>]`, `show <id>`, `headers <id>`, `analyze <id>`, `lookup <domain|ip>`, `show blocked`, `block sender <address|domain>`, `unblock sender <address|domain>`, `quarantine <id>`, `release <id>`.
- `list` and `show` give the sender's display name only, as a mail client does. `headers` prints the raw headers, newest `Received` line first. `analyze` prints the addresses, the path oldest hop first, and the SPF, DKIM and DMARC results with the domain each one checked.
- The organisation's own domains cannot be blocked.
- `Mailbox.check(name, value)` for `senders_blocked` (domains; an address block does not count), `senders_not_blocked` (domains; neither the domain nor an address in it is blocked), `messages_quarantined`, `messages_not_quarantined` (message IDs); `Mailbox.valid_check(name, value)`.
- `Mailbox.reveal_followups() -> int`: once; each follow-up message arrives as `blocked` or `delivered` according to the block list.
- `Mailbox.snapshot() -> List[dict]`: rows with `kind` and `value` for each blocked sender and quarantined message.

- [ ] Tests as for Task 1.
- [ ] Run, expect failures; implement; run, expect pass; commit.

### Task 3: World, exercise, session, replay, evidence, page

**Files:** Modify `app/core/lab/world.py`, `exercise.py`, `session.py`, `app/core/evaluation/evidence.py`, `transcript.py`, `replay.py`, `app/instructor_review_page.py`, `app/lab_page.py`; test `tests/lab/test_tool_sections.py`, `tests/test_lab_edr_mail_smoke.py`.

- `World.edr`, `World.mail` (None when the world file has no such section); `check_state`, `snapshot` (`edr_hosts`, `mail_state`) and `reveal_followups` include them.
- `TOOLS` gains `edr` and `mail`. `exercise_fits_world` refuses a tool or a check whose section the world lacks, a check the section cannot read, and a check whose tool the exercise does not list.
- `LabSession.run_tool` runs `edr` and `mail`; replay actions `edr` and `mail`.
- `StepEvidence.state_tables: Dict[str, List[dict]]` ("Machines", "Mail") from the last submission snapshot on the step; shown on Instructor Review under the checks.
- The lab page draws a console for each, with a "locked until the Defend phase" note.

- [ ] Tests; run, expect failures; implement; run, expect pass; full suite; commit.

### Task 4: Content

**Files:** Create worlds `edr_practice_library`, `ransomware_edr`, `mail_practice_club`, `bec_invoice_mail`; exercises `edr_basics_practice`, `ransomware_edr_contain`, `mail_basics_practice`, `invoice_fraud_mail_headers`; replays `ransomware_edr_careful`, `invoice_fraud_careful`; tests `tests/lab/test_edr_content.py`, `tests/lab/test_mail_content.py`, `tests/package/test_package_edr_mail.py`; update `README.md`.

- Each practice: "I do, we do, you do", every phase, a containment step that says what is still open, and no value of interest shared with its graded lab.
- Ransomware lab: encryption is finished on two file servers and still running on two machines; one launcher restarts the encryptor; one machine holds evidence of a large upload; a domain controller and a business server are clean and must stay online; alerts include false positives.
- Invoice fraud lab: the request comes from a lookalike domain that passes SPF, DKIM and DMARC and was registered days earlier; a genuine newsletter fails DKIM; a second fraudulent message sits unread in another mailbox; the real vendor must not be blocked.
- [ ] Content tests (shape, every practice step completes with its own command, graded containment cases, no prompt gives away its answer, tutor guard terms, replays run to the end, packages); run; write content; run; real-model replay of both graded labs; commit.

### Task 5: Review and fix pass

- [ ] One independent review of the branch; one fix pass, each fix test-first; full suite twice; commit.
