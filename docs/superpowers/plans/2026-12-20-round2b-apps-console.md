# Round 2b, Part 1: Connected Apps Console, Chapters 14 and 20 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A connected apps console (`apps`), its practice walk-through, and two graded exercises: `vendor_app_signin` (Chapter 14) and `quiet_app_hunt` (Chapter 20).

**Architecture:** One engine, `app/core/lab/apps.py`, in the shape of `app/core/lab/agent.py`: a world section, a `run_apps` entry point returning `ToolResult`, checks, a Verify rule worked out from the state the student left, and a snapshot. Wiring follows what round 1 did for the agent console.

**Tech Stack:** Python 3.11, Streamlit, pytest, the `cyber` conda environment (`~/anaconda3/envs/cyber/python.exe -m pytest`).

**Spec:** `docs/superpowers/specs/2026-12-20-textbook-scenarios-round2b-design.md` (approved 2026-12-20). Sections 3, 4, 6, 8 and 9a are the brief. Where 9a and an earlier section differ, 9a holds.

## Global Constraints

- Every existing test passes unchanged. Existing exercises, worlds, session files, replays and packages behave as before.
- Student input never raises and never hangs; a mistake is an `Error:` line. Output is from code only and deterministic.
- The console prints no verdict: no word from the list in `tests/lab/test_alerts_content.py::test_the_world_prints_no_verdict` in anything it prints from world data before Verify, and the baseline is counts only.
- Nothing from the answer key, from the Verify attempts, or from the ordinary-work list is shown before Verify by any command.
- The package loader refuses an exercise whose tools or checks need a section its world lacks, and a malformed or oversized `apps` section, with a message beginning `apps:`.
- Outside addresses from `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; inside from `10.0.0.0/8`; invented domains end in `.example`; "Riverbend" nowhere; none of the textbook's examples listed in spec section 3.
- No address, account, host, rule name, alert id, app name or organisation name is shared with another shipped world. Outside addresses for this part use a last number from 1 to 149 that no shipped world uses (each content task's collision test reads every world).
- Graded steps carry no `teach` or `example_command`; every step has a `criterion_id`; four levels per criterion, scored 0 to 3. Instructions read at or below grade 9.0 and pass the content review.
- Generators are deterministic; tests that compare generator output with shipped files normalise line endings.
- No new dependencies.

## Decisions the spec left open

**World shape.** `apps` is a dict:

```json
{"now": "2026-..Z", "keeps_days": 30, "records_roll_over": true,
 "permissions": [{"name": "read every mailbox", "about": "<words>"}],
 "apps": [{"name": "LoadPlan", "publisher": "...", "purpose": "...", "approved_by": "...", "approved_on": "2025-..",
           "state": "on", "asked_for": ["<permission>", "..."], "permissions": ["..."],
           "restricted_to": null, "publisher_range": "198.51.100.0/28",
           "keys": [{"name": "k1", "created": "..Z", "created_by": "<person or 'the app'>"}]}],
 "signins": [{"id": "S-101", "time": "..Z", "app": "LoadPlan", "address": "...", "key": "k1", "result": "accepted"}],
 "activity": [{"signin": "S-101", "time": "..Z", "what": "<words>", "permission": "<permission>", "count": 3112, "detail": "<words>"}],
 "baseline": [{"app": "LoadPlan", "week": "2026-W47", "addresses": ["..."], "hours": "01:00-01:30", "activity": {"<what>": 7}}],
 "verify": {"time": "..Z",
            "attempts": [{"id": "T-1", "time": "..Z", "app": "...", "address": "...", "key": "stolen:k1", "permission": "...", "what": "<words>", "adds_key": null}],
            "work": [{"id": "W-1", "time": "..Z", "app": "...", "address": "...", "key": "current:k1", "permission": "...", "what": "<words>"}]},
 "followups": [ "...the alert queue's form..." ]}
```

Limits, as module constants: 20 permissions, 20 apps, 10 keys an app, 600 sign-ins, 1,500 activity lines, 400 baseline rows, 30 attempts, 60 work items, 20 follow-ups, 400 characters a text. Names match `[A-Za-z0-9][A-Za-z0-9._-]{0,39}` for apps, keys and ids; a permission name is up to 40 characters of words and is matched without regard to case.

**The Verify rule** (`AppsConsole.outcome(item) -> str`), applied to attempts and work in one time order:
1. the app is off → `not run (app is off)`;
2. the key was removed, or the item's key is `stolen:<k>` and `<k>` was replaced → `denied (key)`;
3. the app is restricted and the address is outside the range → `denied (address)`;
4. the app does not hold the item's permission → `denied (permission)`;
5. otherwise `done`; and if the item has `adds_key`, the app gains that key (created by "the app"), which later items may name as `stolen:<that key>`.

`show events` after Verify lists each attempt and each piece of work with its outcome, then any follow-up events. If `records_roll_over` is true and an app's records were not preserved, sign-ins and activity for that app older than `verify.time` are no longer shown after Verify, and one event says so.

**Commands.** As spec section 6, plus `replace key <app> <key>` (9a). Marks (`mark <signin> outside <reason>`, `mark <signin> inside`, `unmark <signin>`) are allowed in every phase; every other change needs `changes_allowed`. `grant permission` is refused for a permission not in the app's `asked_for`. `restrict app <app> to <range>` takes an IPv4 network or a single address.

**Checks.** `signins_marked_outside`, `signins_not_marked_outside`, `app_keys_removed`, `app_keys_kept`, `app_keys_replaced`, `app_permissions_removed`, `app_permissions_kept`, `apps_restricted` (`[[app, range]]`: restricted to that range or one inside it), `apps_on`, `apps_off`, `app_records_preserved`, `app_attempts_stopped` (attempt ids: outcome is not `done`), `app_work_done` (app names: every work item of that app is `done`). `app_keys_kept` means still present and not replaced. The last two are worked out from the present state, so they can be read before Verify.

**Snapshot keys** (only for a world with `apps`): `app_marks`, `app_settings` (state, permissions, keys with removed or replaced, restriction), `app_preserved`. Evidence labels: "Marked sign-ins", "App settings", "Preserved records".

**The judge.** Nothing in this console is hostile text of the agent console's kind, so no output is withheld from the judge.

## Review Focus

- Odd input to every command: empty, 900 characters, unicode, an app or permission name with extra spaces or mixed case, a range such as `0.0.0.0/0`, `999.1.1.1`, `10.0.0.0/33`, an IPv6 address: an `Error:` line, never an exception.
- `grant permission` for something the app never asked for; `remove key` twice; `replace key` on a removed key; `turn on app` for an app that is on: a clear line, no state corruption.
- A world with attempts that name a key added by an earlier attempt that was denied: the later attempt is `denied (key)`.
- `show signins`, `show activity`, `show baseline`, `search` and every error message, before Verify: nothing from `verify` or beyond `keeps_days`.
- A session log or replay written before this change loads and replays to the same result.

Each is a test in Task 1 or Task 2.

---

### Task 1: Engine

**Files:** Create `app/core/lab/apps.py`; test `tests/lab/test_apps_console.py`.

**Interfaces — produces:** `AppsConsole.from_spec(spec) -> AppsConsole`; `run_apps(text: str, console: AppsConsole, changes_allowed: bool = True) -> ToolResult`; `AppsConsole.valid_check(name, value) -> bool`; `AppsConsole.check(name, value) -> Optional[bool]`; `AppsConsole.conditions() -> List[Tuple[str, object]]`; `AppsConsole.reveal_followups(holds) -> int`; `AppsConsole.snapshot() -> dict` with keys `marks`, `settings`, `preserved`; module constants `CHECKS`, `HELP_TEXT`, `LOCKED`, `ACTED_ON`.

- [ ] Tests first: loading and every limit; each command's output on a small hand-made world; the Verify rule for each of the five outcomes and for `adds_key`; every check met and not met, valid and invalid; marks in any phase and changes only when allowed; nothing changeable after Verify; the roll-over; `keeps_days`; follow-ups reading a foreign check through `holds`; every Review Focus line that needs no session.
- [ ] See them fail; implement; `tests/lab/test_apps_console.py` passes; commit.

### Task 2: Wiring

**Files:** Modify `app/core/lab/exercise.py` (`TOOLS`, `TOOL_SECTIONS` `"apps": "apps"`, `CHECK_TOOLS`), `app/core/lab/world.py` (`World.apps`, load, the follow-up condition check as for alerts, `can_check`, `reveal_followups`, snapshot), `app/core/lab/session.py` (runner, check labels, the Defend gate as for `agent`, `LOCKED` in `PHASE_REFUSALS`), `app/core/evaluation/evidence.py`, `app/core/evaluation/replay.py` (tool name), `app/lab_page.py` (console entry and caption), `app/instructor_review_page.py` if its tables are not driven by `evidence.py`, the package loader if it lists tools. Tests: `tests/lab/test_tool_sections_7c.py`, `tests/package/test_package_apps.py`, additions to `tests/evaluation/test_evidence.py` and a smoke test `tests/test_lab_apps_smoke.py`, each in the pattern of its round 1 counterpart for the agent console.

- [ ] Tests first (an exercise needing `apps` on a world without it is refused; marks open in Detect, changes refused until Defend and accepted in Defend; the no-Defend message; a package with an apps world round-trips; evidence tables; the page renders the console; old replays unchanged). Fail, implement, run the whole suite, commit.

### Task 3: Practice

**Files:** Create `scripts/gen_world_apps_practice_radio.py`, `data/worlds/apps_practice_radio/`, `data/exercises/apps_basics_practice.json`; test `tests/lab/test_apps_practice_content.py`.

Fixed: title "Practice: Connected Apps Basics"; mode practice; tools `["apps"]`; a community radio station; fifteen to twenty steps teaching, in order: what a connected app is and who let it in; permissions; keys and who made each; sign-ins and the baseline; an out-of-character sign-in and marking it; what it did and which permission let it; preserve; remove a key; replace a key; remove a permission the job never used; restrict to the publisher's range; turning an app off and what that costs; Verify.

- [ ] Tests in the pattern of `tests/lab/test_alert_tuning_practice_content.py`; fail; generate; write; pass; commit.

### Task 4: `vendor_app_signin` (Chapter 14)

**Files:** Create `scripts/gen_world_vendor_app_removals.py`, `data/worlds/vendor_app_removals/`, `data/exercises/vendor_app_signin.json`, `data/replays/vendor_app_careful.json`; test `tests/lab/test_vendor_app_content.py`.

Fixed: title "Vendor App: A Trusted App Signs In From Somewhere New"; tools `["apps", "siem"]`; `scenario_id` `supply_chain_compromise`; `prerequisite` `apps_basics_practice`, not required; all five phases; the content of spec section 8 with 9a points 1 to 3.

- [ ] Tests must include, each driven through a session: the careful replay meets every check; turning the scheduling app off stops the attempts and fails `app_work_done`; removing only the added key leaves an outside attempt and the supplier-range attempt `done`; replacing the usual key without narrowing leaves the supplier-range attempt `done`; narrowing without replacing leaves an outside attempt on a permission the job needs `done`; the look-alike app's sign-in marked outside fails `signins_not_marked_outside` and costs something at Verify; the unused app left on fails `apps_off`.
- [ ] Fail; generate; write; pass; commit.

### Task 5: `quiet_app_hunt` (Chapter 20)

**Files:** Create `scripts/gen_world_quiet_hunt_watersports.py`, `data/worlds/quiet_hunt_watersports/`, `data/exercises/quiet_app_hunt.json`, `data/replays/quiet_hunt_careful.json`; test `tests/lab/test_quiet_hunt_content.py`.

Fixed: title "Hunt: No Alert, Only a Question"; tools `["apps", "siem", "firewall"]`; `scenario_id` `insider_exfiltration`; `prerequisite` `apps_basics_practice`, not required; all five phases; the content of spec section 8 with 9a points 4, 5 and 9.

- [ ] Tests must include: no `alerts` section and no alert anywhere; the identity index's oldest event is no more than 30 days before `now` and the intruder's first sign-in is absent from the SIEM while the key's `created_by` names the operations manager; each of the administrator's three look-alike actions has a change ticket a search finds and the intruder's two have none; the 02:00 reads appear on most nights and the mailbox is named only in the SIEM; no single search returns only the intruder's lines; through a session: the careful replay meets every check; removing the administrator's key fails `app_keys_kept`; turning the booking app off fails `app_work_done`; closing the supplier's upload rule fails `needed_connections_kept`; leaving the long connection open fires an apps follow-up that says so.
- [ ] Fail; generate; write; pass; commit.

### Task 6: Documents, full run, review

- [ ] `README.md` (the console's commands, the three exercises), `COVERAGE_CHECKLIST.md` (supply chain and threat hunting rows; counts), `TEXTBOOK_ALIGNMENT.md` (Chapters 14 and 20; the promised-scenarios table). Full suite passes. A fresh reviewer drives the engine and the three exercises; fix what it finds; commit.
