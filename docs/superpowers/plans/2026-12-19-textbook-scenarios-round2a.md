# Textbook Scenarios Round 2a (Web-Log Alert, Machine-Paced Intrusion) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two new graded Cyber exercises, `web_alert_exposed_admin` (Chapter 13) and `machine_speed_intrusion` (Chapter 15), each on a new world, with a careful-student replay and content tests.

**Architecture:** Content only. Each world is written by a deterministic generator script in `scripts/`, as round 1's were, and read by the existing consoles. Nothing under `app/` changes.

**Tech Stack:** Python 3.11, pytest, the `cyber` conda environment (`~/anaconda3/envs/cyber/python.exe -m pytest`).

**Spec:** `docs/superpowers/specs/2026-12-19-textbook-scenarios-round2a-design.md` (approved 2026-12-19, including its three **[my call]** items). Read it first; sections 6, 7 and 8a are the content brief.

## Global Constraints

- No file under `app/` changes. If one must, stop and report before changing it.
- Existing exercises, worlds, replays and tests are not edited, except the documents in Task 3.
- Outside addresses come from `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; inside addresses from `10.0.0.0/8`. Invented domains end in `.example`. "Riverbend" appears nowhere.
- No address, account, host, rule name or alert id is shared with another shipped world that has an `alerts` section.
- The alert queue section prints no verdict (the word list in `tests/lab/test_alerts_content.py::test_the_world_prints_no_verdict`).
- Graded steps carry no `teach` and no `example_command`; every step has a `criterion_id`; every criterion has four levels scored 0 to 3.
- The instructions read at or below grade 9.0 and raise no content review flag (`tests/package/test_shipped_content_review.py` runs over every shipped exercise automatically).
- The Chapter 15 exercise calls the intruder "an automated tool" and names no framework, product or technique for building one.
- Generators are deterministic: running one twice gives byte-identical files. No random module without a fixed seed.

## Patterns to follow

- Exercise file: `data/exercises/alert_queue_morning.json`. World and generator: `data/worlds/alert_queue_vets/`, `scripts/gen_world_alert_queue_vets.py`. Replay: `data/replays/alert_queue_careful.json`. Tests: `tests/lab/test_alerts_content.py` (helpers `exercise`, `start`, `answer` come from `tests/lab/test_it_content.py`).
- Network section and firewall checks: `data/worlds/ot_ics_exposure/world.json`, `data/exercises/ot_exposure_scan_firewall.json`. EDR section and checks: `data/worlds/ransomware_edr/world.json`, `data/exercises/ransomware_edr_contain.json`.
- Facts the reviewer settled (spec 8a): SIEM columns are fixed (`timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent`); world-level `followups` get their status from blocked addresses and disabled accounts only; alert-queue follow-ups may read any check; `exposure_closed` and `needed_connections_kept` take `[proto, src, dst, port]` and the outside networks are listed, never `any`; `processes_stopped` takes `[host, file path]`.

## Review Focus

- A student blocks only the scanner's address: `exposure_closed` must fail and the queue's events must show the export reached again.
- A student closes the management port to everyone, the office included: `needed_connections_kept` must fail.
- A student isolates the backup server, or kills a process marked needed: `hosts_kept_online` must fail and an event must say what stopped.
- A student disables the staff account and leaves the service account: the SIEM follow-up must show the upload succeed.
- A student escalates every alert: each innocent alert that was escalated must cost something in `show events`.

Each of these is a test in the task that owns the world.

---

### Task 1: `web_alert_exposed_admin` (Chapter 13)

**Files:**
- Create: `scripts/gen_world_web_alert_leisure.py`, `data/worlds/web_alert_leisure/world.json`, `data/worlds/web_alert_leisure/events.csv`, `data/exercises/web_alert_exposed_admin.json`, `data/replays/web_alert_careful.json`
- Test: `tests/lab/test_web_alert_content.py`

**Fixed by the spec:** title "Web Alert: Scanner or Visitor, and What Did It Reach?"; `track` cyber; `tool` alerts; `tools` `["alerts", "siem", "scan", "firewall"]`; `scenario_id` `cloud_storage_misconfiguration`; `prerequisite` `alerts_basics_practice`, not required; phases setup, detect, investigate, defend, verify; seven or eight steps; five or six criteria; about eight alerts; two days in the `web` index; the port in `host` after a colon; no world-level `followups`.

- [ ] **Step 1: Write the tests first**, in the style of `test_alerts_content.py`. They must include:
  - the exercise loads, fits its world, has the fixed fields above, and `phases_used` is all five;
  - every graded-step rule in Global Constraints;
  - one alert is decided `escalated` only, one accepts `watching` or `closed`, and every alert is in the Defend step's `alerts_decided`;
  - the scanner's address has the highest request count in the window, the highest share of not-found answers, and requests to both hosts; the crawler requests more pages than any member and has almost no not-found answers; the uptime monitor's requests are evenly spaced and all to one path;
  - exactly one request on the management port from outside returned success with a large size, and the answer key's Investigate answer names its time and size;
  - each alert's fields agree with the events behind it (counts, first and last times);
  - the careful replay (`load_script`, `run_replay`) meets every state check and finishes;
  - the five Review Focus cases that belong to this world (the first two), each driven through a session with `start`.
- [ ] **Step 2: Run them and see them fail** for want of the files.
- [ ] **Step 3: Write the generator and run it** to produce `world.json` and `events.csv`.
- [ ] **Step 4: Write the exercise file and the replay.**
- [ ] **Step 5: Run** `tests/lab/test_web_alert_content.py`, `tests/package/test_shipped_content_review.py -k web_alert` and `tests/evaluation/test_replay.py`. All pass.
- [ ] **Step 6: Run the generator again** and confirm `git status` shows no change to the world files.

### Task 2: `machine_speed_intrusion` (Chapter 15)

**Files:**
- Create: `scripts/gen_world_machine_speed_coop.py`, `data/worlds/machine_speed_coop/world.json`, `data/worlds/machine_speed_coop/events.csv`, `data/exercises/machine_speed_intrusion.json`, `data/replays/machine_speed_careful.json`
- Test: `tests/lab/test_machine_speed_content.py`

**Fixed by the spec:** title "Machine Speed: An Intrusion That Takes Eleven Minutes"; `track` cyber; `tool` alerts; `tools` `["alerts", "siem", "response", "edr"]`; `scenario_id` `credential_theft_vpn`; `prerequisite` `alerts_basics_practice`, not required; all five phases; eight steps; six criteria; a week in the SIEM; an `automation` index with the mode in `action`; three automatic responses with the three outcomes the spec gives; three scheduled programs, each faster than the intruder at something and each with a history on earlier nights.

- [ ] **Step 1: Write the tests first.** They must include:
  - load, fit, fixed fields, graded-step rules, as in Task 1;
  - the intrusion's first and last events are eleven minutes apart or less, and its stages are in the spec's order;
  - each scheduled program appears on every earlier night (or week) at the same time, and the intruder's address and the service account's sign-ins to servers appear on no earlier night;
  - the backup reads more files per minute than the intruder; the inventory script lists as many accounts as the intruder did;
  - the `automation` index holds exactly the spec's three outcomes: one revoke that worked, no lockout record, one isolation record whose `action` is `report-only`; and the server it names is not isolated in the EDR section at the start;
  - the Defend check holds `accounts_disabled`, `sessions_killed`, `blocked_ips_include`, `hosts_isolated`, `hosts_kept_online`, `processes_stopped` and the queue checks; the staff account is not in `accounts_disabled`;
  - the careful replay meets every state check and finishes;
  - Review Focus cases three, four and five, each driven through a session.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Write the generator and run it.**
- [ ] **Step 4: Write the exercise file and the replay.**
- [ ] **Step 5: Run** `tests/lab/test_machine_speed_content.py`, `tests/package/test_shipped_content_review.py -k machine_speed` and `tests/evaluation/test_replay.py`. All pass.
- [ ] **Step 6: Run the generator again** and confirm no change.

### Task 3: Documents, full run, review

**Files:**
- Modify: `README.md` (the exercise list and count), `COVERAGE_CHECKLIST.md` (exercise count; the firewall, log analysis and EDR rows; open item 2), `TEXTBOOK_ALIGNMENT.md` (Chapters 13 and 15; the promised-scenarios table and recommendation 1: three remain), the spec's status line (built).

- [ ] **Step 1:** Edit the documents. Chapter 13 stays Partial (no web attack content); Chapter 15 moves from Weak to Partial (no automation is designed by the student).
- [ ] **Step 2:** Run the full suite. Expected: every test passes.
- [ ] **Step 3:** A fresh reviewer reads both exercises as a student would, against the spec's anti-goals, and plays each replay. Fix what it finds.
- [ ] **Step 4:** Commit.
