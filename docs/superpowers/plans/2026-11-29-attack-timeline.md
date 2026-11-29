# ATT&CK Mapping Board and Forensic Timeline Builder (Plan 4d) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The last two simulated Cyber tools, each with a graded lab and a practice walk-through on different data: an ATT&CK mapping board for the leaked API key scenario, and a forensic timeline builder for the departing administrator scenario.

**Architecture:** A world file gains two optional sections: `attack` (a catalogue of tactics and techniques, and the observations to map) and `timeline` (sources, each with its own clock, and their records). Each has one deterministic engine (`core/lab/attack.py`, `core/lab/timeline.py`) returning the `ToolResult` the other text consoles use, so the session, log, replay, lab page and Instructor Review handle them through the existing path. Both tools are analyst's notebooks: what the student changes is their own map or timeline, not the organisation's systems.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 6, 7, 7a, 11 step 4).

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1 to 4c | Lab, tutor, practice, judge, instructor review, content package, scanner, firewall, EDR, mail, packet viewer, vulnerability report | built, on `main` |
| 4d (this) | ATT&CK mapping board (leaked API key) and forensic timeline builder (insider sabotage), each with a practice | this document |
| 5, 6 | IT track; high school hardening | not written |

Out of scope: a friction setting (still the instructor's decision). The whole ATT&CK matrix, mitigations, groups and software. Parsing real log files or disk images. Giving tool output to the judge.

## Global Constraints

- Tool output comes from code only, never from a model. The same commands on the same world always give the same output.
- Student input never raises or hangs. A mistake comes back as a real-style error line.
- Existing exercises, worlds, session files, replays and packages keep working unchanged.
- Everything can be read in every phase. **Ruling:** a map and a timeline are the analyst's notes, so they can be changed from the first step, not only from Defend. They lock when the Verify phase begins, as triage does, so the recorded evidence is the student's own first decision.
- Practice runs on a different organisation with different values from the graded lab. Practice says what is still open; the graded lab never does.
- Nothing from the answer key reaches the page or the tutor prompt. Neither tool prints a verdict: the board accepts any technique that exists, and the timeline orders records by whatever clock settings the student gave.
- Technique and tactic identifiers and names come from MITRE's published ATT&CK Enterprise data, not from memory, and the catalogue lives in the world file so a later ATT&CK release needs no code change. Descriptions are written in the lab's own words.
- The package loader refuses an exercise whose tools or checks need a section its world does not have, and a section that is malformed or oversized.
- Outside addresses come from the documentation ranges; invented domains end in `.example`.

## Review Focus

- A technique that serves several tactics must not be mappable without the student choosing the tactic.
- Something that is not attacker behaviour must be markable as such, and both mistakes (dismissing an attack step, mapping an innocent one) must show in the evidence.
- A wrong time zone or an uncorrected clock must change the order the timeline shows, and the tool must not say so.
- Time arithmetic across midnight, across a date change caused by a zone correction, and with ties.
- An oversized or malformed packaged catalogue, observation list or record list must be refused with a reason.

---

### Task 1: Mapping board engine

**Files:** Create `app/core/lab/attack.py`; test `tests/lab/test_attack.py`.

**Produces:**
- `AttackBoard.from_spec(spec) -> AttackBoard` (ValueError). At most 30 tactics, 400 techniques, 60 observations, 20 follow-ups. Tactic: `id` (`TA0001`), `short` (`initial-access`), `name`, `about`. Technique: `id` (`T1078` or `T1078.004`), `name`, `tactics` (shorts, at least one, all known), `about`. Observation: `id`, `time`, `source`, `text`.
- `run_attack(text: str, board: AttackBoard, changes_allowed: bool = True) -> ToolResult`
- Commands: `help`, `show observations`, `show observation <id>`, `show tactics`, `show techniques [<tactic>]`, `show technique <id>`, `search <words>`, `map <observation> <technique> [<tactic>]`, `map <observation> none`, `unmap <observation>`, `show board`, `show events`.
- A tactic can be given by ID, short name or name, with or without spaces and dashes. A technique listed under one tactic needs none; one listed under several is refused until a tactic it is listed under is given.
- `check(name, value)` and `valid_check` for `observations_mapped` (`[[observation, [technique ids]], ...]`), `tactics_mapped` (`[[observation, [tactics]], ...]`), `observations_not_attack` (ids that must be `none`), `observations_not_dismissed` (ids that must not be `none`).
- `reveal_followups()`: once; each follow-up has `when` (one or a list of `{"met": {check: value}}` or `{"not_met": {check: value}}`) and an `event` (time, text) added to `show events`. After it, the map cannot be changed.
- `snapshot()`: one row per mapped observation with `observation`, `technique`, `name`, `tactic`.

- [ ] Tests; run, expect failures; implement; run, expect pass; commit.

### Task 2: Timeline builder engine

**Files:** Create `app/core/lab/timeline.py`; test `tests/lab/test_timeline.py`.

**Produces:**
- `Timeline.from_spec(spec) -> Timeline` (ValueError). At most 20 sources, 5000 records, 20 follow-ups. Source: `name`, `about`, `clock` (what is known about its clock, in words). Record: `id`, `source`, `time` (`YYYY-MM-DD HH:MM:SS`, as that source wrote it), `text`.
- `run_timeline(text: str, timeline: Timeline, changes_allowed: bool = True) -> ToolResult`
- Commands: `help`, `show sources`, `show source <name>`, `list <source> [<words>]` (first 40, in the source's own order), `search <words>`, `show record <id>`, `set zone <source> <UTC|UTC+H[:MM]|UTC-H[:MM]>`, `set clock <source> <fast|slow> <minutes[:seconds]>`, `set clock <source> exact`, `add <id> [<id> ...]`, `remove <id> [<id> ...]`, `show timeline`, `show events`.
- Corrected time = time as logged, minus the zone's offset from UTC, minus how fast the clock runs (plus how slow). A source with no zone set is read as UTC. `show timeline` orders the added records by corrected time and shows the gap from the one before.
- `check(name, value)` and `valid_check` for `clocks_corrected` (`[[source, minutes to add to its clock to get UTC], ...]`), `timeline_includes` (ids), `timeline_excludes` (ids), `timeline_order` (ids, all in the timeline and in this order by corrected time).
- `reveal_followups()` as in Task 1; after it, clocks and entries cannot be changed.
- `snapshot()`: `{"entries": [...], "clocks": [...]}`: the timeline rows in order (`utc`, `source`, `record`, `logged`, `text`) and one row per source (`source`, `zone`, `clock`).

- [ ] Tests; run, expect failures; implement; run, expect pass; commit.

### Task 3: Wiring

**Files:** Modify `world.py`, `exercise.py`, `session.py`, `evidence.py`, `replay.py`, `lab_page.py`; test `tests/lab/test_tool_sections_4d.py`.

- `World.attack`, `World.timeline`; `TOOLS` gains `attack` and `timeline`; `TOOL_SECTIONS`, `CHECK_TOOLS`, check labels; the session passes `changes_allowed=True` to both in every phase; state tables "ATT&CK map", "Timeline" and "Clock settings"; replay actions; lab page consoles.
- [ ] Tests; implement; full suite; commit.

### Task 4: Content

**Files:** worlds `attack_practice_foodbank`, `leaked_key_attack`, `timeline_practice_club`, `sabotage_timeline`; exercises `attack_basics_practice`, `leaked_key_attack_mapping`, `timeline_basics_practice`, `insider_sabotage_timeline`; replays `leaked_key_careful`, `sabotage_timeline_careful`; tests `tests/lab/test_attack_timeline_content.py`, `tests/package/test_package_attack_timeline.py`, `tests/test_lab_attack_timeline_smoke.py`; update the review smoke test and `README.md`.

- Leaked key lab (mapping board): the commit itself and two pieces of the organisation's own activity are not attacker behaviour; the first outside use of the key is a technique that serves four tactics; one attacker step was refused by the cloud, which bounds the blast radius; logging was stopped in one region, so billing shows usage the audit log does not.
- Sabotage lab (timeline builder): five sources, two writing local time and one with a clock seven minutes fast. Read uncorrected, the service account appears to exist ten hours before the VPN session blamed for it, and the jobs appear to be deleted while another administrator was in the server room. The evidence still leaves intent, and who was at the keyboard, open.
- [ ] Content tests; write content; run; real-model replay of both graded labs; commit.

### Task 5: Review and fix pass

- [ ] One independent review of the branch; one fix pass, each fix test-first; full suite twice; commit.
