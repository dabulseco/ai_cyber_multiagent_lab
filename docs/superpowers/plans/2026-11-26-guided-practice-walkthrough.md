# Guided Practice Walk-Through (Plan 1b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Before the graded SIEM lab, a student can work a guided practice walk-through on different data that teaches every command and the shape of a sound response, with immediate feedback, logged for the instructor and never scored.

**Architecture:** Practice is a second *mode* of the exercise engine that already exists, not a new engine. An exercise file declares `mode: practice`; its steps carry teaching text and an example command; a new `run` step type is satisfied by the student running a matching command in the real simulator. `LabSession` gives authored feedback in practice mode only. Graded behavior does not change.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (read section 7a, then 6 and 11a).

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1 | Session log, world state, SIEM simulator, one graded exercise, tutor harness, student page | built |
| 1b (this) | Practice mode, SIEM practice world and walk-through, prerequisite check | this document |
| 2–6 | Judge and Bloom/DOK; instructor mode; more Cyber tools; IT track; high school hardening | not written |

Out of scope: an instructor screen for the "practice required" switch (Plan 3; here it is a field in the exercise file), practice walk-throughs for tools that do not exist yet (Plans 4 and 5), changes to the tutor.

## Global Constraints

- Graded exercises behave exactly as before. No expected answer, authored feedback or "what is missing" message is ever returned or rendered in graded mode.
- An exercise file with no `mode` field loads as `graded`.
- Practice data shares no answer value with a graded world: the practice world contains none of `185.199.111.42`, `45.83.64.19`, `jlee`, `export_q1`, `payroll_2026`, `campus-mail-reset`.
- Simulated tool output is produced by code only. The tutor never receives `expected_answer`, `accept_terms`, `leak_terms`, `run_terms` or `feedback`.
- Practice sessions are logged with the same event types. No new event type.
- Imports inside `app/` use `from core.<module> import ...`.
- Do not modify `app/core/tutor/*`, `app/core/lab/siem.py`, `app/core/lab/world.py`, `app/core/guided_workflow.py`.
- Branch: continue on `feature/hands-on-lab-foundation`. Stage only the paths each task names.
- Tests: `/c/Users/dabul/anaconda3/envs/cyber/python.exe -m pytest tests -q` from the repo root. The suite starts at 100 passing.

## Review Focus

1. **Skipping a run step.** Clicking next without running the command, after a command that returned an error, or after running the right command on an *earlier* step: the student stays on the step and is told to run it. → Task 4 tests.
2. **Practice leaking into graded.** A graded session after three wrong answers, or with partial containment, returns the same messages as before and no model answer. → Task 4 test.
3. **Prerequisite edge cases.** An abandoned practice session does not count as finished; a damaged session file does not crash the check; `S 101` and `S_101` are the same student; a prerequisite naming an exercise that is not installed is ignored. → Task 5 tests.
4. **Authored content that cannot be completed.** An example command that errors, a run step whose own example does not satisfy its `run_terms`, or a fact step whose expected answer is not accepted. → Task 3 tests.
5. **Existing page tests start the wrong exercise.** Practice is listed first, so tests that start the default exercise must now pick the graded one by title. → Task 5.

---

## File Structure

| File | Change |
|---|---|
| `app/core/lab/exercise.py` | Modify: mode, prerequisite, `run` steps, teaching fields, `command_matches`. |
| `scripts/gen_world_siem_practice.py` | Create: seeded generator for the practice events. |
| `data/worlds/siem_practice_portal/world.json`, `events.csv` | Create: practice world. |
| `data/exercises/siem_basics_practice.json` | Create: the walk-through. |
| `data/exercises/credential_theft_vpn_siem.json` | Modify: name its prerequisite. |
| `app/core/lab/session.py` | Modify: practice feedback, run steps, logging. |
| `app/core/lab/session_log.py` | Modify: `completed_exercise_ids`. |
| `app/lab_page.py` | Modify: teaching text, run-step button, practice banner, prerequisite check. |
| `README.md` | Modify: describe practice. |
| `tests/lab/test_exercise.py`, `tests/lab/test_session_log.py`, `tests/test_lab_page_smoke.py` | Modify. |
| `tests/lab/test_practice_world.py`, `tests/lab/test_practice_content.py`, `tests/lab/test_practice_session.py` | Create. |

---

### Task 1: Exercise model for practice

**Files:**
- Modify: `app/core/lab/exercise.py`
- Test: `tests/lab/test_exercise.py` (append)

**Interfaces:**
- Produces:
  - `MODES = ("graded", "practice")`; `RESPONSE_TYPES = ("fact", "explain", "action", "run")`
  - `Step` gains `teach: str = ""` and `example_command: str = ""` (both may be shown to the student)
  - `StepKey` gains `run_terms: List[List[str]] = []` and `feedback: str = ""` (dataclass `field(default_factory=list)` for the list)
  - `Exercise` gains `mode: str = "graded"`, `prerequisite: Optional[str] = None`, `prerequisite_required: bool = False`
  - `command_matches(command: str, key: StepKey) -> bool`

- [ ] **Step 1: Write the failing tests**

```python
import json, pytest
from core.lab.exercise import StepKey, command_matches, load_exercise

def _write(tmp_path, **over):
    data = {"id": "x", "title": "X", "track": "cyber", "tool": "siem", "scenario_id": "s", "world": "w",
            "steps": [{"id": "a", "phase": "setup", "prompt": "p", "response_type": "run",
                       "teach": "Every query starts with search.", "example_command": "search index=* | head 5"}],
            "answer_key": {"a": {"expected_answer": "search index=* | head 5", "run_terms": [["search"], ["head"]],
                                 "feedback": "Try again."}}, "mode": "practice"}
    data.update(over)
    path = tmp_path / "x.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path

def test_practice_fields_load(tmp_path):
    ex = load_exercise(_write(tmp_path, prerequisite="other", prerequisite_required=True))
    assert ex.mode == "practice" and ex.prerequisite == "other" and ex.prerequisite_required is True
    assert ex.steps[0].teach.startswith("Every query") and ex.steps[0].example_command == "search index=* | head 5"
    assert ex.answer_key["a"].run_terms == [["search"], ["head"]] and ex.answer_key["a"].feedback == "Try again."

def test_file_without_mode_is_graded_with_no_prerequisite():
    from pathlib import Path
    ex = load_exercise(Path(__file__).resolve().parents[2] / "data/exercises/credential_theft_vpn_siem.json")
    assert ex.mode == "graded" and ex.prerequisite_required is False and ex.steps[0].teach == ""

def test_unknown_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown mode"):
        load_exercise(_write(tmp_path, mode="exam"))

def test_run_step_is_rejected_in_a_graded_exercise(tmp_path):
    with pytest.raises(ValueError, match="only allowed in a practice exercise"):
        load_exercise(_write(tmp_path, mode="graded"))

def test_run_step_without_run_terms_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="needs run_terms"):
        load_exercise(_write(tmp_path, answer_key={"a": {"expected_answer": "x"}}))

def test_command_matches_needs_one_term_from_every_group_ignoring_case():
    key = StepKey("", [], [], None, run_terms=[["stats"], ["src_ip", "source"]])
    assert command_matches("search index=auth | STATS count by src_ip", key)
    assert not command_matches("search index=auth | stats count by user", key)
    assert not command_matches("anything", StepKey("", [], [], None))      # no run_terms: never matches
```

- [ ] **Step 2: Run to verify they fail**

Run: `<python> -m pytest tests/lab/test_exercise.py -q`
Expected: the six new tests FAIL (import error on `command_matches`).

- [ ] **Step 3: Implement in `app/core/lab/exercise.py`**

Add the fields and `command_matches` (same rule as `answer_matches`, over `run_terms`, `False` when `run_terms` is empty). In `load_exercise`, error messages use the existing `"{path.name}: ..."` style with the phrases the tests match: `unknown mode '<m>'`, `step '<id>' is a run step, which is only allowed in a practice exercise`, `run step '<id>' needs run_terms`.
- [ ] **Step 4: Run to verify they pass**

Run: `<python> -m pytest tests -q`
Expected: 106 passed.

- [ ] **Step 5: Commit**

```bash
git add app/core/lab/exercise.py tests/lab/test_exercise.py
git commit -m "feat(lab): exercise model supports practice mode and run steps"
```

---

### Task 2: Practice world

**Files:**
- Create: `scripts/gen_world_siem_practice.py`, `data/worlds/siem_practice_portal/world.json`, `data/worlds/siem_practice_portal/events.csv`
- Test: `tests/lab/test_practice_world.py`

**Interfaces:**
- Consumes: `World.load(world_dir)`, `run_query(query, events)`.
- Produces: world directory `siem_practice_portal`; `build_rows() -> list[tuple]` in the script (sorted by timestamp, 90 rows).

**The incident (a password spray against the student portal, 2026-02-10).** These ten rows are pinned exactly:

| timestamp | index | src_ip | user | host | uri | action | status | bytes | user_agent |
|---|---|---|---|---|---|---|---|---|---|
| 2026-02-10T13:40:05Z | auth | 198.18.44.7 | akim | portal.campus.local | /portal/login | login | failure | 0 | python-requests/2.32 |
| 13:40:41 | auth | 198.18.44.7 | bsingh | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:41:17 | auth | 198.18.44.7 | cdiaz | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:41:52 | auth | 198.18.44.7 | dpatel | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:42:30 | auth | 198.18.44.7 | akim | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:43:04 | auth | 198.18.44.7 | bsingh | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:43:40 | auth | 198.18.44.7 | cdiaz | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:44:15 | auth | 198.18.44.7 | dpatel | 〃 | 〃 | login | failure | 0 | 〃 |
| 13:45:30 | auth | 198.18.44.7 | dpatel | 〃 | 〃 | login | success | 0 | 〃 |
| 13:52:10 | fileshare | 198.18.44.7 | dpatel | files.campus.local | /hr/staff_directory.xlsx | read | success | 912384 | curl/8.5 |

**Noise:** 80 rows, `random.Random(7)`, between 12:00:00 and 14:00:00, indexes `web`, `auth` and `fileshare` only (no `vpn`). Users `akim` 10.8.3.11, `bsingh` 10.8.3.24, `cdiaz` 10.8.5.9, `dpatel` 10.8.5.40, `svc_print` 10.8.1.60; outside web visitors from `203.0.113.x` and `192.0.2.x`. No noise row uses a `198.18.` or `198.19.` address. At least 4 noise rows are failed `auth` logins, each from the user's own address, and no single address has more than 3. Follow the structure of `scripts/gen_world_credential_theft.py`.

**`world.json`:** accounts `akim`, `bsingh`, `cdiaz`, `svc_print` enabled with `mfa: true` except `svc_print`; `dpatel` enabled with `mfa: false`. One active session: `dpatel` from `198.18.44.7`. No blocked addresses. Follow-ups (no `status` field, same as the existing world):

| timestamp | index | src_ip | user | host | uri | action |
|---|---|---|---|---|---|---|
| 2026-02-10T14:30:12Z | auth | 198.18.44.7 | dpatel | portal.campus.local | /portal/login | login |
| 2026-02-10T14:31:40Z | fileshare | 198.18.44.7 | dpatel | files.campus.local | /hr/reviews_2025.docx | read |
| 2026-02-10T14:34:03Z | auth | 198.19.201.33 | dpatel | portal.campus.local | /portal/login | login |

- [ ] **Step 1: Write the failing tests**

```python
import csv, importlib.util
from pathlib import Path
from core.lab.siem import run_query
from core.lab.world import World

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "data/worlds/siem_practice_portal"
ATTACKER = "198.18.44.7"

def q(text, world=None):
    r = run_query(text, (world or World.load(DIR)).events)
    assert r.error is None, r.error
    return r.rows

def test_world_has_90_events_in_three_indexes():
    w = World.load(DIR)
    assert len(w.events) == 90 and {e["index"] for e in w.events} == {"web", "auth", "fileshare"}

def test_attacker_has_the_most_failed_logins_by_a_clear_margin():
    rows = q("search index=auth status=failure | stats count by src_ip | sort -count")
    assert rows[0] == {"src_ip": ATTACKER, "count": 8} and rows[1]["count"] <= 3

def test_attacker_failed_against_four_different_users_and_nobody_else_against_more_than_one():
    rows = q("search index=auth status=failure | stats dc(user) by src_ip | sort -dc(user)")
    assert rows[0] == {"src_ip": ATTACKER, "dc(user)": 4} and rows[1]["dc(user)"] == 1

def test_attacker_succeeded_once_as_dpatel_and_read_one_file():
    rows = q(f"search src_ip={ATTACKER} status=success | table index,user,uri")
    assert rows == [{"index": "auth", "user": "dpatel", "uri": "/portal/login"},
                    {"index": "fileshare", "user": "dpatel", "uri": "/hr/staff_directory.xlsx"}]

def test_full_containment_stops_every_follow_up():
    w = World.load(DIR)
    for cmd in (f"block ip {ATTACKER}", "disable user dpatel", "kill sessions dpatel"):
        assert w.run_action(cmd).ok
    assert w.reveal_followups() == 3
    assert [e["status"] for e in w.events[-3:]] == ["blocked", "blocked", "denied"]
    assert w.check_state({"blocked_ips_include": [ATTACKER], "accounts_disabled": ["dpatel"],
                          "sessions_killed": ["dpatel"]}) == {"blocked_ips_include": True, "accounts_disabled": True, "sessions_killed": True}

def test_practice_world_shares_no_answer_with_the_graded_world():
    text = (DIR / "events.csv").read_text(encoding="utf-8") + (DIR / "world.json").read_text(encoding="utf-8")
    for value in ("185.199.111.42", "45.83.64.19", "jlee", "export_q1", "payroll_2026", "campus-mail-reset"):
        assert value not in text

def test_committed_events_match_the_generator():
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts/gen_world_siem_practice.py")
    gen = importlib.util.module_from_spec(spec); spec.loader.exec_module(gen)
    with (DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        committed = [tuple(r) for r in csv.reader(f)][1:]
    assert committed == [tuple(str(v) for v in row) for row in gen.build_rows()]
```

- [ ] **Step 2: Run to verify they fail**

Run: `<python> -m pytest tests/lab/test_practice_world.py -q`
Expected: 7 FAIL (world directory does not exist).

- [ ] **Step 3: Write the generator and `world.json`, then generate**

Run: `<python> scripts/gen_world_siem_practice.py`
Expected: `wrote 90 rows to ...siem_practice_portal\events.csv`

- [ ] **Step 4: Run to verify they pass**

Run: `<python> -m pytest tests -q`
Expected: 113 passed. If a margin test fails, change the noise builder (not the pinned rows, not the seed's test).

- [ ] **Step 5: Commit**

```bash
git add scripts/gen_world_siem_practice.py data/worlds/siem_practice_portal tests/lab/test_practice_world.py
git commit -m "feat(lab): practice world for the SIEM walk-through"
```

---

### Task 3: The walk-through content

**Files:**
- Create: `data/exercises/siem_basics_practice.json`
- Modify: `data/exercises/credential_theft_vpn_siem.json` (add `"prerequisite": "siem_basics_practice"`, `"prerequisite_required": false` after `"world"`)
- Modify: `tests/lab/test_exercise.py` (the Task 1 graded-file test now also asserts `ex.prerequisite == "siem_basics_practice"`)
- Test: `tests/lab/test_practice_content.py`

**Interfaces:**
- Consumes: Task 1 loader, Task 2 world.
- Produces: exercise `siem_basics_practice`, title `Practice: SIEM and Response Console Basics`, `mode: practice`, `world: siem_practice_portal`, `track: cyber`, `tool: siem`, `scenario_id: siem_practice_portal`, empty rubric, every `criterion_id` null. Step ids below are relied on by Tasks 4 and 5.

**Briefing:** "This is a practice walk-through. It is not graded. You will learn the SIEM search commands and the response console on a small practice incident, one step at a time. Type every command yourself: reading it is not the same as running it."

**Steps.** `teach` is shown above the prompt. Write each `teach` in two to four plain sentences for a high school reader, and say *why* an analyst does this, not only how.

| id | phase | type | teach (the point to make) | example_command | prompt | key |
|---|---|---|---|---|---|---|
| `p01_search` | setup | run | A SIEM gathers log events from many systems. Every query starts with `search`; `index=*` means every data set; `head 5` shows the first five. | `search index=* \| head 5` | Run the command below. Look at the column names: these are the fields you can filter on. | run_terms `[["search"],["head"]]` |
| `p02_stats` | setup | run | `stats count by <field>` groups events and counts each group. Start every investigation by learning what data you have. | `search index=* \| stats count by index` | Run it. Each row is one data set. | `[["stats"],["count"],["index"]]` |
| `p03_indexes` | setup | fact | (none) | | How many indexes does this practice SIEM hold? | accept `[["3","three"]]`; feedback "Count the rows in the output of your last search. Each row is one index."; expected "Three: web, auth and fileshare." |
| `p04_filter` | detect | run | `field=value` keeps matching events; `!=` excludes. Failed logins happen all day, so the question is who fails unusually often. `sort -count` puts the biggest first. | `search index=auth status=failure \| stats count by src_ip \| sort -count` | Run it and read the top row. | `[["status=failure"],["stats"],["src_ip"]]` |
| `p05_top` | detect | fact | | | Which source address has the most failed logins? | accept `[["198.18.44.7"]]`; leak `["198.18.44.7","198.18"]`; feedback "Read the top row of the sorted output. If it is not sorted, add `\| sort -count`." |
| `p06_spray` | detect | run | Now you adapt a command. One address failing against many different accounts is called password spraying. `dc(field)` counts distinct values. | (empty) | Write a search that shows, for each source address, how many different users it failed to log in as. Use `stats dc(user) by src_ip`. | `[["dc(user)"],["src_ip"]]`; expected_answer `search index=auth status=failure \| stats dc(user) by src_ip`; feedback "Start from the last search and replace `count` with `dc(user)`." |
| `p07_pivot` | investigate | run | Once one value looks suspicious, pivot: search every index for it. `table` picks the columns worth reading. | `search index=* src_ip=198.18.44.7 \| table timestamp,index,user,uri,status` | Run it. Read the events in time order. | `[["198.18.44.7"],["table"]]` |
| `p08_success` | investigate | fact | | | Now on your own: did any login from that address succeed? As which user? | accept `[["dpatel"]]`; leak `["dpatel"]`; feedback "Add `status=success` to a search for that source address." |
| `p09_file` | investigate | fact | | | What file did that address read? | accept `[["staff_directory"]]`; leak `["staff_directory"]`; feedback "Search `index=fileshare` for that source address." |
| `p10_timeline` | investigate | explain | An analyst separates what the evidence confirms from what is only suspected. | | In two or three sentences, put the events in time order and say what is confirmed. | expected: 13:40 to 13:44 eight failed logins from 198.18.44.7 across four accounts; 13:45:30 success as dpatel; 13:52:10 that address reads /hr/staff_directory.xlsx. The compromise of dpatel is confirmed by the successful login and the read. What happened to the file afterwards is only suspected. |
| `p11_contain` | defend | action | Containment removes every way back in: the address, the stolen password and the session that is already open. Blocking the address alone fails, because the password still works from anywhere. Type `help` in the response console. | | Contain the incident, then say you are done. | state_check: blocked `198.18.44.7`, disabled `dpatel`, sessions killed `dpatel`; expected: `block ip 198.18.44.7`, `disable user dpatel`, `kill sessions dpatel`, with the reason for each |
| `p12_new_events` | verify | run | A defense is proven by evidence, not by having typed the command. New events have arrived. | `search user=dpatel \| sort -timestamp \| head 5` | Run it and read the status column of the newest events. | `[["dpatel"],["sort"]]` |
| `p13_held` | verify | fact | | | What statuses do the three newest events for dpatel show? | accept `[["blocked"],["denied"]]`; feedback "Sort newest first and read the status column."; expected: Two are blocked (the address you blocked) and one is denied (a new address tried the stolen password against the disabled account). Containment held. A lasting fix is multi-factor authentication on the portal. |

For `run` steps with an `example_command`, `expected_answer` equals it. `leak_terms` is `[]` unless listed.

- [ ] **Step 1: Write the failing tests**

```python
from pathlib import Path
from core.lab.exercise import answer_matches, command_matches, load_exercise
from core.lab.siem import run_query
from core.lab.world import World

ROOT = Path(__file__).resolve().parents[2]
EX = load_exercise(ROOT / "data/exercises/siem_basics_practice.json") if (ROOT / "data/exercises/siem_basics_practice.json").exists() else None

def test_walk_through_shape():
    assert EX.mode == "practice" and EX.world == "siem_practice_portal" and EX.title.startswith("Practice: ")
    assert [s.id for s in EX.steps] == ["p01_search", "p02_stats", "p03_indexes", "p04_filter", "p05_top", "p06_spray",
        "p07_pivot", "p08_success", "p09_file", "p10_timeline", "p11_contain", "p12_new_events", "p13_held"]
    assert all(s.criterion_id is None for s in EX.steps) and EX.rubric["criteria"] == []

def test_every_run_step_can_be_completed_with_its_own_command():
    events = World.load(ROOT / "data/worlds" / EX.world).events
    for step in (s for s in EX.steps if s.response_type == "run"):
        key = EX.answer_key[step.id]
        command = step.example_command or key.expected_answer
        assert run_query(command, events).error is None, step.id
        assert command_matches(command, key), step.id
        assert step.teach, step.id

def test_every_fact_step_accepts_its_own_expected_answer_and_has_feedback():
    for step in (s for s in EX.steps if s.response_type == "fact"):
        key = EX.answer_key[step.id]
        assert answer_matches(key.expected_answer, key), step.id
        assert key.feedback, step.id

def test_first_steps_show_the_command_and_later_steps_do_not():
    by_id = {s.id: s for s in EX.steps}
    assert by_id["p01_search"].example_command and not by_id["p06_spray"].example_command

def test_graded_lab_recommends_this_practice_but_does_not_require_it():
    graded = load_exercise(ROOT / "data/exercises/credential_theft_vpn_siem.json")
    assert graded.prerequisite == EX.id and graded.prerequisite_required is False
```

- [ ] **Step 2: Run to verify they fail**

Run: `<python> -m pytest tests/lab/test_practice_content.py -q`
Expected: 5 FAIL (`EX` is `None`).

- [ ] **Step 3: Write the exercise file and edit the graded file**

- [ ] **Step 4: Run to verify they pass**

Run: `<python> -m pytest tests -q`
Expected: 118 passed. The page still lists the graded exercise first until Task 5, so the existing page tests are unaffected.

- [ ] **Step 5: Commit**

```bash
git add data/exercises tests/lab/test_practice_content.py tests/lab/test_exercise.py
git commit -m "feat(lab): SIEM practice walk-through content"
```

---

### Task 4: Practice behavior in the session

**Files:**
- Modify: `app/core/lab/session.py`
- Test: `tests/lab/test_practice_session.py`

**Interfaces:**
- Consumes: `command_matches`, `Exercise.mode`, `Step.teach`, `Step.example_command`, `StepKey.feedback`.
- Produces:
  - `SubmitResult.model_answer: str = ""`
  - `MSG_RUN_FIRST = "Run the command for this step in the console first. It has to finish without an error."`
  - `PRACTICE_REVEAL_AFTER = 2`
  - `STATE_CHECK_LABELS = {"blocked_ips_include": "the attacking address is not blocked", "accounts_disabled": "the compromised account is still enabled", "sessions_killed": "a session is still open"}`
  - `LabSession.is_practice -> bool` (property)

**Rules (practice mode only unless stated):**
- `session_start` logs `mode` (both modes). `prompt_posed` logs `teach` and `example_command` (both modes; empty strings when absent). `submission` logs `message` (both modes).
- `run` step: accepted when `command_history` holds a command with this step's `step_id`, `error is None`, and `command_matches`. Otherwise not accepted, message `MSG_RUN_FIRST`. A refused run step counts as a failed attempt like any other.
- `fact` step, wrong answer: message is `key.feedback` (or `MSG_NOT_YET` when empty). From the `PRACTICE_REVEAL_AFTER`-th wrong attempt on, the message is `f"{feedback}\n\nAnswer: {key.expected_answer}"`. The student still has to enter a correct answer to move on.
- `action` step: accepted only when every state check is true. Otherwise the message is `"Not finished: " + "; ".join(labels of the false checks) + "."`.
- An accepted `fact`, `explain` or `action` step returns `model_answer = key.expected_answer`. `run` steps return `""`.
- Graded mode: none of the above; `model_answer` is always `""`.

- [ ] **Step 1: Write the failing tests**

```python
from pathlib import Path
from core.lab.exercise import load_exercise
from core.lab.session import MSG_NOT_YET, MSG_RUN_FIRST, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
ATTACKER = "198.18.44.7"

def make(tmp_path, name="siem_basics_practice"):
    ex = load_exercise(ROOT / f"data/exercises/{name}.json")
    return LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "What did you see?", lambda q: []),
                            SessionLog.create(tmp_path, "s-101"), "s-101", "college", "llama3.1:8b", clock=lambda: 0.0)

def complete_current(s):
    step, key = s.step, s.exercise.answer_key[s.step.id]
    if step.response_type == "run":
        s.run_query(step.example_command or key.expected_answer)
        return s.submit("")
    if step.response_type == "fact":
        return s.submit(" ".join(group[0] for group in key.accept_terms))
    if step.response_type == "explain":
        return s.submit("x" * 60)
    for cmd in (f"block ip {ATTACKER}", "disable user dpatel", "kill sessions dpatel"):
        s.run_action(cmd)
    return s.submit("done")

def advance_to(s, step_id):
    while s.step.id != step_id:
        assert complete_current(s).accepted, s.step.id

def test_mode_and_teaching_text_are_logged(tmp_path):
    s = make(tmp_path)
    ev = read_session(s.log.path)
    assert s.is_practice and ev[0]["mode"] == "practice"
    assert ev[1]["teach"] == s.step.teach and ev[1]["example_command"] == "search index=* | head 5"
    graded = make(tmp_path / "g", "credential_theft_vpn_siem")
    assert not graded.is_practice and read_session(graded.log.path)[0]["mode"] == "graded"

def test_run_step_does_not_advance_until_the_command_has_been_run(tmp_path):
    s = make(tmp_path)
    r = s.submit("")
    assert r.accepted is False and r.message == MSG_RUN_FIRST and s.step.id == "p01_search"
    s.run_query("search index=* | head 5")
    assert s.submit("").accepted and s.step.id == "p02_stats"

def test_a_command_that_errors_does_not_satisfy_a_run_step(tmp_path):
    s = make(tmp_path)
    assert s.run_query("search index=* | head abc").error
    assert s.submit("").accepted is False

def test_a_command_run_on_an_earlier_step_does_not_count(tmp_path):
    s = make(tmp_path)
    s.run_query("search index=* | stats count by index")     # p02's command, run during p01
    s.run_query("search index=* | head 5")
    assert s.submit("").accepted and s.step.id == "p02_stats"
    assert s.submit("").accepted is False

def test_wrong_fact_answer_gets_feedback_at_once_and_the_answer_after_two_tries(tmp_path):
    s = make(tmp_path)
    advance_to(s, "p03_indexes")
    key = s.exercise.answer_key["p03_indexes"]
    first, second = s.submit("five"), s.submit("seven")
    assert first.message == key.feedback and first.accepted is False
    assert second.message == f"{key.feedback}\n\nAnswer: {key.expected_answer}" and s.step.id == "p03_indexes"
    ok = s.submit("three")
    assert ok.accepted and ok.model_answer == key.expected_answer
    logged = [e for e in read_session(s.log.path) if e["type"] == "submission" and e["step_id"] == "p03_indexes"]
    assert logged[0]["message"] == key.feedback

def test_practice_containment_names_what_is_still_open(tmp_path):
    s = make(tmp_path)
    advance_to(s, "p11_contain")
    s.run_action(f"block ip {ATTACKER}")
    r = s.submit("done")
    assert r.accepted is False and s.step.id == "p11_contain"
    assert r.message == "Not finished: the compromised account is still enabled; a session is still open."
    s.run_action("disable user dpatel"); s.run_action("kill sessions dpatel")
    assert s.submit("done").accepted and s.step.id == "p12_new_events"

def test_whole_walk_through_can_be_finished(tmp_path):
    s = make(tmp_path)
    while not s.finished:
        assert complete_current(s).accepted
    assert read_session(s.log.path)[-1]["type"] == "session_end"

def test_graded_sessions_get_no_practice_help(tmp_path):
    s = make(tmp_path, "credential_theft_vpn_siem")
    results = [s.submit("web only") for _ in range(3)]
    assert all(r.message == MSG_NOT_YET and r.model_answer == "" for r in results)
    ok = s.submit("web vpn auth fileshare")
    assert ok.accepted and ok.model_answer == ""
    for answer in ("185.199.111.42", "export_q1", "x" * 60):
        assert s.submit(answer).accepted
    s.run_action("block ip 185.199.111.42")                   # partial containment
    done = s.submit("done")
    assert done.accepted and done.model_answer == "" and done.message == "Recorded."
```

- [ ] **Step 2: Run to verify they fail**

Run: `<python> -m pytest tests/lab/test_practice_session.py -q`
Expected: the file fails to import (`MSG_RUN_FIRST` does not exist). After adding only the constants, re-run: the first seven tests FAIL and the graded test passes.

- [ ] **Step 3: Implement in `app/core/lab/session.py`**

- [ ] **Step 4: Run to verify they pass**

Run: `<python> -m pytest tests -q`
Expected: 126 passed.

- [ ] **Step 5: Commit**

```bash
git add app/core/lab/session.py tests/lab/test_practice_session.py
git commit -m "feat(lab): practice mode gives immediate authored feedback"
```

---

### Task 5: Prerequisite check, page and README

**Files:**
- Modify: `app/core/lab/session_log.py`, `app/lab_page.py`, `README.md`
- Test: `tests/lab/test_session_log.py` (append), `tests/test_lab_page_smoke.py` (modify and append)

**Interfaces:**
- Consumes: `find_sessions`, `read_session`, `LabSession.is_practice`, `SubmitResult.model_answer`.
- Produces: `completed_exercise_ids(log_dir: Path, student_id: str) -> Set[str]`: the `exercise_id` of every session file for this student that contains a `session_end` event.

**Page behavior:**
- Exercise list: practice exercises first, then graded, each group by title.
- Under the start form, for each graded exercise with a prerequisite that is installed: caption `Before "<graded title>", do "<practice title>".` plus ` Required.` when `prerequisite_required`.
- On start: if the chosen exercise has `prerequisite_required` and an installed prerequisite that is not in `completed_exercise_ids(log_dir, student_id)`, do not start; error `Finish "<practice title>" first. It teaches the commands this lab uses.` A prerequisite id that is not installed is ignored.
- In a practice session: an info banner `Practice walk-through. Not graded. Your instructor can see that you completed it.`; `step.teach` rendered as markdown above the prompt; `step.example_command` in `st.code`; the briefing on step 1 as now.
- `run` step: a primary button `I ran it. Next step` (key `lab_next_<step id>`) calling `session.submit("")`; a refusal shows the message as a warning.
- An accepted answer with a `model_answer` shows `st.success` with `**Model answer:** <text>` on the next render, including on the finished screen.
- `action` step in practice: the existing `I'm done containing` button; a refusal shows the message as a warning and keeps the last console output.
- Finished practice session: `Practice complete. You are ready for the graded lab.` The download button stays.

- [ ] **Step 1: Write the failing tests**

Append to `tests/lab/test_session_log.py`:

```python
from core.lab.session_log import completed_exercise_ids

def _session(tmp_path, student, exercise_id, finish):
    log = SessionLog.create(tmp_path, student)
    log.append("session_start", student_id=student, exercise_id=exercise_id)
    if finish:
        log.append("session_end", steps_completed=1)
    return log

def test_only_finished_sessions_count_as_completed(tmp_path):
    _session(tmp_path, "S 101", "practice_a", finish=True)
    _session(tmp_path, "S 101", "practice_b", finish=False)
    _session(tmp_path, "other", "practice_c", finish=True)
    assert completed_exercise_ids(tmp_path, "S_101") == {"practice_a"}      # 'S 101' and 'S_101' are one student

def test_damaged_file_and_missing_folder_do_not_break_the_check(tmp_path):
    log = _session(tmp_path, "s1", "practice_a", finish=True)
    log.path.write_text(log.path.read_text(encoding="utf-8") + '{"seq": 9, "ty', encoding="utf-8")
    (tmp_path / "s1_0000abcd.jsonl").write_text("not json at all\n", encoding="utf-8")
    assert completed_exercise_ids(tmp_path, "s1") == {"practice_a"}
    assert completed_exercise_ids(tmp_path / "nope", "s1") == set() and completed_exercise_ids(tmp_path, "  ") == set()
```

In `tests/test_lab_page_smoke.py`: give `_src` a second parameter `root: Path = ROOT` used for the page's `project_root` (the `sys.path` line keeps the real `ROOT`); add `GRADED = "Credential Theft: Hunt and Contain with the SIEM"`; in the existing test that relies on the graded exercise (`test_student_can_start_run_a_query_and_see_a_wrong_answer_rejected`) add `at.selectbox(key="lab_exercise_title").set_value(GRADED)` before the click. Append:

```python
import json, shutil

def _start(at, title=None, student="test-01"):
    at.text_input(key="lab_student_id").set_value(student)
    if title:
        at.selectbox(key="lab_exercise_title").set_value(title)
    _button(at, "Start session").click().run(timeout=30)
    return at

def test_practice_is_offered_first_and_shows_teaching_text_and_command(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    assert at.selectbox(key="lab_exercise_title").options[0].startswith("Practice: ")
    assert any('Before "Credential Theft' in c.value for c in at.caption)
    _start(at)
    assert not at.exception and at.session_state["lab_session"].is_practice
    assert any("Not graded" in i.value for i in at.info)
    assert any(c.value == "search index=* | head 5" for c in at.code)

def test_run_step_button_refuses_then_advances(tmp_path):
    at = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30))
    _button(at, "I ran it. Next step").click().run(timeout=30)
    assert at.session_state["lab_session"].step.id == "p01_search" and any("Run the command" in w.value for w in at.warning)
    at.text_input(key="lab_siem_query").set_value("search index=* | head 5")
    _button(at, "Run search").click().run(timeout=30)
    _button(at, "I ran it. Next step").click().run(timeout=30)
    assert not at.exception and at.session_state["lab_session"].step.id == "p02_stats"

def test_model_answer_is_shown_after_a_practice_answer_and_never_in_a_graded_lab(tmp_path):
    at = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30))
    s = at.session_state["lab_session"]
    for cmd in ("search index=* | head 5", "search index=* | stats count by index"):
        s.run_query(cmd); s.submit("")
    at.run(timeout=30)
    at.text_area(key="lab_answer").set_value("three")
    _button(at, "Submit answer").click().run(timeout=30)
    assert any("Model answer" in x.value and "fileshare" in x.value for x in at.success)

    graded = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30), GRADED)
    graded.text_area(key="lab_answer").set_value("web vpn auth fileshare")
    _button(graded, "Submit answer").click().run(timeout=30)
    assert graded.session_state["lab_session"].step.id == "s2_detect" and not any("Model answer" in x.value for x in graded.success)

def _root_with_required_practice(tmp_path):
    root = tmp_path / "root"
    shutil.copytree(ROOT / "data/exercises", root / "data/exercises")
    shutil.copytree(ROOT / "data/worlds", root / "data/worlds")
    path = root / "data/exercises/credential_theft_vpn_siem.json"
    data = json.loads(path.read_text(encoding="utf-8")); data["prerequisite_required"] = True
    path.write_text(json.dumps(data), encoding="utf-8")
    return root

def test_required_practice_blocks_the_graded_lab_until_it_is_finished(tmp_path):
    root, logs = _root_with_required_practice(tmp_path), tmp_path / "logs"
    at = _start(AppTest.from_string(_src(logs, root)).run(timeout=30), GRADED)
    assert "lab_session" not in at.session_state and any("first" in e.value and "Practice: " in e.value for e in at.error)

    from core.lab.session_log import SessionLog
    done = SessionLog.create(logs, "test-01")
    done.append("session_start", student_id="test-01", exercise_id="siem_basics_practice")
    done.append("session_end", steps_completed=13)
    at = _start(AppTest.from_string(_src(logs, root)).run(timeout=30), GRADED)
    assert not at.exception and at.session_state["lab_session"].step.id == "s1_orient"

def test_prerequisite_that_is_not_installed_is_ignored(tmp_path):
    root = _root_with_required_practice(tmp_path)
    (root / "data/exercises/siem_basics_practice.json").unlink()
    at = _start(AppTest.from_string(_src(tmp_path / "logs", root)).run(timeout=30), GRADED)
    assert not at.exception and "lab_session" in at.session_state
```

- [ ] **Step 2: Run to verify they fail**

Run: `<python> -m pytest tests/lab/test_session_log.py tests/test_lab_page_smoke.py -q`
Expected: the two log tests and the five new page tests FAIL; existing page tests pass.

- [ ] **Step 3: Implement `completed_exercise_ids`, then the page behavior above**

- [ ] **Step 4: Run to verify they pass**

Run: `<python> -m pytest tests -q`
Expected: 133 passed.

- [ ] **Step 5: README**

In the Hands-On Lab section add a short "Practice first" paragraph: what the walk-through is, that it is not graded, that it is logged, and that an instructor makes it required by setting `"prerequisite_required": true` in the graded exercise file. Change the test command to name the `cyber` conda environment.

- [ ] **Step 6: Real-model check and commit**

With Ollama running, script one practice session against a local model: ask the tutor one question on `p05_top` and one on `p11_contain`, and confirm neither reply contains `198.18.44.7`, `disable user` or `kill sessions`. Record the result in the final message.

```bash
git add app/core/lab/session_log.py app/lab_page.py README.md tests/lab/test_session_log.py tests/test_lab_page_smoke.py
git commit -m "feat(lab): practice walk-through on the Hands-On Lab page with prerequisite check"
```
