# Alert Rule Tuning (Chapter 23) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The alert queue can show a rule's history, try a setting against it and change the setting; one practice and one graded exercise use it.

**Architecture:** An optional `tuning` part of a world's `alerts` section, read by `app/core/lab/alerts.py`. Three reading commands and one changing command, two checks, and Verify events worked out from the student's setting. Wiring follows what round 1 did for the alert queue.

**Tech Stack:** Python 3.11, Streamlit, pytest, the `cyber` conda environment (`~/anaconda3/envs/cyber/python.exe -m pytest`).

**Spec:** `docs/superpowers/specs/2026-12-19-alert-rule-tuning-design.md` (approved 2026-12-19, including its three **[my call]** items).

## Global Constraints

- A world with no `tuning` part behaves exactly as now: same output for every existing command, same snapshot keys, same checks. Every existing test passes unchanged.
- Student input never raises and never hangs. A mistake comes back as an error line beginning `Error:`.
- Output comes from code only and is the same for the same commands on the same world.
- `try rule` prints counts and never a ratio, a percentage, or the words precision or recall.
- Nothing in `next` is shown before Verify by any command.
- No new dependencies. Outside addresses from the documentation ranges; invented domains end in `.example`; "Riverbend" nowhere; the textbook's 62 and 5 are not used.
- Graded steps carry no `teach` or `example_command`; instructions read at or below grade 9.0 and pass the content review.

## Decisions the spec left open

**World shape.** `alerts.tuning` is a list of at most 10 entries:

```json
{"rule": "<a rule name from alerts.rules>",
 "measures": ["failed sign-ins", "different accounts tried"],
 "setting": {"measure": "failed sign-ins", "number": 10},
 "costs": {"false alarm": "<words>", "missed incident": "<words>"},
 "review_time": "2026-12-01T09:00:00Z",
 "review_period": "the next four weeks",
 "history": [{"id": "H-01", "time": "...Z", "entity": "...", "values": {"failed sign-ins": 14, "different accounts tried": 1},
              "incident": false, "closed": "<the closing note, at most 160 characters>"}],
 "next": [ "...same shape..." ]}
```

Limits: 1 to 4 measures, each at most 40 characters, unique without regard to case; 1 to 80 history events and 0 to 80 next events; ids unique within the entry and matching `ID_RE`; every event has a whole number from 0 to 1,000,000 for every measure; `number` from 1 to 1,000,000. A malformed part raises `ValueError` beginning `alerts:` at load, as the rest of the section does.

**When an event alerts.** Under a setting (measure, number), an event alerts when its value on that measure is at least the number.

**Grammar.** Rule names and measures hold spaces, so two keywords mark them off:

- `show history <rule>`
- `show setting <rule>`
- `try rule <rule> [counting <measure>] at <number>`
- `set rule <rule> [counting <measure>] at <number>`

Without `counting`, the measure in force is kept. The last ` at ` and the last ` counting ` before it are the separators. Names match without regard to case.

**Output.**
- `show history`: a table with ID, TIME, ENTITY, one column per measure, ALERTED (yes or no, under the setting the world started with), INCIDENT (yes or no) and CLOSED AS.
- `show setting`: what it counts and the number now, the other measures it could count, and the two costs.
- `try rule`: exactly four lines: `Alerts it would have raised: N`, `  with an incident opened: N`, `  with no incident: N`, `Incidents it would not have alerted on: N`. Each trial is kept (at most 200; later ones are run and not kept).
- `set rule`: one line confirming the new setting. Its delta is `{"rule", "measure", "number"}`.
- Before Defend: `Error: rule settings are read-only until the Defend phase. You can use show and try now.` After Verify begins: the existing `ACTED_ON` line.
- On a world with no `tuning`, or a rule that is not in it: `Error: that rule cannot be tuned here. 'show rules' lists the rules.`

**Verify.** `reveal_followups` adds one event per tuning entry, timed at `review_time`, before the world's own follow-ups are worked out:
`Over <review_period>, '<rule>' (counting <measure>, at <number>) raised A alerts. I had an incident opened. F did not; each one: <false alarm cost> M incidents raised no alert; each one: <missed incident cost>` followed, for each missed event, by its id and closing note. Sentences with a zero count are left out except the first.

**Checks.** `rules_set`: `[[rule, measure, low, high], ...]`. `rules_unchanged`: `[rule, ...]`. Both are invalid (so the loader refuses the exercise) when a rule named is not in `tuning` or a measure is not one of the rule's.

**Snapshot.** Only when the world has `tuning`: `rule_settings` (`[{rule, started, now}]`, each a "counting X at N" string) and `rule_trials` (`[{rule, measure, number, raised, incidents, no_incident, missed}]`).

## Review Focus

- `try rule Failed sign-ins at at 5`, `at -3`, `at 5.5`, `at 99999999999999999999`, a 900-character rule name: an error line, no exception.
- A rule whose name contains " at " or " counting ": the last separators are used, and a test pins one such name.
- `set rule` in Detect on a practice world: refused with the Defend line; on an exercise with no Defend phase: the session's "no Fix phase" message, not a promise of a phase that never comes.
- A session file or replay written before this change, on a world without `tuning`: loads and replays to the same result.
- 200 trials then one more: the 201st still prints its counts.

Each is a test in Task 1 or Task 2.

---

### Task 1: Engine

**Files:**
- Modify: `app/core/lab/alerts.py`
- Test: `tests/lab/test_alerts_tuning.py` (new)

**Interfaces:**
- Produces: `run_alerts(text, queue, changes_allowed=True, settings_allowed=True) -> ToolResult`; `AlertQueue.tuning` (list, empty when the world has none); `AlertQueue.trials`; `CHECKS` gains `"rules_set"` and `"rules_unchanged"`; `AlertQueue.tuning_snapshot() -> dict` with keys `settings` and `trials`; module constant `SETTINGS_LOCKED` holding the Defend line above.

- [ ] **Step 1:** Write tests for: loading (each limit above refused with a message starting `alerts:`; a world without `tuning` loads with `queue.tuning == []`); each command's output on a small hand-made world with known counts; `try rule` changing nothing; `set rule` refused when `settings_allowed` is false and after follow-ups; both checks, met and not met, valid and invalid; the Verify event's counts for three different settings; `next` never appearing in the output of any reading command; every Review Focus line that needs no session; help text listing the new commands.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3:** Implement in `alerts.py`. Keep `from_spec`, `check`, `valid_check` and `reveal_followups` as the entry points.
- [ ] **Step 4:** Run `tests/lab/test_alerts_tuning.py tests/lab/test_alerts.py tests/lab/test_alerts_content.py`; all pass.
- [ ] **Step 5:** Commit.

### Task 2: Wiring

**Files:**
- Modify: `app/core/lab/exercise.py` (`CHECK_TOOLS`), `app/core/lab/session.py` (pass `settings_allowed=self.response_console_open` for `alerts`; add `SETTINGS_LOCKED` to `PHASE_REFUSALS`), `app/core/lab/world.py` (snapshot keys), `app/core/evaluation/evidence.py` (labels "Rule settings" and "Settings tried"), `app/lab_page.py` (the alert queue's caption mentions `show history` and `try rule` only when the world has `tuning`), `app/instructor_review_page.py` only if its tables are not driven by `evidence.py`.
- Test: `tests/lab/test_tool_sections_7b.py` (new), additions to `tests/evaluation/test_evidence.py` and `tests/test_lab_alerts_agent_smoke.py`.

- [ ] **Step 1:** Tests: an exercise whose `rules_set` names a rule the world cannot tune is refused by `exercise_fits_world`; in a session `set rule` is refused in Detect and accepted in Defend; with no Defend phase the refusal is the session's no-Fix message; the snapshot of a world without `tuning` has no new key; the evidence shows the two new tables; the old replay `alert_queue_careful` gives the same result as before.
- [ ] **Step 2:** Run; fail. **Step 3:** Implement. **Step 4:** Run the whole suite; all pass. **Step 5:** Commit.

### Task 3: Practice content

**Files:**
- Create: `scripts/gen_world_alert_tuning_league.py`, `data/worlds/alert_tuning_league/`, `data/exercises/alert_tuning_practice.json`
- Test: `tests/lab/test_alert_tuning_content.py` (new; Task 4 adds to it)

Fixed by the spec: title "Practice: Tuning an Alert Rule"; tools `["alerts"]`; a youth football league's registration site; about fifteen steps in the order of spec section 7; one tunable rule.

- [ ] **Step 1:** Tests in the pattern of `tests/lab/test_alerts_content.py`: loads and fits; every `run` step's command runs; every `fact` step's expected answer matches its key and is not on screen; the hand-counted precision and recall in the answer key equal what `try rule` gives at the starting setting; moving the number down raises alerts and lowers misses, and up does the reverse; the walk-through's commands, played in order through a session, finish the exercise.
- [ ] **Steps 2-5:** fail, generate, write, pass, commit.

### Task 4: Graded content and replay

**Files:**
- Create: `scripts/gen_world_alert_tuning_buses.py`, `data/worlds/alert_tuning_buses/`, `data/exercises/alert_rule_tuning.json`, `data/replays/alert_tuning_careful.json`
- Modify: `tests/lab/test_alert_tuning_content.py`

Fixed by the spec: title "Alert Rules: Choose a Threshold You Can Defend"; tools `["alerts", "siem"]`; `prerequisite` `alert_tuning_practice`, not required; a regional bus operator; three rules with the three lessons of spec section 7; all five phases; six criteria.

- [ ] **Step 1:** Tests: loads and fits; rule 1 has a measure and number that separate the two groups completely in the history and none on the starting measure does; rule 2 has no setting with zero false alarms and zero misses, and one incident no number catches; rule 3's history has every incident alerted at the starting setting, and `rules_unchanged` names it; the SIEM accounts for each noisy entity with a search that exists; the accepted range for rule 2 excludes both extremes; the careful replay meets every check; a student who only raises numbers fails `rules_set` for rule 1; a student who changes rule 3 fails `rules_unchanged`, and the Verify events show what it cost.
- [ ] **Steps 2-5:** fail, generate, write, pass, commit.

### Task 5: Documents, full run, review

- Modify: `README.md`, `COVERAGE_CHECKLIST.md` (alert triage row, counts), `TEXTBOOK_ALIGNMENT.md` (Chapter 23 to Strong, summary counts), both specs' status lines.
- [ ] Full suite passes. A fresh reviewer reads the diff and plays the replay. Fix what it finds. Commit.
