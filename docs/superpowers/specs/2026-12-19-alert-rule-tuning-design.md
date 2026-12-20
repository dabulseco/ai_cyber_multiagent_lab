# Alert Rule Tuning: Thresholds, Precision and Recall (Chapter 23) — Design

Status: APPROVED by the instructor on 2026-12-19, including its three [my call] items. Plan: `docs/superpowers/plans/2026-12-19-alert-rule-tuning.md`. Built on 2026-12-19 and merged into `feature/textbook-scenarios-round2`; an independent review's findings were fixed (rule 2 now accepts 137 to 180 MB, precision and recall are separate steps).
Items marked **[my call]** are assumptions made by the author, not decisions made by the instructor.

Parent designs: `2026-11-26-hands-on-tutor-lab-design.md` and `2026-12-16-textbook-scenarios-design.md` (the
alert queue, section 6). Everything in both still holds. This document adds to the alert queue console.

## 1. Intent and why

`TEXTBOOK_ALIGNMENT.md` rates Chapter 23 Partial for one reason: in the lab a threshold "can be read but not
set", and precision and recall "are not taught or counted". The chapter's objectives ask a student to explain
how moving a threshold trades false alarms for missed attacks, to choose a threshold from the cost of each
mistake, and to explain precision, recall and why base rates matter. The chapter's own in-page model lets a
student move a threshold over a month of made-up sign-ins. The lab should go one step further, as it does
elsewhere: the student changes a real rule, and sees at Verify what the next weeks brought.

Success looks like: a student can say, with numbers they counted themselves, what a rule's precision and recall
were last month, what they would be at another setting, why they chose the setting they did, and what that
setting then caught and missed.

## 2. Goals

1. The alert queue can show a rule's history, try a rule at another setting against that history, and change
   the setting.
2. One practice walk-through and one graded exercise, on different organisations and different data.
3. The student counts precision and recall by hand at least once before any command gives them the four counts.
4. The graded exercise has no perfect setting, has one rule that should be left alone, and has one incident no
   setting of the rule catches.
5. Chapter 23 moves to Strong.

## 3. Non-goals and anti-goals

Non-goals:
- Writing a detection rule from nothing, or a rule language. A rule's setting here is two choices: what it
  counts, from a short list the world gives, and the number.
- Changing round 1's two alert queue exercises or their worlds.
- Mean time to detect and dwell time as calculations. The chapter names them; they are for a later step.
- Changes to the textbook or the two `.docx` manuals.

Anti-goals:
- A console that prints precision and recall as finished numbers, so the student never divides anything.
- A history that says which past alert was "real". It says how each was closed, by whom and why, as a real
  queue's history does.
- One right number. The check accepts a range, and the rubric grades the reason.
- A setting that is free. Every setting costs something that `show events` shows at Verify.
- The textbook's own numbers (62 ordinary bursts and 5 attacks) or its Monday-morning example.

## 4. Constraints

All inherited: output from code only and deterministic; student input never raises; nothing from the answer key
on the page or in the tutor prompt; the graded lab never says what is still open; documentation address ranges
and `.example` domains; ninth-grade reading level; content review clean; existing exercises, worlds, session
files, replays and packages keep working unchanged; Python 3.11, no new dependencies.

One new constraint: a world with no `tuning` part behaves exactly as now, and the new commands answer with an
ordinary error line there.

## 5. Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Extend the alert queue engine: an optional `tuning` part in the `alerts` section, three new commands, two new checks, and follow-ups worked out from the student's setting. | Engine work in one file plus wiring, about a third of round 1. The only option in which the setting is state a check can read and Verify can answer. |
| B | Content only: last month's alerts as a SIEM index; the student counts in the SIEM and writes a recommended threshold. | No engine work. The threshold is still only read, which is the gap the alignment names, and Verify cannot respond to the choice. |
| C | A separate "detection rules" console. | Cleanest separation. A second console for what is one screen of a real queue's settings, with its own practice, help and review tables. |

**[my call]** A.

## 6. What the alert queue gains

**World.** `alerts.tuning` is a list, one entry per rule that can be tuned:
- `rule`: the rule's name.
- `measures`: the things the rule could count, each with a name in words (for example "failed sign-ins" and
  "different accounts tried"). Two or three.
- `setting`: the measure and the number in force at the start.
- `history`: last month's candidate events for this rule. Each has an id, a time, an entity, its value on every
  measure, and how it was closed: the closing note, and whether an incident was opened for it. An incident that
  the rule never alerted on appears too, marked as found another way, with how.
- `next`: the following weeks' candidate events in the same form. Never shown. Used at Verify.
- `costs`: in words, what one false alarm costs here and what one missed incident costs.

**Reading (any phase):**
- `show history <rule>`: the month's candidate events with their values and how each was closed. No ratios.
- `show setting <rule>`: what it counts and the number now, and the other things it could count.
- `try rule <rule> <measure> <number>`: runs that setting over the history and prints four counts and nothing
  else: alerts it would have raised; how many of those had an incident opened; how many did not; incidents it
  would not have alerted on. It changes nothing.

**Changing (Defend and after, fixed when Verify begins):**
- `set rule <rule> <measure> <number>`.

The alert queue is the analyst's own record and is open from the first step. A rule's setting is the
organisation's, so `set rule` follows the Defend rule, the way the agent console separates marking from
changing.

**Verify.** The engine runs the student's setting over `next` and adds to `show events`, for each tuned rule:
how many alerts it raised in those weeks, how many led to an incident, how many did not and what each cost, and
each incident it did not alert on with how it was found and how late. A world's ordinary follow-ups still work
and may read the new checks.

**Checks:**
- `rules_set`: `[[rule, measure, low, high], ...]`: the rule counts that measure and its number is in the range.
- `rules_unchanged`: rule names whose setting is as it started.

**Instructor Review** shows "Rule settings" (start, end) and "Settings tried" (every `try rule`, in order).

**What a trial is. [my call]** `try rule` is unlimited and free. A student may search for the best counts by
trying. That is what a real analyst does, and the instructor sees every trial. The graded steps ask for the
reason, which trying cannot supply.

## 7. Content

Two exercises, two worlds, two organisations the lab has not used. **[my call]** on every detail; the builder
may change names and numbers but not the teaching points.

| Exercise | Console(s) | Organisation | Mode |
|---|---|---|---|
| `alert_tuning_practice` "Practice: Tuning an Alert Rule" | `alerts` | A youth football league's registration site | practice |
| `alert_rule_tuning` "Alert Rules: Choose a Threshold You Can Defend" | `alerts`, `siem` | A regional bus operator | graded |

**Practice (about fifteen steps).** One rule. Teaches, in order: a rule counts something and has a number;
false alarm and missed incident; reading the history; counting precision by hand (of the alerts raised, what
fraction had an incident); counting recall by hand (of the incidents, what fraction were alerted on); `try
rule` to check the hand count; moving the number each way and watching the two trade; counting a different
thing; base rate (with few incidents, even a good rule's alerts are mostly false alarms); `set rule`; Verify.
The words false positive and false negative are introduced beside false alarm and missed incident.

**Graded.** The security lead says the queue has too many alerts and asks for three rules to be reviewed.
- **Rule 1, failed sign-ins from one address.** Counting failures cannot separate drivers mistyping on a shared
  depot terminal from an outside address trying many accounts. Counting different accounts can. The right
  answer is to change the measure, not only the number.
- **Rule 2, large downloads from the timetable system.** No setting is clean: the two groups overlap. The world
  states that a false alarm here pages the on-call planner at night and a miss exposes staff records. The
  student chooses within a range and defends it from the two costs. One past incident was slow and small, and
  no number catches it; the student says so and says what else would.
- **Rule 3, sign-ins outside working hours.** It looks noisy. Its history shows every incident last month
  alerted here first, and the noise is one night-shift team the SIEM can account for. The right answer is to
  leave it alone. `rules_unchanged` checks that.
- The SIEM is the second source: it shows who the noisy entities are.
- Steps: Set up (which rules, what each counts, how many alerts last month) → Detect (precision and recall of
  rule 1 as it stands, counted by hand) → Investigate (what separates the two groups in each rule; what each
  mistake costs) → Defend (set the rules) → Verify (what the next weeks brought; what the setting missed and
  what would catch it).
- Rubric criteria: counts precision and recall correctly; explains the trade with this rule's numbers; chooses
  what to count, not only how many; chooses from the stated costs; leaves a working rule alone; says what the
  rule still cannot see.

**Replays:** one careful-student replay for the graded exercise.

## 8. What changes outside the new files

- `app/core/lab/alerts.py`: the `tuning` part, the four commands, the two checks, the worked-out follow-ups,
  the snapshot.
- `exercise.py`: `CHECK_TOOLS` gains the two checks. `session.py`: the phase rule for `set rule`.
- `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`, `instructor_review_page.py`, the package
  loader: as each earlier tool plan did, and only where the new state needs showing or checking.
- `README.md`, `COVERAGE_CHECKLIST.md` (alert triage row: "No tuning of detection rules" goes),
  `TEXTBOOK_ALIGNMENT.md` (Chapter 23).

## 9. Left to the builder

The exact command grammar and error wording, table layouts, field names and size limits in the world, how many
events a history holds (enough that hand counting is fair: about thirty to fifty), the numbers, the rubric
wording and the practice steps.
