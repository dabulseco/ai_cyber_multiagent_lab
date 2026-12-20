# Round 2b, Part 2: Payments Console, Chapter 19 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A payments console (`payments`), its practice walk-through, and the graded exercise `payout_changes_linked` (Chapter 19).

**Architecture:** One engine, `app/core/lab/payments.py`, in the shape of `app/core/lab/apps.py` (Part 1): a world section, `run_payments` returning `ToolResult`, a notebook part open in every phase, changes in Defend, a Verify rule worked out from the state the student left, checks and a snapshot. Wiring as Part 1 did for `apps`.

**Tech Stack:** Python 3.11, Streamlit, pytest, the `cyber` conda environment (`~/anaconda3/envs/cyber/python.exe -m pytest`).

**Spec:** `docs/superpowers/specs/2026-12-20-textbook-scenarios-round2b-design.md` (approved 2026-12-20). Sections 3, 4, 7, 8 and 9a (points 6 to 8) are the brief. Where 9a and an earlier section differ, 9a holds.

**Depends on:** Part 1 (`docs/superpowers/plans/2026-12-20-round2b-apps-console.md`) being merged into the branch, because both parts extend the same lists in `exercise.py`, `world.py` and `session.py`.

## Global Constraints

The same as Part 1's, with `payments:` as the loader's message prefix, and these added:

- No bank account number is ever shown or stored in full. A bank detail is a bank's name (invented, not a real bank's) and the last four digits. No sort code, routing number, IBAN or card number appears anywhere.
- Phone numbers are from a range reserved for fiction and pass the content review's "looks real" check; if none passes, phone contacts are named in words ("the mobile on file ending 14") with no full number.
- The console marks nothing as fraud and nothing as honest, and which bank details are a payee's own is never printed.
- Nothing from the fraudster's later attempts is shown before Verify.

## Decisions the spec left open

**World shape.** `payments` is a dict:

```json
{"now": "..Z",
 "run": {"time": "..Z", "name": "Friday rider payments"},
 "controls": ["<a rule in force, in words>"],
 "payees": [{"id": "R-1042", "name": "...", "phone_on_file": "<words or number>", "phone_confirmed": "2026-03-..",
             "email_on_file": "...@....example", "email_confirmed": "2025-11-..",
             "details": "D-1", "own": ["D-1"], "locked": false}],
 "details": [{"id": "D-1", "bank": "<invented bank>", "last4": "4471"}],
 "changes": [{"id": "C-201", "time": "..Z", "payee": "R-1042", "by": "<the account or staff member>",
              "address": "...", "device": "<words>", "channel": "portal|email request|phone",
              "from": "D-1", "to": "D-9", "contact_given": "<words or number, or empty>"}],
 "payments": [{"id": "P-3301", "payee": "R-1042", "amount": "412.60", "state": "pending|sent", "sent": "..Z", "to": "D-1"}],
 "verify": {"attempts": [{"id": "A-1", "time": "..Z", "payee": "R-1042", "to": "D-9", "address": "...", "device": "..."}]},
 "followups": [ "...the alert queue's form; may read any check the world can read..." ]}
```

`own` is never shown. Limits as module constants: 200 payees, 400 bank details, 300 changes, 400 payments, 20 controls, 30 attempts, 20 follow-ups, 400 characters a text.

**Commands.** As spec section 7. `link`, `unlink` and `note` work in every phase until Verify; `hold payment`, `release payment`, `restore payee`, `lock payee`, `unlock payee` and `contact payee` need `changes_allowed`. `restore payee` sets the payee's details to the `from` of its latest change and records a new change by "you". `contact payee <id> by <channel>` takes exactly `phone on file`, `email on file` or `number in the change`; the last is refused for a payee whose latest change gave no contact number. A contact cannot be undone and the help text says so.

**The Verify rule.** In this order:
1. each attempt, in time order: a locked payee refuses it (`refused: payee is locked`); otherwise the payee's details become the attempt's `to`;
2. the run: every `pending` payment that is not held becomes `sent` to the payee's details at that moment; a held payment stays `held`;
3. contacts: for each contact made, an event. By a detail on file: the payee answers, and says whether they asked for the change (true when the latest change's `to` is in `own`). By the number in the change: "the person who answered confirmed the change" whatever the truth.

`show events` after Verify lists the attempts with their outcomes, every payment of the run with where it went (bank and last four), each contact's result, then any follow-up events.

**Checks.** `changes_grouped` (the listed changes, and no others, in one group), `payments_safe` (ids: not sent, or sent to details in the payee's `own`), `payments_paid` (ids: sent to details in the payee's `own`), `payees_restored`, `payees_not_restored`, `payees_locked` (ids), `payees_contacted` (`[[payee, [accepted channels]]]`: contacted by an accepted channel and by none outside the list). `payments_safe` and `payments_paid` are worked out by running the Verify rule over a copy of the present state, so they can be read before Verify and do not change state.

**Snapshot keys** (only for a world with `payments`): `payment_groups`, `payment_holds`, `payee_changes` (restored, locked, contacted and by which channels). Evidence labels: "Groups", "Payments", "Payees".

## Review Focus

- Odd input to every command (empty, 900 characters, unicode, ids in mixed case, `contact payee R-1 by carrier pigeon`, `link` with one id or the same id twice): an `Error:` line, never an exception.
- `restore payee` twice, on a payee with no change, and on a locked payee: a clear line and no corrupted history.
- An attempt on a payee the student restored but did not lock: the run pays the attempt's details, and `payments_safe` reads false before Verify as well as after.
- Reading `payments_safe` or `payments_paid` before Verify changes nothing: the same check read twice gives the same answer and the same state.
- No command before Verify prints anything from `verify.attempts` or from `own`.

Each is a test in Task 1 or Task 2.

---

### Task 1: Engine

**Files:** Create `app/core/lab/payments.py`; test `tests/lab/test_payments_console.py`.

**Interfaces — produces:** `PaymentsConsole.from_spec(spec)`; `run_payments(text, console, changes_allowed=True) -> ToolResult`; `valid_check`, `check`, `conditions`, `reveal_followups(holds)`, `snapshot() -> dict` with keys `groups`, `holds`, `payees`; module constants `CHECKS`, `HELP_TEXT`, `LOCKED`, `ACTED_ON`.

- [ ] Tests first (loading and limits; every command; the three parts of the Verify rule; every check met, not met, valid, invalid; phases; the Review Focus lines). Fail; implement; pass; commit.

### Task 2: Wiring

**Files:** as Part 1 Task 2, for `payments`: `exercise.py`, `world.py`, `session.py`, `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`, `instructor_review_page.py` if needed, the package loader. Tests: `tests/lab/test_tool_sections_7d.py`, `tests/package/test_package_payments.py`, additions to `tests/evaluation/test_evidence.py`, `tests/test_lab_payments_smoke.py`.

- [ ] Tests first; fail; implement; whole suite passes; commit.

### Task 3: Practice

**Files:** Create `scripts/gen_world_payments_practice_hall.py`, `data/worlds/payments_practice_hall/`, `data/exercises/payments_basics_practice.json`; test `tests/lab/test_payments_practice_content.py`.

Fixed: title "Practice: Payments Console Basics"; mode practice; tools `["payments"]`; a village hall committee paying its suppliers; fifteen to twenty steps teaching, in order: payees and the details on file; the change history; reading one change (who, from where, by which channel); the pending payments and the run; the change-then-pay pattern; what two changes can share, and linking them; holding a payment and what a hold costs an honest payee; restoring; locking; confirming by a detail on file and why not by the number in the request; Verify.

- [ ] Tests; fail; generate; write; pass; commit.

### Task 4: `payout_changes_linked` (Chapter 19)

**Files:** Create `scripts/gen_world_payout_changes_couriers.py`, `data/worlds/payout_changes_couriers/`, `data/exercises/payout_changes_linked.json`, `data/replays/payout_changes_careful.json`; test `tests/lab/test_payout_changes_content.py`.

Fixed: title "Payout Fraud: Bank Details Change on Several Accounts"; tools `["payments", "siem"]`; `scenario_id` `bec_invoice_fraud`; `prerequisite` `payments_basics_practice`, not required; all five phases; the content of spec section 8 with 9a points 6 to 8: eight changes in forty minutes; six by portal from one device and address after a burst of failed sign-ins the night before; one by an emailed request from a look-alike address; one honest; the run on Friday at 10:00; two later attempts on Friday at 08:30.

- [ ] Tests must include, each driven through a session: the careful replay meets every check; holding every pending payment fails `payments_paid` for the honest rider and shows her paid late; restoring the honest rider fails `payees_not_restored` and sends her pay to the account she closed; restoring the six without locking pays the fraudster for the two that are attacked again; contacting the emailed request's rider by the number in the change fails `payees_contacted` and shows the "confirmation"; grouping only the six portal changes, without the emailed one, fails `changes_grouped`; the SIEM shows the burst of failed sign-ins and the six successes from the shared address, and the honest rider's call to the office.
- [ ] Fail; generate; write; pass; commit.

### Task 5: Documents, full run, review

- [ ] `README.md`, `COVERAGE_CHECKLIST.md` (the phishing and BEC row; counts; open item 2 closes), `TEXTBOOK_ALIGNMENT.md` (Chapter 19; the promised-scenarios table empties; recommendation 1 is done). Full suite passes. A fresh reviewer drives the engine and both exercises; fix what it finds; commit.
