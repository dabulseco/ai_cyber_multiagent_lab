# IT Track 5a: IT Phases, Directory Console, Ticket Queue — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Open the IT track: the IT phase sequence, an account and group admin console, a help-desk ticket queue with a
documentation step, one graded lab with a Fix phase, one graded lab without one, and a practice walk-through for each tool.

**Architecture:** Two new deterministic text-console engines (`directory.py`, `tickets.py`) follow the pattern of the Cyber
consoles: `Section.from_spec` raises `ValueError`, `run_x(text, section, changes_allowed) -> ToolResult` never raises,
`check`/`valid_check`, `reveal_followups`, `snapshot`, no verdicts. Phases become per-track data. The session, world,
review, replay and lab page gain the two tools the same way 4b to 4d added theirs.

**Tech stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 2, 7, 7a, 11 step 5, 11b).

Step 5 is split by tool, as step 4 was. **5a** (this plan): framework, directory console, ticket queue.
**5b**: network configuration console (DHCP, DNS, ping, traceroute, ipconfig) and backup and restore console.
**5c**: patch manager and MDM console.

## Global Constraints

- Simulators are deterministic and are plain code. Student input never raises.
- Same simulators for high school and college. No simplified tool.
- A console reports; it never says what the right fix is.
- Graded labs never say which check is unmet. Practice does.
- Nothing from the answer key reaches the student page or the tutor prompt.
- Official scores are entered by the instructor by hand. State checks are evidence, not a score.
- Every simulator ships with a practice walk-through on different data from its graded lab.
- Existing Cyber exercises, session files and packages keep working unchanged.

## Review Focus

1. A ticket follow-up names a check from another section (the directory). A world whose follow-up names a check the
   world cannot read must fail to load, not fail at Verify.
2. Free text typed by a student (`note`, `reply`, `resolve`) reaches the session file and Instructor Review. Control
   characters, very long text and text that looks like a command must be stored as plain, bounded text.
3. PowerShell-style input: quotes, `-Param:value`, a `$` on a computer name, a trailing pipe, an unknown parameter,
   a cmdlet in any letter case. None may raise; each gets a real-style error.
4. An IT exercise with no Fix step and no Verify step must run from start to finish, and the phase strip must show
   only the phases it has.
5. Two action steps in one exercise (Fix, then Document): evidence recorded on later steps must cover both sets of
   checks, and a practice refusal must name only the current step's unmet checks.

---

### Task 1: Phases per track

**Files:** modify `app/core/lab/exercise.py`, `app/core/lab/session.py`, `app/lab_page.py`,
`app/instructor_review_page.py`; test `tests/lab/test_it_phases.py`.

**Produces:**
- `exercise.IT_PHASES = ("setup", "diagnose", "fix", "verify", "document")`, `TRACK_PHASES = {"cyber": PHASES, "it": IT_PHASES}`,
  `PHASE_LABELS` (all eight names), `CHANGE_PHASES = ("defend", "verify", "fix")`.
- `exercise.phases_used(exercise) -> tuple[str, ...]`: the track's phases that at least one step uses, in track order.
- `load_exercise` rejects an unknown track and a phase that is not in the exercise's track.
- `session.RESPONSE_PHASES` is `CHANGE_PHASES`. Action steps merge their checks: evidence on an action step is that
  step's checks; evidence on later non-action steps is every action step's checks so far.
- Lab page: the strip shows `phases_used`; the action button reads "I'm done containing" (defend), "I'm done fixing"
  (fix), "I'm done documenting" (document), otherwise "I'm done with this step".

Tests: an IT exercise with all five phases loads; with only setup, diagnose, document loads and `phases_used` is those
three; a Cyber exercise with phase `fix` is refused; an unknown track is refused; changes are allowed in `fix`;
merged evidence across two action steps; practice refusal names only the current step's checks.

### Task 2: Directory console engine

**Files:** create `app/core/lab/directory.py`; test `tests/lab/test_directory.py`.

**Produces:** `Directory.from_spec(spec)`, `run_directory(text, directory, changes_allowed) -> ToolResult`, `CHECKS`.

World section `directory`: `domain`, `now` (`YYYY-MM-DD HH:MM:SS`), `users` (sam, name, ou, title, department, manager,
description, enabled, locked, bad_logons, last_bad, last_logon, password_last_set, password_expired,
password_never_expires, must_change, expires (`YYYY-MM-DD` or empty), protected), `computers` (name, ou, enabled, os,
last_logon, description, managed_by), `groups` (name, ou, scope, category, description, managed_by, members, protected),
`events` (index, time, id, message), `followups` (`when` as in the timeline builder, `event`, optional `lock`).
Limits: 500 users, 300 computers, 200 groups, 500 events, 20 follow-ups.

A restricted, documented subset of the Active Directory PowerShell module. Cmdlet and parameter names in any case.
- Read: `Get-ADUser`, `Get-ADComputer`, `Get-ADGroup` (`<identity>` or `-Identity`, `-Properties *|a,b`, or
  `-Filter *` / `-Filter "Prop -eq|-like 'value'"`), `Get-ADGroupMember <group> [-Recursive]`,
  `Get-ADPrincipalGroupMembership <identity>`, `Search-ADAccount -LockedOut|-AccountDisabled|-AccountExpired|-PasswordExpired
  [-UsersOnly|-ComputersOnly]`, `Get-EventLog -LogName Security [-InstanceId n] [-Newest n]`, `help`.
- One pipe stage: `Format-List`/`fl`, `Format-Table`/`ft`, `Select-Object`/`select` (each with a property list), `Measure-Object`/`measure`.
- Change: `Unlock-ADAccount`, `Enable-ADAccount`, `Disable-ADAccount`, `Set-ADAccountPassword <id> -Reset`,
  `Set-ADUser <id> -ChangePasswordAtLogon $true|$false`, `Add-ADGroupMember <group> -Members a,b`,
  `Remove-ADGroupMember <group> -Members a,b`, `Set-ADAccountExpiration <id> -DateTime <date>`, `Clear-ADAccountExpiration <id>`.
- Output is PowerShell's list layout (`Name : value`), dates as `YYYY-MM-DD HH:MM:SS`. A change that succeeds prints
  `(no output: the command completed)`, since the real cmdlets print nothing. Errors use the real wording
  (`Get-ADUser : Cannot find an object with identity: 'x' under: 'DC=...'.`). A protected object answers
  `Insufficient access rights to perform the operation`.
- Changes are refused until `changes_allowed`, and after `reveal_followups`.

Checks: `dir_unlocked`, `dir_enabled`, `dir_disabled`, `dir_password_reset`, `dir_password_not_reset`, `dir_must_change`,
`dir_unchanged` (each a list of identities); `dir_members`, `dir_not_members` (`[[group, member]]`, nested membership
counts); `dir_expiry` (`[[identity, [dates or "never"]]]`).
Snapshot: the changes made, in order, as `{"object", "change"}` rows (at most 200).

### Task 3: Ticket queue engine

**Files:** create `app/core/lab/tickets.py`; test `tests/lab/test_tickets.py`.

**Produces:** `TicketQueue.from_spec(spec)`, `run_tickets(text, queue, changes_allowed=True) -> ToolResult`, `CHECKS`,
`TicketQueue.conditions()` (every follow-up condition, for the world to validate),
`TicketQueue.reveal_followups(holds: Callable[[str, object], bool]) -> int`.

World section `tickets`: `now`, `me`, `my_group`, `groups`, `categories`, `kb` (id, title, text), `tickets` (id, opened,
requester, contact, department, site, channel, subject, description, priority `p1`..`p4` or empty, category, status
`new|open|pending|resolved`, group, assignee, linked_to, comments, notes), `followups` (`when`, `ticket`, `from`, `time`, `text`).
Limits: 300 tickets, 60 articles, 40 groups, 40 categories, 30 follow-ups, 30 notes and replies per ticket, 1000 characters each.

Commands: `help`, `show queue [mine|all|unassigned]`, `show ticket <id>`, `search <words>`, `show kb`, `show article <id>`,
`show groups`, `show categories`, `set priority <id> <p1-p4>`, `set category <id> <category>`, `assign <id> <group>`,
`link <id> <parent>`, `unlink <id>`, `note <id> <text>`, `reply <id> <text>`, `resolve <id> <text>` (at least 10
characters), `reopen <id>`.
Priority, category, assignment and links lock when the Verify step begins; notes, replies, resolve and reopen stay
open until the session ends. A follow-up adds a reply from a named person to a ticket, marked new in the queue.

Checks: `tickets_priority`, `tickets_category`, `tickets_assigned` (`[[id, [allowed values]]]`), `tickets_grouped`
(`[[id, id, ...]]`: all linked into one group), `tickets_resolved`, `tickets_not_resolved`, `tickets_noted` (the student
wrote at least 40 characters of notes or resolution), `tickets_replied` (lists of ids).
Snapshot: one row for each ticket the student changed: ticket, priority, category, group, status, linked_to, notes, replies.

### Task 4: Wiring

**Files:** modify `world.py`, `exercise.py`, `session.py`, `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`;
tests `tests/lab/test_tool_sections_5a.py`, `tests/package/test_package_it.py`, `tests/test_lab_it_smoke.py`, rows in
`tests/test_instructor_review_tools_smoke.py`.

- `World.directory`, `World.tickets`; `World.can_check(name, value) -> bool` for any check the world can read;
  `World.load` refuses a ticket follow-up whose condition `can_check` rejects. At Verify, ticket follow-ups are decided
  first, on the state the student left, then the directory's.
- Snapshot keys `directory_changes`, `ticket_state`; review tables "Directory changes", "Tickets".
- `TOOLS`, `TOOL_SECTIONS`, `CHECK_TOOLS`, `NOTEBOOK_TOOLS` (tickets), `STATE_CHECK_LABELS`, `TOOL_ACTIONS`, `TEXT_CONSOLES`
  (`PS>` / "Run directory command", `tickets>` / "Run ticket command"), `LOCKED_NOTES` (directory, "until the Fix phase").

### Task 5: Content

Build scripts in the scratchpad write the JSON; tests `tests/lab/test_it_content.py`.

- Worlds `directory_practice_centre`, `tickets_practice_makerspace`, `access_requests_freight`, `queue_triage_college`.
- `directory_basics_practice` "Practice: Directory Console Basics"; `tickets_basics_practice` "Practice: Ticket Queue Basics".
- `access_requests_directory` "Accounts and Access: Work Three Help-Desk Tickets" (tools tickets, directory; all five IT
  phases). Three tickets, each with a tempting wrong fix: a contractor whose account has expired and who reports a bad
  password; a user who is locked out again and again by a replaced laptop that was never retired; a request to copy a
  senior colleague's access for a new hire.
- `queue_triage_no_fix` "Service Desk Triage: Sort the Morning Queue" (tools tickets; no Fix phase). Twelve tickets:
  four are one outage, one is a social-engineering password request, one loud request is low priority, one quiet
  request is urgent.
- Replays `access_requests_careful`, `queue_triage_careful`.
- Content tests: every exercise fits its world; a sound path meets every check; each tempting wrong path fails the
  check written for it and produces its follow-up; practice paths run start to finish; no graded answer appears in a
  practice world.

### Task 6: Docs

README (tools, labs, checks, IT phases), spec status line.
