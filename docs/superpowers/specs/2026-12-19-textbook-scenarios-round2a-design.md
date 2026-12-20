# Textbook-Promised Scenarios, Round 2a: Web-Log Alert and Machine-Paced Attack — Design

Status: APPROVED by the instructor on 2026-12-19, including the three [my call] items put to them (where the Verify result shows, "first" graded from the written answer, no running clock). Plan: `docs/superpowers/plans/2026-12-19-textbook-scenarios-round2a.md`. Built on 2026-12-19 on the branch `feature/textbook-scenarios-round2`; an independent review found a containment that passed by cutting everything off, which was fixed with the other findings.
Items marked **[my call]** are assumptions made by the author, not decisions made by the instructor.

Parent designs: `2026-11-26-hands-on-tutor-lab-design.md` and `2026-12-16-textbook-scenarios-design.md` (round 1).
Everything in both still holds. This document adds content and changes no rule.

## 1. Intent and why

Round 1 built the two promised scenarios that had no console. Five remain, and the instructor chose to start
with the two the new alert queue leads into:

- **Chapter 13** (exposed services). The textbook tells students to look for "an incident that begins with an
  alert about unusual requests to a public website", then to read the web log to separate a scanner from
  ordinary visitors, check whether anything was reached, close the exposure, and check afterwards that it is
  closed.
- **Chapter 15** (agentic attack frameworks). The textbook tells students to look for "an incident in which
  several stages of the chain happen within minutes of each other", then to tell machine-paced activity from
  scheduled programs, decide which accounts and machines to cut off first, check that automatic steps fired, and
  write what is known and how sure they are while the clock runs.

Chapter 15 is rated Weak in `TEXTBOOK_ALIGNMENT.md` and Chapter 13 Partial. Success looks like round 1's: a
student who has read the chapter opens the lab, finds the exercise the chapter described, and does every verb
in the chapter's sentence on a console.

The other three (Chapters 14, 19, 20) are round 2b and get their own design.

## 2. Goals

1. Two new graded Cyber exercises, each on a new world and a new organisation, each opening in the alert queue.
2. Every verb in each chapter's "Take it to the lab" sentence is something the student does on a console and a
   check or a rubric criterion can see.
3. Each goes further than the chapter's in-page activity: the student contains the incident and sees at Verify
   what their decisions led to.
4. One careful-student replay for each.

## 3. Non-goals and anti-goals

Non-goals:
- New consoles or new console commands. See section 5.
- New practice walk-throughs. Every console used already has one.
- A running clock, a time limit or a score for speed. **[my call]** See section 5, approach C.
- Web attack content (injection, cross-site scripting). Chapter 13's lab sentence is about the log and the
  exposure, and the textbook teaches injection in its own in-page simulation.
- Changes to the textbook, to the two `.docx` manuals, or to round 1's exercises.

Anti-goals:
- A lab set at Riverbend, or one whose answers can be read off the chapter. The Chapter 13 world does not use a
  forgotten test copy of a portal or booking codes counted upward. The Chapter 15 world does not use accounts
  created with names one digit apart or sixty pages read in nine seconds.
- An exercise in which "fast" always means "hostile". Each world has scheduled programs that are faster than the
  intruder at something.
- A Chapter 15 exercise that names, describes or could help someone find or run an attack framework. The
  intruder is "an automated tool" and nothing more.
- A containment that works by cutting everything off. Each world has things that must stay up.

## 4. Constraints

All inherited: tool output from code only and deterministic; student input never raises; nothing from the answer
key reaches the page or the tutor; the graded lab never says what is still open; outside addresses from the
documentation ranges and invented domains ending in `.example`; instructions at or below the ninth grade; each
shipped exercise passes the content review without an unexplained flag; existing exercises, worlds, sessions,
replays and packages unchanged; Python 3.11, no new dependencies.

## 5. Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Content only. Two exercises, two worlds, on the consoles that exist: the alert queue, the SIEM, the scanner and firewall (Ch 13), the response console and the EDR console (Ch 15). | Least work and no risk to existing exercises. Two things are carried by data and written answers rather than by the engine: which automatic steps fired (a SIEM index), and what to cut off first (an explained answer). |
| B | Add a web-log console for Ch 13 with its own commands (group by address, show sequence). | A third of round 1's work again. The SIEM already holds a `web` index and does `stats count by`, so the console would teach nothing the SIEM does not. |
| C | Add a clock to the session for Ch 15: each command costs simulated time and the intruder advances as it passes. | Makes "while the clock runs" literal. It breaks the rule that the same commands on the same world give the same result regardless of pace, punishes slow readers, and would need every replay and the judge's evidence to carry time. |

The instructor left the choice of approach to the author in round 1 and asked for the author's recommendation
here. **[my call]** A.

What A costs, said plainly: the engine cannot see the order in which a student contained things, so "which to
cut off first" is graded from the student's written answer by the rubric, not by a state check. If the
instructor wants order checked by the engine, that is a small engine change (the session already logs commands
in order) and can be added later without changing these worlds.

## 6. Exercise 1: `web_alert_exposed_admin` (Chapter 13)

Working title: "Web Alert: Scanner or Visitor, and What Did It Reach?" **[my call]** on every detail below; the
builder may change names and numbers but not the teaching points.

- **Organisation:** a town leisure centre with a public website for booking swimming and fitness classes.
- **Consoles:** `alerts`, `siem`, `scan`, `firewall`. Prerequisite (recommended): `alerts_basics_practice`.
- **Scenario link:** `cloud_storage_misconfiguration` is the closest tabletop scenario (an exposure nobody meant
  to leave open); the world is new.

**The story.** The website's server also runs the booking system's management page on a second port. It was
opened to the internet for a contractor months ago and never closed: a misconfiguration, not a software flaw.
Overnight a scanner tries a list of common paths on the public site (nearly all not found), finds the second
port, and gets answers from the management page. One of its requests there returns a large response: an export
of members' names and contact details. The student must find that single line among several hundred.

**The queue.** About eight alerts. One is the unusual-requests alert that starts the incident. The rest make the
student do the chapter's sorting:
- A search engine's crawler: many pages, quickly, but only public pages, in the order the site links them, and
  almost never "not found".
- The centre's own uptime monitor: perfectly regular, the same page every minute, for weeks.
- A real member who mistyped a password several times, then got in.
- The front desk loading the timetable on a wall screen every thirty seconds.
- A second outside address that requested three not-found paths and left: watch or close, either accepted.

**What the SIEM settles.** The `web` index holds two days. The student separates scanner from visitors by rate,
by sequence and by kind of page, which are the chapter's three features, using `stats count by src_ip`, `stats
count by status`, and a read of the scanner's requests in time order. "Was anything reached?" is settled by the
status and the size of the responses on the management port, not by the alert.

**Closing the exposure.** The scanner console shows the management port open from outside. In Defend the
student changes the firewall so that the port is closed to the internet. Checks: `exposure_closed` for the
management port from outside; `needed_connections_kept` for the public site from outside, for the management
port from the office network, and for the uptime monitor. Blocking only the scanner's address does not pass
`exposure_closed`: the door is still open to everyone else, and that is the chapter's point.

**Verify.** The alert queue's `show events` tells the next night: the same scanner from a new address. It is
refused if the port was closed and reaches the export again if only the first address was blocked. The student
scans again and says whether the exposure is closed and what cannot be undone (the export that already left).
This world has no SIEM follow-up lines; see section 8a.

**Steps (seven or eight):** Set up (the queue, and what the server offers to the internet) → Detect (decide
every alert) → Investigate (three features that separate the scanner; what it reached; known, thought, not
known) → Defend (close the exposure, keep the site up) → Verify (scan again, read what followed).

**Rubric criteria (five or six):** triage on evidence; scanner told from visitors by rate, sequence and kind of
page; what was reached, with the line that shows it; exposure closed without breaking what is needed;
verification; stating confidence.

## 7. Exercise 2: `machine_speed_intrusion` (Chapter 15)

Working title: "Machine Speed: An Intrusion That Takes Eleven Minutes". **[my call]** on every detail below.

- **Organisation:** a garden-supply cooperative with a head office and a warehouse.
- **Consoles:** `alerts`, `siem`, `response`, `edr`. Prerequisite (recommended): `alerts_basics_practice`.
- **Scenario link:** `credential_theft_vpn`; the world is new.

**The story.** The student is on call. The briefing gives the time now and the time the first alert was raised:
the intrusion began eleven minutes ago and is still going. In those minutes one outside address signed in with
a staff member's password, listed every account in the directory in a few seconds, signed in to three servers
one after another with a service account whose password sat in a script, read a file share folder by folder in
alphabetical order at a steady rate, and began packing files on one server. No step is clever. Each is ordinary;
the order and the pace are what mark it.

**Scheduled programs that look the same.** The SIEM holds a week, so each has a history the intruder lacks:
- The nightly backup reads far more files, faster, at the same time every night.
- An inventory script lists every account every night.
- The patch service signs in to every machine in order each week.
A student who cuts off whatever is fast takes down the backup server. `hosts_kept_online` and the follow-ups
make that visible.

**Automatic steps.** The cooperative has three automatic responses. A SIEM index `automation` records each time
one was triggered and what it did. The student checks which fired:
- Revoking a session after a sign-in from an unfamiliar country: fired on the staff account at minute two, and
  worked. The intruder had already moved to the service account.
- Locking an account after repeated failed sign-ins: never triggered, because the password was right.
- Isolating a machine that runs an archiving tool on many files: triggered on the server, and the record's
  action is `report-only`. Nothing was isolated.
So one fired and held, one had nothing to fire on, and one fired and did nothing. The alert queue shows the
automation's alerts beside the detection rules' alerts, at the same severity.

**Containment.** Response console: disable the service account and kill its sessions, block the outside address.
EDR console: isolate the server that is packing files. Checks: `accounts_disabled`, `sessions_killed`,
`blocked_ips_include`, `hosts_isolated`, `hosts_kept_online` (the backup server, the patch server and the
machine the inventory script runs on), `processes_stopped` for the archiving process. Disabling the staff
account is accepted but not required, since its session is already revoked; the answer key says so.

**"First."** One Defend step asks what the student cut off first and why. The rubric's top level wants the
service account before the staff account (the staff account is already out; the service account is the one in
use) and the packing server before any other machine. Graded from the written answer; see section 5.

**"While the clock runs."** One Investigate step asks for what is known, what is thought and what is not known
as of the time in the briefing, before containment. The follow-ups at Verify carry timestamps after that time,
so the student sees what the next minutes held: blocked and denied if contained, an upload to an outside
address if the service account was left alone. Lines that depend on the account or the address are new SIEM
events; what depends on the isolated server is told in the alert queue's `show events`. See section 8a.

**Steps (eight):** Set up (the queue; which automatic responses exist) → Detect (decide every alert; which fast
things are scheduled) → Investigate (the chain in order with times; which automatic steps fired; known, thought,
not known) → Defend (contain; what first and why) → Verify (what followed; did it hold; which automatic step
should change).

**Rubric criteria (six):** triage on evidence; machine pace told from scheduled programs by history, not by
speed; the chain in order with times; automatic steps read correctly; containment that is narrow and ordered;
stating confidence.

## 8. What changes outside the new files

- `data/exercises/`: two files. `data/worlds/`: two directories. `data/replays/`: two careful-student replays.
- Tests in the pattern of `tests/lab/test_alerts_content.py`: each world loads; the replay meets every state
  check; each named wrong fix fails the check it should (blocking only the scanner's address; isolating the
  backup server; leaving the service account); each look-alike is settled by a search that exists.
- The shipped content review pin (`tests/package/test_shipped_content_review.py`) gains the two exercises.
- `README.md`: the two exercises. `COVERAGE_CHECKLIST.md`: the firewall, web-log and EDR rows.
  `TEXTBOOK_ALIGNMENT.md`: Chapters 13 and 15, and the list of promised scenarios (three remain).
- No file in `app/` changes. If building shows one must, the builder stops and says so before changing it.

## 8a. What the reviewer's read of the code settled

A reviewer checked the content-only claim against the code before this design was handed over.

- **Both tool combinations load and run** (`alerts`+`siem`+`scan`+`firewall`; `alerts`+`siem`+`response`+`edr`),
  and every check named exists. No shipped exercise has combined them before, so the new tests are the first to.
- **New SIEM lines at Verify know only two things:** whether an address was blocked and whether an account was
  disabled (`world.py`, `reveal_followups`). They cannot know that a firewall port was closed or a machine
  isolated. The alert queue's follow-ups can read any check. **[my call]** So the outcome that depends on the
  firewall (exercise 1) or on isolation (exercise 2) is told in the alert queue's `show events`, backed by the
  student's own second scan in exercise 1, and `app/` stays unchanged. The other choice is to let new SIEM
  lines read any check, so a student could search the next night's web log and see the refusal there. That is a
  small change to `World.reveal_followups` and is the instructor's to ask for.
- **The SIEM's columns are fixed**, so there is no `port` or `mode` field. **[my call]** The port goes in `host`
  (the site's name with the port after a colon), so `stats count by host` separates the two; the automation
  record's mode goes in `action`.
- **`exposure_closed` cannot take "any" as the outside source**, because the office must stay allowed. The world
  lists the outside networks. Blocking one address still fails the check.
- `processes_stopped` takes a machine and a file path. The scanner sits in a zone the world declares as the
  internet.

## 9. Left to the builder

Names, addresses, times, counts, the exact alerts and rules, the size of each log, the rubric wording, the
number of steps within the ranges above, and which SIEM searches the answer key quotes.

## 10. After this round

Round 2b: a vendor app sign-in (Ch 14), multi-account payout fraud (Ch 19), a hunt with no alert (Ch 20).
Chapter 14 can reuse the AI agent activity console's ideas (an identity that is not a person, with permissions
and keys). Chapter 20 needs weeks of logs and starts with no alert, so it does not open in the queue.
