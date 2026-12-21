# Textbook-Promised Scenarios, Round 2b: Connected Apps, Payouts and a Hunt — Design

Status: APPROVED by the instructor on 2026-12-20, including its [my call] items. Written 2026-12-20.
Items marked **[my call]** are assumptions made by the author, not decisions made by the instructor.

Parent designs: `2026-11-26-hands-on-tutor-lab-design.md`, `2026-12-16-textbook-scenarios-design.md` (round 1) and
`2026-12-19-textbook-scenarios-round2a-design.md`. Everything in them still holds. This document adds two consoles
to the parent design's tool list and changes no rule.

## 1. Intent and why

Three of the textbook's "Take it to the lab" scenarios remain. The instructor chose, on 2026-12-20, to build two
new consoles for them rather than stretch the existing ones, so that every verb in each chapter's sentence is
something a check can see.

- **Chapter 14** (supply chain): "an incident that begins with a trusted vendor's app signing in from an
  unfamiliar network." The student compares the app's activity with its normal pattern, works out what it
  reached, saves the records, removes added keys, narrows the app's permissions, and checks that the way in is
  closed.
- **Chapter 19** (fraud): "an incident in which payout details change on several accounts in a short time." The
  student links the changes by what they share, finds how the accounts were taken over, stops payments not yet
  sent, and decides which honest users to contact and how.
- **Chapter 20** (espionage): "an incident with no alert at the start, where you are given a behavior to hunt
  for." The student states expected findings, searches several weeks of identity, mail and network logs,
  separates the administrator's actions from the intruder's, traces every way back, and writes up what is shown,
  suggested and not known.

Chapters 14 and 20 are rated Partial and Weak in `TEXTBOOK_ALIGNMENT.md`; Chapter 19 Partial. Success looks like
the earlier rounds': a student who has read the chapter finds the exercise it describes and does every verb in
its sentence on a console.

## 2. Goals

1. Two new consoles: a **connected apps console** (`apps`) and a **payments console** (`payments`), each one
   engine in `app/core/lab/`, wired as round 1's consoles were.
2. A practice walk-through for each, on its own organisation and data.
3. Three graded exercises: Chapter 14 and Chapter 20 on the apps console, Chapter 19 on the payments console.
4. Each graded exercise goes further than the chapter's in-page activity: the student changes the organisation's
   systems and sees at Verify what the changes led to, including what they cost.
5. One careful-student replay for each graded exercise.

## 3. Non-goals and anti-goals

Non-goals:
- Setting payment rules (hold periods, second approvers). Chapter 19's objectives include it, but its lab sentence
  does not. **[my call]** The payments console shows the controls in force and the graded exercise asks the
  student to recommend a change in writing. Settable controls can come later without changing these worlds.
- A real identity platform's vocabulary. Permissions are named in plain words ("read every mailbox"), not as a
  vendor's scope strings.
- An attribution engine. Chapter 20's "shown, suggested, not known" is graded by the rubric from writing.
- Changes to the textbook, the two `.docx` manuals, or any earlier exercise.

Anti-goals:
- A lab set at Riverbend, or one that copies the chapter's own examples: no backup supplier holding twenty
  customers' keys, no app called "Calendar Sync", no PayPath, no Lakeshore County benefits office, no Glove Supply
  Co, no billing clerk changing three suppliers at 16:50 on a Friday.
- A console that says which sign-in, change or app is hostile.
- A containment that works by switching everything off. In each world the app, the payee or the account the
  intruder used also does real work, and stopping that work costs something visible at Verify.
- In Chapter 19, a fix that "contacts" people by the details the fraudster supplied. Out-of-band confirmation is
  the lesson; the console makes the channel a choice.
- In Chapter 20, a hunt that a single search answers. The intruder's lines have no errors in them and look like
  the administrator's.

## 4. Constraints

All inherited: output from code only and deterministic; student input never raises; nothing from the answer key
reaches the page or the tutor; neither console prints a verdict; the graded lab never says what is still open;
the package loader refuses an exercise whose tools or checks need a section its world lacks, and a malformed or
oversized section; documentation address ranges and `.example` domains; ninth-grade reading level; content review
clean; existing exercises, worlds, session files, replays and packages unchanged; Python 3.11, no new
dependencies.

One constraint the round 2a builders met: the content review reads at most 200,000 characters of an exercise and
its world. Chapter 20's "several weeks" of logs must fit inside that, so its logs hold what the three log sources
would keep, not every ordinary event (see section 8).

## 5. Approaches

The instructor chose new consoles over reusing existing ones. Within that choice:

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Two consoles; Chapter 20 reuses the apps console for the ways back it must close. | The apps console serves two graded exercises, so its design has to cover both an app the intruder borrowed (14) and an app the intruder set up (20). |
| B | Two consoles; Chapter 20 on the SIEM, mail and firewall only. | Less coupling. But the textbook's quiet intruder stays in through an app's new key, which only the apps console can remove; without it "trace every way back" is graded from writing. |
| C | One general "identity" console for apps and payees. | Fewer files. Two unrelated jobs in one console, and the payments verbs (hold, confirm by phone) have nothing to do with identity. |

**[my call]** A.

**Build order. [my call]** Two plans, built one after the other: first the apps console with its practice and
the Chapter 14 and 20 exercises, then the payments console with its practice and the Chapter 19 exercise.

## 6. The connected apps console (`apps`)

**What it is.** The page of an organisation's cloud office service that lists the outside apps it has let in:
who publishes each, what it is for, who approved it and when, the permissions it holds, the keys it signs in
with, where it signs in from, and what it has done.

**World section:** `apps`.

**Reading (any phase):**
- `help`
- `show apps`: name, publisher, approved by and on, last sign-in, number of permissions and keys.
- `show app <name>`: purpose in words, permissions, keys, the address ranges it may sign in from (if any), the
  state (on or off).
- `show keys <app>`, `show key <app> <key>`: created when and by whom (a person, or the app itself), last used,
  from where.
- `show signins <app> [<day>]`: time, address, key used, result.
- `show activity <app> [<day>]`: what it did after each sign-in (read files in a folder, read a mailbox, searched
  mail for words, added a key, sent mail), with counts.
- `show baseline <app>`: for each earlier week, the addresses, hours and kinds of activity seen.
- `search <words>`
- `show marks`, `show events`

**Marking (the analyst's own record, open from the first step; fixed when Verify begins):**
`mark <signin> outside <reason>`, `mark <signin> inside`, `unmark <signin>`.

**Changing (Defend and after, fixed when Verify begins):**
- `remove key <app> <key>`
- `remove permission <app> <permission>` / `grant permission <app> <permission>` (only permissions the app
  asked for at approval can be granted back)
- `restrict app <app> to <address range>` / `unrestrict app <app>`: the app's keys work only from that range.
- `turn off app <app>` / `turn on app <app>`
- `preserve records <app>`: keeps a copy of the app's sign-ins and activity. Records that are not preserved are
  gone at Verify if the world says they roll over.

**Behaviour that matters:**
- **Reach comes from permissions.** Each activity needs one permission. An activity the app has no permission for
  fails.
- **Verify is a rule, not a model.** The world lists the attempts that come after the student's changes (each:
  a time, an address, a key, an activity) and the app's ordinary work (the same). For each, in order: an app that
  is off does nothing; a removed key is `denied (key)`; an address outside the app's restriction is
  `denied (address)`; an activity without its permission is `denied (permission)`; otherwise it succeeds. The
  ordinary work goes through the same rule, so an app turned off or stripped of what its job needs visibly fails
  at its job.
- **The supplier can be the way in.** An attempt may come from inside the supplier's own address range with the
  supplier's own key, because the supplier was broken into. Restricting addresses does not stop that attempt;
  narrowing permissions does. This is Chapter 14's lesson that consented permissions limit what a stolen key can
  do.
- The console never says which sign-in is out of character, and the baseline is counts, not a judgement.

**Checks:** `signins_marked_outside`, `signins_not_marked_outside` (ids), `app_keys_removed`, `app_keys_kept`
(`[[app, [keys]], ...]`), `app_permissions_removed`, `app_permissions_kept` (`[[app, [permissions]], ...]`),
`apps_restricted` (`[[app, range], ...]`: restricted to that range or narrower), `apps_on` (names),
`app_records_preserved` (names), `app_attempts_stopped` (attempt ids: each ends denied), `app_work_done` (apps:
every piece of ordinary work succeeds).

**Instructor Review** shows "Marked sign-ins", "App settings" (state, permissions, keys, restriction) and
"Preserved records".

## 7. The payments console (`payments`)

**What it is.** The payee side of a payment system: who is paid, the bank details on file and every change to
them, the payments waiting for the next run and those already sent, and the controls in force.

**World section:** `payments`.

**Reading (any phase):**
- `help`
- `show payees`, `show payee <id>`: name, contact details on file (phone, email) with when each was last
  confirmed, bank details now (account shown as its last four digits and its bank), and the change history.
- `show changes [<day>]`, `show change <id>`: time, the account that made it, the address and the device it came
  from, the channel (portal, email request, phone), the old and new bank details' last four digits and bank, and
  the contact number the request gave, if any.
- `show payments [pending|sent|held]`, `show payment <id>`
- `show run`: when the next payment run is, and what it will send.
- `show controls`: the rules in force, in words (read-only in this round).
- `search <words>`
- `show groups`, `show group <id>`, `show events`

**Notebook (open from the first step; fixed when Verify begins):** `link <change> <change> [...]`,
`unlink <change>`, `note <change> <text>`.

**Changing (Defend and after, fixed when Verify begins):**
- `hold payment <id>` / `release payment <id>`
- `restore payee <id>`: puts back the bank details from before the last change. On an honest change this sends
  the next payment to an account the payee closed.
- `contact payee <id> by <phone on file | email on file | number in the change>`: records that the payee was
  contacted and by which channel. At Verify, contact by a detail on file reaches the real person; contact by the
  number the change request supplied reaches whoever made the request.
- `lock payee <id>` / `unlock payee <id>`: no further changes to bank details until unlocked.

**Behaviour that matters:**
- **The payment run happens at Verify.** Every pending payment that is not held is sent to the bank details on
  file at that moment. A held payment is not sent: if it was honest, the payee is paid late, which Verify shows.
- **What the fraudster does next** is listed in the world as attempts (change payee X again at time T); a locked
  payee refuses it.
- The console marks nothing as fraud. Shared details (one device, one address, one new bank, contact numbers that
  match) are there to be found.

**Checks:** `changes_grouped` (the listed changes, and no others, in one group), `payments_held`,
`payments_not_held` (ids), `payees_restored`, `payees_not_restored`, `payees_locked` (ids),
`payees_contacted` (`[[payee, [accepted channels]], ...]`), `payees_not_contacted` (ids).

**Instructor Review** shows "Groups", "Payments" (held or released) and "Payees" (restored, locked, contacted and
by which channel).

## 8. Content

Five exercises, five worlds, five organisations the lab has not used. **[my call]** on every detail below; the
builder may change names and numbers but not the teaching points.

| Exercise | Console(s) | Organisation | Mode |
|---|---|---|---|
| `apps_basics_practice` "Practice: Connected Apps Basics" | `apps` | A community radio station | practice |
| `vendor_app_signin` "Vendor App: A Trusted App Signs In From Somewhere New" | `apps`, `siem` | A family-run removals company | graded |
| `quiet_app_hunt` "Hunt: No Alert, Only a Question" | `apps`, `siem`, `firewall` | A water-sports charity with three lakeside centres | graded |
| `payments_basics_practice` "Practice: Payments Console Basics" | `payments` | A village hall committee paying its suppliers | practice |
| `payout_changes_linked` "Payout Fraud: Bank Details Change on Several Accounts" | `payments`, `siem` | A courier co-operative that pays its self-employed riders weekly | graded |

**Chapter 14, graded.** About six connected apps. One is a supplier's moving-and-storage scheduling app that
syncs the job calendar and reads the shared drive every night from the supplier's documented range.
- At 13:50 on a weekday it signs in from an address it has never used, with its usual key, searches every
  mailbox for "invoice" and "password", adds a second key to itself, and reads the payroll folder.
- A look-alike: another app's first sign-in from a new address the same week is the publisher's announced move
  to a new data centre, which the SIEM's mail index shows as a notice from the publisher.
- The permissions it was approved with include "read every mailbox", which its job never used.
- The supplier was broken into, so one attempt at Verify comes from inside the supplier's own range with the
  supplier's key. Only narrowing the permissions stops it.
- The fix the chapter teaches passes every check: preserve the records; remove the added key; remove "read every
  mailbox" and "add keys to itself"; restrict the app to the supplier's range; keep it on so the night's sync
  runs. Turning the app off contains the attempts and fails `app_work_done`. Removing only the added key leaves
  the supplier-range attempt and the outside attempts with the supplier's key.
- The other apps make the textbook's remove, narrow or keep sort: one not used for a year (remove), one with
  more than it needs (narrow), the rest kept. One Investigate step asks for the sort with a reason each; one
  Defend check holds the removal and the narrowing.
- Steps: Set up (which apps, what each may do) → Detect (mark the sign-ins out of character against the
  baseline) → Investigate (what it reached; how it got in; remove, narrow or keep for every app; known, thought,
  not known) → Defend (preserve, remove, narrow, restrict) → Verify (the next attempts and the night's sync; is
  the way in closed, and is the work still done).
- Scenario link: `supply_chain_compromise`.

**Chapter 20, graded.** There is no alert. The briefing gives a behaviour from an advisory: "an app or account
that reads a mailbox it has no reason to read, at night, on a schedule". Six weeks of identity, mail-access and
firewall records.
- The intruder signed in once as the operations manager about six weeks ago, gave an existing, little-used app
  (a booking-widget app) a new key and the "read one mailbox" permission on the chief executive's mailbox, and
  set a server at the head office to hold a connection open to one outside address for days at a time.
- Since then the app signs in at about 02:00 most nights with the new key and reads new mail in that mailbox.
  None of its lines are errors.
- The IT administrator did look-alike things in the same weeks, each with a change ticket in the SIEM: listed
  every account for an audit, added a key to a different app when the old one expired, and opened a firewall rule
  for a supplier's monthly upload.
- **Retention.** The identity log keeps 30 days. The intruder's first sign-in is older than that, so it is not in
  the SIEM. The apps console's key record ("created 41 days ago, by o.marsh") is the only place it shows. One
  step asks what the 30-day limit hid and what it cost.
- **Every way back.** The added key and the mailbox permission (apps console) and the long connection (firewall).
  Checks: `app_keys_removed`, `app_permissions_removed`, `exposure_closed` for the connection,
  `needed_connections_kept` for the supplier's upload, `app_work_done` for the booking widget's real job,
  `app_keys_kept` for the administrator's key, `app_attempts_stopped` for the next nights' reads. The response
  console is not offered: the operations manager's password reset is recommended in writing.
- Steps: Set up (what the three sources hold and for how long) → Detect (state the hunt: the behaviour, the log,
  what normal looks like, what "nothing here" would look like; then search) → Investigate (separate the
  administrator's actions from the intruder's; the timeline with dwell time; what is shown, suggested and not
  known) → Defend (close every way back, keep what is needed) → Verify (the next nights; what retention to ask for).
- Prerequisites, recommended: `apps_basics_practice` and `siem_basics_practice`.
- Scenario link: `insider_exfiltration` is the nearest tabletop scenario; the world is new.
- **Size.** The logs hold what each source keeps, not every ordinary event: ordinary sign-ins for the six weeks
  can be one line per person per working day, and ordinary mailbox access one line per person per day. The
  builder confirms the exercise and world stay inside the content review's 200,000 characters.

**Chapter 19, graded.** Riders change their own bank details in the riders' portal. On a Thursday afternoon,
eight riders' details change within forty minutes.
- Six of the eight share one device and one outside address, and their new accounts are at the same small online
  bank. The SIEM's portal sign-ins show that device and address making a burst of failed sign-ins across many
  riders' accounts the night before, then getting into the six: the accounts were taken over with reused
  passwords.
- One more fraudulent change came by email to the payments team, from a look-alike address, asking for a
  rider's details to be changed and giving a phone number to confirm on: a business email compromise. It does
  not share the device; it shares the new bank and the phone number pattern.
- One change is honest: a rider who moved bank, made from her own phone at her usual address, with a call to the
  office the SIEM records.
- The payment run is Friday at 10:00. Pending payments to the seven fraudulent details must be held; the honest
  rider's payment must not be. Restoring the seven payees' old details is accepted with holding; restoring the
  honest rider's sends her pay to the account she closed.
- **Who to contact and how.** The seven victims, by the phone on file. Contacting the email request's victim by
  the number in the request reaches the fraudster, who "confirms" the change. Riders whose sign-ins failed in the
  burst but were not taken over should be told to change a reused password (one written step; the console's
  `contact` records it).
- The fraudster tries again on Friday at 08:30 on two of the six; a locked payee refuses it.
- Steps: Set up (the run, the controls) → Detect (which changes belong together and what they share) →
  Investigate (how each was taken over: portal or email; known, thought, not known) → Defend (hold, restore, lock,
  contact) → Verify (the run; who was paid where; which control would have stopped each).
- Scenario link: `bec_invoice_fraud`.

**Practices** follow the existing pattern: fifteen to twenty steps; I do, we do, you do; a different
organisation and incident; named as the recommended prerequisite of the graded exercises that use the console.

## 9. What changes outside the new files

- `exercise.py`: `TOOLS`, `TOOL_SECTIONS`, `NOTEBOOK_TOOLS` (`payments` is not a notebook tool: its notebook part
  is open early in the way the agent console's marks are), `CHECK_TOOLS`.
- `world.py`: `World.apps`, `World.payments`; loading, `check_state`, `reveal_followups`, `snapshot`.
- `session.py`: the two runners, the check labels, and the mark-or-change rule for both consoles (as for
  `agent`).
- `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`, `instructor_review_page.py`, the package
  loader: as each earlier tool plan did.
- `README.md`, `COVERAGE_CHECKLIST.md` (supply chain, threat hunting, BEC rows), `TEXTBOOK_ALIGNMENT.md`
  (Chapters 14, 19 and 20; the promised-scenarios table empties).

## 9a. Settled after the reviewer's read (all **[my call]**)

A reviewer read this design against the code after it was approved. Its six questions are settled here. Where
this section and an earlier one differ, this section holds.

**Apps console**
1. **Removing an app** is `turn off app`. A new check `apps_off` (names) reads it. There is no separate remove
   verb.
2. **A stolen key can be replaced.** New verb `replace key <app> <key>`: the publisher issues a new key under the
   same name, the old copy stops working, and the app's ordinary work goes on with the new one. New check
   `app_keys_replaced` (`[[app, [keys]], ...]`). An attempt in the world names its key as either `stolen:<key>`
   (a copy taken before the student acted: it fails once the key is replaced or removed) or `current:<key>` (the
   attacker is inside the publisher and has whatever key is current: replacing does not stop it). So in Chapter 14
   replacing the usual key stops the outside attempts, and only narrowing the permissions stops the attempt from
   inside the supplier.
3. **Attempts at Verify run in time order and change state.** An attempt whose activity is adding a key, if it
   succeeds, adds the key the world names for it, and a later attempt may use that key.
4. **Follow-ups.** The `apps` section may hold follow-ups in the alert queue's form (`when` met or not met, an
   event with a time and text), and they may read any check the world can read, including the firewall's. That is
   how Chapter 20 tells what became of the long connection.
5. **How far back the console's own record goes.** The world gives the number of days the console keeps sign-ins
   and activity (`keeps_days`); older ones are not shown by any command. A key's record (created when, by whom)
   and an app's approval are kept for good. In Chapter 20 the console keeps 30 days, as the identity log does, and
   its activity lines say that mail was read and how much, not whose: the mailbox is in the SIEM's mail index.

**Payments console**
6. **Order at Verify.** First the fraudster's later attempts, in time order: a locked payee refuses the change;
   otherwise the payee's bank details become the attempt's. Then the payment run: every pending payment that is not
   held is sent to the details on file at that moment.
7. **Outcome checks replace the hold checks.** Each payee has, in the world and never shown, the bank details that
   are really theirs. `payments_safe` (ids): each listed payment was not sent, or was sent to details that are the
   payee's own. `payments_paid` (ids): each listed payment was sent to the payee's own details. So restoring and
   locking without holding passes; restoring without locking fails for a payee the fraudster changes again;
   holding the honest rider's payment fails `payments_paid`. `payments_held` and `payments_not_held` are dropped.
8. **Contact.** A payee may be contacted more than once and a contact cannot be taken back, as a call cannot.
   `payees_contacted` (`[[payee, [accepted channels]], ...]`) is met when the payee was contacted by an accepted
   channel and by no channel outside the list. `payees_not_contacted` is dropped. The riders whose sign-ins failed
   in the burst and were not taken over are covered in writing only.

**Chapter 20**
9. Firewall records in the SIEM put the destination in `host` and the length of the connection in `uri`, since the
   event columns are fixed. The content review's 200,000-character limit is per file, and going over is reported,
   not refused; the builder still keeps each file under it.

## 9b. Changed during the build, after two independent reviews (all **[my call]**)

- **Apps console.** `replace key` also works on a key the student removed. An app may hold a permission it did
  not ask for at approval; the console lists it as given after approval. At Verify, records older than the days
  the service keeps are no longer listed unless a copy was preserved; the event says so without blame.
- **Payments console.** `undo restore payee` takes back the student's own restore. Two checks were added:
  `payees_not_locked` (ids) and `payees_reached` (contacted at least once by a listed channel, for practices,
  where a right call mends a wrong one). The graded exercise requires restoring and locking the seven, leaves
  the other riders unlocked, and accepts only the phone on file for riders whose portal accounts were entered.
- **Answer keys.** A step may carry `reject_terms`: an answer that matches the accepted terms is refused if it
  contains one of them. Existing exercises are unchanged. How accepted terms match was left alone.
- **Known limits, closed after the merge.**
  - **Contacts:** contacting a payee again by the same route about the same change is answered once and
    records nothing new, so the old ten-contact cap, and the dead end it caused, is gone.
  - **Contact time:** a world may give `run.contacts_time`. Contact answers carry that time; without it they
    carry the run's time. The attempts, the run and the contacts are told in time order.
  - **Event wording:** an email contact now reads "replied" in place of "answered".
  - **Chapter 14:** the keys refuse bare mixed counts such as "18, 9" or "Payroll, 18, 14".
  - **Still open:** bare numbers in other forms not listed may pass.

## 10. Left to the builder

Command error wording, table layouts, field names and size limits, the exact apps, permissions, keys, payees,
changes, times and addresses, the rubric wording and the practice steps, all subject to the rules above.
