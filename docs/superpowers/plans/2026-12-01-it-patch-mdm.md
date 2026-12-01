# IT Track 5c: Patch Manager, MDM Console, Second Exercise With No Fix Phase — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Finish the IT tool list: a patch manager and a mobile device management (MDM) console, each with a practice
walk-through and a graded lab, and a second graded exercise with no Fix phase (a change request the student plans and
does not deploy).

**Architecture:** Two new deterministic text-console engines (`patch.py`, `mdm.py`) in the pattern of the network
configuration console and the backup console: `Section.from_spec` raises `ValueError`, `run_x(text, section, changes_allowed)
-> ToolResult` never raises, `check`/`valid_check`, `reveal_followups`, `snapshot`, no verdicts. They are wired into the
world, the session, the replay, Instructor Review and the lab page exactly as 5b wired its two tools. Ticket follow-ups can
already depend on any world check, so the consequences of a fix arrive as replies on tickets. No framework change is needed
for the exercise with no Fix phase: 5a built that.

**Tech stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 2, 7, 7a, 11 step 5, 11b).

Step 5 is split by tool. 5a (built): framework, directory console, ticket queue. 5b (built): network configuration
console, backup console. **5c (this plan)** completes the IT tool list in section 7 and step 5.

**Calls made in this plan (all [my call]):**
- Three graded labs, not two. Each new tool gets a lab with a Fix phase, and the exercise with no Fix phase is a third lab
  on its own small world. The smaller alternative is to make one of the two tool labs the no-Fix one, which leaves that
  tool's changes used in practice only.
- The exercise with no Fix phase uses the patch manager, read-only, and is a change request. It covers the "change
  management" row that `COVERAGE_CHECKLIST.md` marks as missing.
- The friction setting is out of scope. The instructor deferred its design on 2026-12-01 (see the spec's status line).

## Global Constraints

- Simulators are deterministic and are plain code. Student input never raises.
- Same simulators for high school and college. No simplified tool.
- A console reports; it never says what the right fix is.
- Graded labs never say which check is unmet. Practice does.
- Nothing from the answer key reaches the student page or the tutor prompt.
- Official scores are entered by the instructor by hand. State checks are evidence, not a score.
- Every simulator ships with a practice walk-through on different data from its graded lab.
- Existing exercises, session files and packages keep working unchanged.

## Review Focus

1. A patch that cannot install: machine offline, disk too full, prerequisite missing, restart pending, patch not for this
   operating system, already installed, replaced by a newer one that is installed. Each prints a real-style result with
   its code, changes nothing, and never raises or reports a made-up success.
2. A fix that looks right today and is wrong tomorrow: a patch approved for a ring with a machine that will fail it, a
   server restarted during the working day, a faulty patch left approved after it was removed by hand (it comes back
   overnight). The checks read the state after the overnight run, so each must fail its check.
3. A device action sent to a device that is not answering: it is queued, shown as pending, and runs only if the device
   checks in before the Verify step looks. A wipe queued and then cancelled must not run. A second action queued behind
   a wipe or a retire must not raise.
4. A device or machine named by a student: by name, by id, by serial number, in any letter case, a name two devices
   share, a name that is not there, a deleted device named again. None may raise; an ambiguous name lists the matches.
5. An exercise with no Fix step that shows a console which has changes: the patch manager must refuse every change on
   every step, including the Verify and Document steps, and must say why in plain words.

---

### Task 1: Patch manager engine

**Files:** create `app/core/lab/patch.py`; test `tests/lab/test_patch.py`.

**Produces:** `PatchManager.from_spec(spec)`, `run_patch(text, patches, changes_allowed) -> ToolResult`, `CHECKS`.

World section `patch`:
- `now`, `after` (`YYYY-MM-DD HH:MM:SS`; `after` is when the Verify step looks, after the overnight run), `work_hours`
  (`start`, `end` as `HH:MM`, and `days`).
- `rings` (`name`, `description`, `restart` `overnight|window|never`, `window` (`day`, `start`, `end`) for `window`,
  `protected`): the groups machines are patched in.
- `machines` (`name`, `kind` `workstation|server`, `os`, `ring`, `role`, `user`, `online`, `returns` (comes online before
  `after`), `last_seen`, `free_gb`, `reclaimable_gb`, `pending_restart`, `always_signed_in`, `apps` (`name`, `version`),
  `installed` (patch ids), `protected`, `description`).
- `patches` (`id` such as `KB5031455`, `title`, `product`, `class` `security|critical|update|driver`, `severity`
  `critical|important|moderate|low`, `released`, `size_mb`, `needs_gb`, `applies_to` (operating systems), `requires`
  (patch ids), `supersedes` (patch ids), `restart`, `exploited`, `notes` (the vendor's known-issue text, shown as written),
  `breaks` (app names; never shown)).
- `approvals` (`patch`, `ring`, `state` `approved|declined`).
- `history` (`time`, `patch`, `machine`, `result` `installed|failed|restart_pending|not_applicable`, `code`, `message`).
- `followups` (`when` on this section's checks, `event` as a history line).
- Limits: 200 machines, 12 rings, 120 patches, 600 approvals, 800 history lines, 12 apps on a machine, 20 follow-ups.

Commands (any letter case):
- Read: `help`, `show rings`, `show ring <name>`, `show machines [<ring>]`, `show machine <name>`,
  `show patches [missing|approved|declined|unapproved]`, `show patch <id>`, `show approvals [<ring>]`,
  `show compliance [<ring>|<patch>]` (for each machine: installed, missing, failed, restart pending), `show history
  [<machine>|<patch>]`, `show schedule` (what the overnight run will attempt, with no forecast of the result).
- Change (Fix phase): `approve <patch> <ring>`, `decline <patch> <ring>`, `unapprove <patch> <ring>`,
  `install <patch> <machine>` (now), `uninstall <patch> <machine>`, `move <machine> <ring>`, `cleanup <machine>`
  (frees `reclaimable_gb`, once), `restart <machine>`. A protected ring or machine answers `Access is denied.`

How an install is decided: the machine is online, the patch is for its operating system, it is not installed and no
installed patch supersedes it, every patch in `requires` is installed, `free_gb` is at least `needs_gb`, and no restart
is pending. The first rule that fails gives the result and its code (`0x80070070` disk, `0x800f0823` prerequisite,
`0x80240017` not applicable, `0x80240016` restart pending; offline has no code and reads `No response`). A patch with
`restart` leaves the machine pending and counts as installed once the machine restarts. A patch whose `breaks` names an
app on the machine stops that app; `show machine` then shows the app as `not starting` with the time, and uninstalling
the patch and restarting brings it back. `restart` in the console restarts at `now`.

The overnight run, done once when the Verify step begins: machines with `returns` come online; then, ring by ring, every
approved patch is attempted on every machine in the ring in an order that puts prerequisites first; then machines
restart by their ring's rule (`overnight`: unless `always_signed_in`; `window`: when the window falls between `now` and
`after`; `never`: not at all). Each attempt adds a history line.

Checks, each read after the overnight run: `patch_installed`, `patch_not_installed` (`[[patch, machine]]`),
`patch_apps_working` (machines with no stopped app), `patch_no_restart_pending` (machines), `patch_not_restarted_at_work`
(machines the student did not restart inside `work_hours`), `patch_approved`, `patch_not_approved` (`[[patch, ring]]`),
`patch_ring` (`[[machine, [rings]]]`), `patch_unchanged` (machines whose ring, patches and restarts are as the overnight
run alone would have left them).
Snapshot: the changes made, in order, as `{"object", "change"}` rows (at most 200).

Tests: every Review Focus 1 case; an install that needs a restart and gets one; prerequisite order in the overnight run;
a superseded patch; a faulty patch removed by hand and left approved returns overnight; `cleanup` twice; a server restarted
in and out of working hours; every malformed section field refused at load; every command with missing, extra and
wrong-kind words.

### Task 2: MDM console engine

**Files:** create `app/core/lab/mdm.py`; test `tests/lab/test_mdm.py`.

**Produces:** `DeviceManager.from_spec(spec)`, `run_mdm(text, devices, changes_allowed) -> ToolResult`, `CHECKS`.

World section `mdm`:
- `now`, `after` (when the Verify step looks), `organisation`.
- `users` (`upn`, `name`, `department`, `status` `active|left`, `left_on`).
- `devices` (`id` such as `D-0142`, `name`, `user` (upn), `ownership` `corporate|personal`, `platform`
  `ios|android|windows|macos`, `model`, `os_version`, `serial`, `enrolled`, `last_checkin`, `next_checkin` (empty when it
  will not answer before `after`), `encrypted`, `passcode`, `jailbroken`, `supervised`, `state`
  `managed|locked|lost|wiped|retired`, `apps` (`name`, `version`, `managed`), `profiles` (names), `location` (`time`,
  `place`; corporate devices only), `protected`, `description`).
- `policies` (`name`, `platform`, `ownership` `corporate|personal|any`, `min_os`, `require_passcode`,
  `require_encryption`, `block_jailbroken`, `max_checkin_days`, `protected`).
- `profiles` (`name`, `platform`, `description`, `sets` (`passcode`, `encryption` as true or false, each optional)).
- `access` (what a device that is not compliant loses: a list from `mail`, `files`, `apps`).
- `exemptions` (`device`, `policy`, `until`).
- `log` (`time`, `device`, `text`), `followups` (`when` on this section's checks, `event` as a log line).
- Limits: 300 users, 400 devices, 30 apps on a device, 20 policies, 40 profiles, 60 exemptions, 500 log lines, 20 follow-ups.

Compliance is worked out, never stored: a device meets every policy for its platform and ownership, or
`show compliance` lists each rule it fails with the value found and the value required. An exemption makes the device
count as compliant for that policy until its date, and the console shows it as `exempt`, not `compliant`.

Commands (any letter case; a device is named by id, name or serial number):
- Read: `help`, `show devices [noncompliant|personal|corporate|stale|pending]`, `show device <device>`,
  `show user <upn>`, `show compliance <device>`, `show apps <device>`, `show policies`, `show policy <name>`,
  `show profiles`, `show profile <name>`, `show exemptions`, `show log [<device>]`, `locate <device>` (a corporate device
  in lost mode only; otherwise the console says why it will not).
- Any time: `sync <device>` (asks the device to check in; a device with no `next_checkin` does not answer).
- Change (Fix phase): `lock <device>`, `lost mode <device> on|off`, `reset passcode <device>`, `wipe <device>` (erases
  everything on it), `retire <device>` (removes the organisation's mail, files, managed apps and profiles, and leaves the
  rest), `cancel <device>` (the queued actions that have not run), `assign profile <profile> <device>`,
  `remove profile <profile> <device>`, `exempt <device> <policy> <days>` (1 to 90), `remove exemption <device> <policy>`,
  `delete device <device>` (removes the record only; the console says so). `lost mode` needs a supervised corporate
  device. A protected device or policy answers `Access is denied.`

How an action runs: on a device whose `last_checkin` is within 15 minutes of `now`, at once; otherwise it is queued,
shown as pending, and runs in order when the Verify step begins if `next_checkin` is at or before `after`. After a wipe
or a retire, the device is no longer managed and every later action on it is dropped with a log line. A profile's `sets`
take effect when the profile is applied. A deleted device keeps whatever was on it.

Checks, each read after the queued actions have run: `mdm_company_data_removed` (devices wiped or retired, and done, not
pending), `mdm_personal_data_kept` (devices not wiped), `mdm_wiped`, `mdm_locked` (locked or in lost mode), `mdm_compliant`
(compliant with no exemption), `mdm_not_exempt`, `mdm_profiles` (`[[device, [profiles it must have]]]`),
`mdm_not_profiles` (`[[device, [profiles it must not have]]]`), `mdm_records_kept` (devices not deleted), `mdm_unchanged`.
Snapshot: the actions taken, in order, as `{"object", "change"}` rows (at most 200).

Tests: every Review Focus 3 and 4 case; wipe and retire on each ownership; lost mode and locate refused where the real
tools refuse them; a profile that makes a device compliant; an exemption that expires before `after`; delete before
retire; every malformed section field refused at load; every command with missing, extra and wrong-kind words.

### Task 3: Wiring

**Files:** modify `world.py`, `exercise.py`, `session.py`, `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`;
tests `tests/lab/test_tool_sections_5c.py`, `tests/package/test_package_it_5c.py`, `tests/test_lab_it_5c_smoke.py`, rows in
`tests/test_instructor_review_tools_smoke.py`.

- `World.patch`, `World.mdm`; both in `_sections` (so tickets can depend on them) and in `reveal_followups`.
- Snapshot keys `patch_changes`, `device_changes`; review tables "Patch changes", "Device changes".
- `TOOLS` (`patch`, `mdm`), `TOOL_SECTIONS`, `CHECK_TOOLS`, `STATE_CHECK_LABELS`, `TOOL_ACTIONS`, `TEXT_CONSOLES` (`patch>` /
  "Run patch command", `mdm>` / "Run device command"), `LOCKED_NOTES` (both, "until the Fix phase"), `STATE_KEYS`
  (`lab_last_patch`, `lab_last_mdm`).
- In an exercise with no Fix step, the lab page shows the locked note for the whole session, worded "This exercise has no
  Fix phase: the console is read-only." (Review Focus 5.)

Tests follow `test_tool_sections_5b.py` one for one, plus: the overnight run and the queued device actions happen when
Verify begins; in an exercise with phases setup, diagnose, verify, document, every patch change is refused on every step.

### Task 4: Content

Build scripts in the scratchpad write the JSON; tests `tests/lab/test_it_content_5c.py`.

- Worlds `patch_practice_bakery`, `mdm_practice_scouts`, `patch_rollout_surveyors`, `device_requests_homecare`,
  `change_request_printworks`.
- `patch_basics_practice` "Practice: Patch Manager Basics"; `mdm_basics_practice` "Practice: Device Management Basics".
- `patch_rollout_three_tickets` "Patch Rollout: Work Three Patch Tickets" (tools tickets, patch; all five phases;
  prerequisite `patch_basics_practice`). Three tickets, each asking for the wrong thing: a patch for a flaw that is being
  exploited failed on six machines last week ("push it again to everyone": three are short of disk, two lack a
  prerequisite nobody approved, one laptop is away); the accounts program will not start on two pilot machines since
  Tuesday ("remove all the updates and stop patching Accounts": one patch has a vendor note about that program); the file
  server has shown "restart required" for three weeks ("restart it now", at 10:40 on a working day: it sits in a
  workstation ring whose restarts wait for nobody to be signed in, and a service account always is).
- `device_requests_mdm` "Managed Devices: Work Three Device Tickets" (tools tickets, mdm; all five phases; prerequisite
  `mdm_basics_practice`). A carer's own phone, with the agency's mail on it, left on a bus ("wipe it"); a team leader's
  agency tablet blocked from mail before a day of visits ("exempt me": it was given the reception kiosk profile and has no
  passcode rule); a leaver's agency phone handed back ("delete it from the system so the new starter can have it": the
  leaver also has a personal phone still enrolled and still collecting mail).
- `change_request_no_fix` "Change Request: Plan an Emergency Patch" (tools tickets, patch; phases setup, diagnose, verify,
  document; no Fix; prerequisite `patch_basics_practice`). A knowledge article says the service desk does not deploy
  outside the monthly window and that an emergency change goes to the Infrastructure group with its scope, order, risk and
  way back. Five tickets: the security officer wants an emergency patch "on everything tonight"; a second ticket about the
  same advisory; a user who wants to be left out of updates for good; a supplier's note that the patch stops the
  press-control program; a request unrelated to patching. The student finds which machines the patch applies to, which
  would fail it and why, which must be held back, and when the servers may restart, and writes that into the ticket.
  Evidence is the ticket checks: priority, group, links, notes, replies, and not resolved.
- Replays `patch_rollout_careful`, `device_requests_careful`, `change_request_careful`.
- Content tests: every exercise fits its world; a sound path meets every check; each tempting wrong path fails the check
  written for it and draws its reply; every combination of decisions gets a reply on each ticket; practice paths run start
  to finish; no graded answer appears in a practice world, and none of the rollout lab's answers appear in the change
  request world; tutor guard terms hold in both directions; in the change request lab no patch command changes anything.

### Task 5: Docs

README (tools, labs, checks), `COVERAGE_CHECKLIST.md` (patch and change management row), spec status line (5c built, step
5 complete, friction still deferred).
