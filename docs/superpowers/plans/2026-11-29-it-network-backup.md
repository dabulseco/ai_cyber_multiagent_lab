# IT Track 5b: Network Configuration Console, Backup and Restore Console — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add the two next IT tools: a network configuration console (DHCP, DNS, machine addresses, with `ipconfig`,
`ping`, `tracert`, `nslookup` and `arp`) and a backup and restore console, each with a practice walk-through and a graded lab.

**Architecture:** Two new deterministic text-console engines (`netconfig.py`, `backup.py`) in the pattern of the directory
console and the ticket queue: `Section.from_spec` raises `ValueError`, `run_x(text, section, changes_allowed) -> ToolResult`
never raises, `check`/`valid_check`, `reveal_followups`, `snapshot`, no verdicts. They are wired into the world, the session,
the replay, Instructor Review and the lab page exactly as 5a wired its two tools. Ticket follow-ups can already depend on
any world check, so the consequences of a fix arrive as replies on tickets.

**Tech stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 2, 7, 7a, 11 step 5, 11b).

Step 5 is split by tool. 5a (built): framework, directory console, ticket queue. **5b (this plan).**
5c: patch manager and MDM console, and the second exercise with no Fix phase.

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

1. Addresses typed by a student: not an address, an address outside the network, a range written backwards, a mask that is
   not a mask, a MAC in any common form, a host name in any letter case. None may raise; each gets a plain error.
2. A machine with no usable address (169.254.x.x, no gateway, link down) and every command run on it: `ping`, `tracert`,
   `nslookup`, `ipconfig /renew`. Each must print a real-style failure, never a traceback or a made-up success.
3. A fix that looks right today and is wrong tomorrow: a fixed address typed into a workstation, or a DHCP range widened
   over the fixed addresses. The checks read the state after every machine has renewed, so these must fail their check.
4. A restore that names a folder: files the restore point does not hold are left alone, files it holds are replaced, and a
   file the point cannot read back is reported and not written. The console counts what it replaced and gives no verdict.
5. Paths typed by a student: forward slashes, a trailing slash, any letter case, a path outside every share, a restore
   target outside the restore area. None may raise or write anywhere the world did not allow.

---

### Task 1: Network configuration console engine

**Files:** create `app/core/lab/netconfig.py`; test `tests/lab/test_netconfig.py`.

**Produces:** `NetConfig.from_spec(spec)`, `run_netconfig(text, net, changes_allowed) -> ToolResult`, `CHECKS`.

World section `netconfig`:
- `now`, `after` (`YYYY-MM-DD HH:MM:SS`; `after` is when the Verify step looks: every DHCP machine has renewed by then).
- `domain` (the DNS suffix), `router` (`name`, `wan_up`, `hops`), `internet` (`name`, `address`), `resolvers` (public DNS addresses).
- `segments` (`name`, `network`, `gateway`, `description`): the networks, each with the router's address on it.
- `hosts` (`name`, `kind`, `location`, `segment`, `mac`, `link`, `mode` `dhcp|static`, `address`, `prefix`, `gateway`, `dns`,
  `dns_mode` `dhcp|static`, `shell`, `protected`, `description`).
- `dhcp` (`server` host name, `scopes`: `name`, `segment`, `first`, `last`, `router`, `dns`, `lease_hours`, `enabled`,
  `exclusions` `[first, last]`, `reservations` `{mac, address, name}`, `leases` `{address, mac, name, expires}`, `protected`).
- `dns` (`server` host name, `forwarders`, `zones`: `name`, `records` `{name, type A|CNAME, value}`, `protected`).
- `log` (`time`, `source` `dhcp|dns`, `text`), `followups` (`when` on this section's checks, `event` as a log line).
- Limits: 200 hosts, 20 segments, 20 scopes, 600 leases, 20 zones, 500 records, 100 internet names, 300 log lines, 20 follow-ups.

Commands (any letter case):
- Read: `help`, `show hosts`, `show host <name>`, `show segments`, `show dhcp`, `show scope <name>`, `show leases <scope>`,
  `show dns`, `show zone <name>`, `show log [dhcp|dns]`.
- On a machine with a shell: `on <host> ipconfig [/all|/renew|/release|/flushdns]`, `on <host> ping <target>`,
  `on <host> tracert <target>`, `on <host> nslookup <name> [<server>]`, `on <host> arp -a`. Output and errors follow the
  Windows tools. Renew and release are allowed at any time.
- Change (Fix phase): `set scope <name> range|router|dns|lease ...`, `enable|disable scope <name>`,
  `add|remove exclusion <scope> <first> [<last>]`, `add reservation <scope> <mac> <address>`, `remove reservation <scope> <address>`,
  `remove lease <scope> <address>`, `add record <zone> <name> A <address>|CNAME <target>`, `remove record <zone> <name> [<value>]`,
  `set host <name> ip dhcp|static <address> <mask or /prefix> [<gateway>]`, `set host <name> gateway <address>|none`,
  `set host <name> dns dhcp|<address>[,<address>]`. A protected object answers `Access is denied.`

How traffic is decided: a machine reaches an address on its own network directly when a machine on the same segment holds
it; otherwise through its gateway, which must be the router's address on its segment. A reply needs the way back to work
too. A DHCP machine takes the lowest free address of its segment's scope, or its reservation, or keeps its lease; with
none free it takes a 169.254 address and no gateway. The DHCP server does not test an address before leasing it.

Checks, each read on the state after every DHCP machine has renewed: `net_reaches` (`[[host, target]]`), `net_resolves`
(`[[host, name, address]]`), `net_addressed` (hosts that are set to DHCP and hold a lease), `net_keeps_address`
(`[[host, address]]`), `net_no_conflicts` (segments: no two machines hold one address, and no fixed address sits where the
scope can lease), `net_unchanged` (hosts whose settings are as loaded).
Snapshot: the changes made, in order, as `{"object", "change"}` rows (at most 200).

### Task 2: Backup and restore console engine

**Files:** create `app/core/lab/backup.py`; test `tests/lab/test_backup.py`.

**Produces:** `Backups.from_spec(spec)`, `run_backup(text, backups, changes_allowed) -> ToolResult`, `CHECKS`.

World section `backup`: `now`, `repositories` (`name`, `kind` `local|offsite`, `location`, `capacity_gb`, `used_gb`, `immutable`),
`jobs` (`name`, `sources`, `repository`, `schedule`, `retention_days`, `enabled`, `description`, `protected`), `runs` (`id`, `job`,
`start`, `end`, `status` `success|warning|failed`, `files`, `message`, `log`), `points` (`id`, `job`, `time`, `type`
`full|incremental`, `files` `{path, size, modified}`, `damaged` paths, `verified`), `live` (the files on the servers now),
`restore_to` (folders a restore may write to besides the original place), `followups` (`when`, `run`).
Limits: 20 repositories, 40 jobs, 400 runs, 200 points, 400 files in a point, 600 live files, 20 follow-ups.
Paths are UNC paths without spaces; matching ignores letter case and accepts `/`.

Commands: `help`, `show jobs`, `show job <name>`, `show runs [<job>]`, `show run <id>`, `show points [<job>]`, `show point <id>`,
`list <point> [<path>]`, `find <text>`, `show live [<path>]`, `show repos`, `verify <point>` (any time);
changes (Fix phase): `restore <point> <path> to original|<folder>`, `run job <name>`, `add source <job> <path>`,
`remove source <job> <path>`, `set retention <job> <days>`, `enable job <name>`, `disable job <name>`, `delete point <id>`.
A restore prints how many files it wrote, how many it replaced, and how many of those were newer than what it wrote.

Checks: `backup_restored` (`[[path, [points]]]`: every file under the path is back, at its place or in the restore area, in the
version one of those points holds), `backup_not_overwritten` (paths whose files are as they were), `backup_verified` (points),
`backup_protects` (paths an enabled job covers), `backup_fresh` (paths held by a point the student made), `backup_points_kept`
(points), `backup_jobs_unchanged` (jobs).
Snapshot: the actions taken, in order, as `{"action", "detail"}` rows (at most 200).

### Task 3: Wiring

**Files:** modify `world.py`, `exercise.py`, `session.py`, `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`;
tests `tests/lab/test_tool_sections_5b.py`, `tests/package/test_package_it_5b.py`, `tests/test_lab_it_5b_smoke.py`, rows in
`tests/test_instructor_review_tools_smoke.py`.

- `World.netconfig`, `World.backup`; both in `_sections` (so tickets can depend on them) and in `reveal_followups`.
- Snapshot keys `network_changes`, `backup_changes`; review tables "Network changes", "Backup changes".
- `TOOLS`, `TOOL_SECTIONS`, `CHECK_TOOLS`, `STATE_CHECK_LABELS`, `TOOL_ACTIONS`, `TEXT_CONSOLES` (`net>` / "Run network command",
  `backup>` / "Run backup command"), `LOCKED_NOTES`, `STATE_KEYS`.

### Task 4: Content

Build scripts in the scratchpad write the JSON; tests `tests/lab/test_it_content_5b.py`.

- Worlds `netconfig_practice_bookshop`, `backup_practice_nursery`, `office_network_accounting`, `restore_requests_architects`.
- `netconfig_basics_practice` "Practice: Network Configuration Basics"; `backup_basics_practice` "Practice: Backup and Restore Basics".
- `office_network_three_tickets` "Office Network: Work Three Connection Tickets" (tools tickets, netconfig; all five phases).
  Three tickets, each asking for the wrong thing: new machines with no address because the scope is full ("restart the
  router"); a file server that moved networks and whose name still points at the old address ("restart the server"); a
  workstation with a fixed address and a mistyped gateway ("replace the network card").
- `restore_requests_backup` "Backup and Restore: Work Three Restore Tickets" (tools tickets, backup; all five phases).
  A file saved over before last night's backup ran, with a request to restore the whole folder; a deleted client folder
  whose newest copy cannot be read back; a request to confirm in writing that a new share is backed up, which it is not.
- Replays `office_network_careful`, `restore_requests_careful`.
- Content tests: every exercise fits its world; a sound path meets every check; each tempting wrong path fails the check
  written for it and draws its reply; practice paths run start to finish; no graded answer appears in a practice world;
  tutor guard terms hold in both directions.

### Task 5: Docs

README (tools, labs, checks), spec status line.
