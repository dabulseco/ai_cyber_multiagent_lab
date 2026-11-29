# Network Tools: Port Scanner and Firewall Console (Plan 4a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A student finds a network exposure with an nmap-style scanner, traces it to a firewall rule, closes it without breaking what the site needs, and proves the fix by scanning again. Ships with a practice walk-through on a different network.

**Architecture:** A world file gains an optional `network` section (zones, hosts with listening services, an ordered firewall rule list). Two deterministic engines read it: `core/lab/scanner.py` (what a scan from a fixed vantage point shows, computed from the rules and the services) and the firewall console in `core/lab/network.py` (read, test and change the rules). An exercise names the tools it uses in a `tools` list; the session dispatches to them and the page draws one console per tool. Scan results change when the rules change, which is what the Verify phase checks.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 6 "Friction", 7, 7a, 11 step 4).

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1, 1b, 2, 3a, 3b | Lab, tutor, practice, judge, instructor review, content package | built, on `main` |
| 4a (this) | Tool framework for more than one simulator; port scanner; firewall console; OT exposure lab and its practice | this document |
| 4b | EDR console (ransomware) and email header analyzer (invoice fraud) | not written |
| 4c | Packet viewer (insider exfiltration) and vulnerability report with CVSS triage (supply chain) | not written |
| 4d | ATT&CK mapping board and forensic timeline builder | not written |
| 5, 6 | IT track; high school hardening | not written |

Out of scope: a friction setting. The instructor ruled that every audience gets the same simulators and only hint timing and wording differ, which conflicts with a per-class friction control in spec section 6. Friction here is authored into the tools and the worlds (a service on an unusual port, a host that looks down, first match wins). The conflict is reported to the instructor, not decided here. Also out of scope: UDP and OS detection scans, NAT, more than one firewall, a SIEM view of firewall logs.

## Global Constraints

- Tool output comes from code only, never from a model. The same commands on the same world always give the same output.
- Student input never raises. A mistake comes back as a real-style error line.
- Existing exercises, worlds, session files, replays and packages keep working unchanged. An exercise with no `tools` list uses the SIEM and the response console.
- The firewall can be read and tested in every phase. Rules can be changed only in the Defend and Verify phases.
- Practice runs on a different network with different values from the graded lab. Practice says what is still open; the graded lab never does.
- Nothing from the answer key reaches the page or the tutor prompt.
- The package loader refuses an exercise whose tools need a network its world does not have.

## Review Focus

- A full-range scan (`-p-`) of every host in a /24 must return quickly (rules are evaluated per port segment, not per port).
- A student rule placed after a broader rule has no effect: first match wins, and `test` must name the rule that decided.
- Containment that blocks everything must fail the "still needed" checks, in practice with a plain message and in the graded lab only in the logged evidence.
- Odd input to both consoles: empty text, very long text, bad addresses, port 0 and 65536, reversed ranges, unknown rule ids, a full rule table.
- A world whose `network` section is malformed must fail at load with a plain reason, including inside a package.

---

### Task 1: Network model and firewall console

**Files:** Create `app/core/lab/network.py`; test `tests/lab/test_network.py`.

**Produces:**
- `ToolResult(ok: bool, text: str, count: int = 0, delta: dict = {})`
- `Network.from_spec(spec: dict) -> Network` (ValueError naming the problem); fields `zones`, `hosts`, `rules`, `scanner`
- `Network.decide(proto: str, src: str, dst: str, port: int) -> Decision(allowed: bool, rule: Optional[Rule], reason: str)`; same-zone traffic is allowed without consulting the rules; no match means deny
- `Network.snapshot() -> List[dict]`
- `run_firewall(text: str, network: Network, changes_allowed: bool) -> ToolResult`
- Commands: `help`, `show rules`, `show rule <id>`, `show zones`, `test <tcp|udp> from <ip> to <ip> port <n>`, `add rule <allow|deny> <tcp|udp|any> from <src> to <dst> port <n|a-b|any> [before <id>] [comment <text>]`, `delete rule <id>`, `disable rule <id>`, `enable rule <id>`. At most 50 rules; a new rule's id is the highest id plus 10.

- [ ] Tests: first match wins; disabled rules are skipped; default deny; same zone bypass; every command's output and delta; every error; changes refused when locked; malformed specs refused.
- [ ] Run, expect failures; implement; run, expect pass; commit.

### Task 2: Port scanner

**Files:** Create `app/core/lab/scanner.py`; test `tests/lab/test_scanner.py`.

**Consumes:** `Network`, `ToolResult`. **Produces:** `run_scan(text: str, network: Network) -> ToolResult` with `count` = hosts reported up.

- Grammar: `nmap [-Pn] [-sV] [-sT|-sS] [-F] [-p <spec>|-p-] <ip | hostname | cidr up to /24>`, `nmap -h`, `help`.
- A port is `open` when the firewall allows the scanner to reach it and a service listens, `closed` when allowed with no service, `filtered` when denied.
- Default port set: 100 common TCP ports (stated in the help text; real nmap scans 1000). `-F` scans 20.
- Without `-Pn`, a host whose scanned ports are all filtered is reported as "Host seems down" and not counted as up. With `-Pn` it is listed with all ports filtered.
- A state with more than 10 ports is summarised in a "Not shown" line.

- [ ] Tests: the three states; `-p` forms; `-sV` column; host-seems-down and `-Pn`; CIDR; hostname; every error; a scan changes after a rule change; `-p-` over a /24 finishes in under two seconds.
- [ ] Run, expect failures; implement; run, expect pass; commit.

### Task 3: World, exercise and session wiring

**Files:** Modify `app/core/lab/world.py`, `exercise.py`, `session.py`, `app/core/evaluation/evidence.py`, `replay.py`, `app/core/package/bundle.py`; tests `tests/lab/test_network_session.py`.

**Produces:**
- `World.network: Optional[Network]`; `check_state` keys `flows_blocked` and `flows_allowed` (lists of `[proto, src, dst, port]`); `snapshot()` gains `firewall_rules` only when the world has a network
- `Exercise.tools: List[str]`, default `["siem", "response"]`, names from `("siem", "response", "scan", "firewall")`
- `exercise_fits_world(exercise, world) -> Optional[str]` (a plain reason when it does not)
- `LabSession.run_tool(tool: str, text: str) -> ToolResult`; logs `tool_command` with `ok`, `message`, `total`, `delta`; a tool the exercise does not list is refused
- Replay actions `scan` and `firewall`

- [ ] Tests; run red; implement; run green; commit.

### Task 4: Worlds and exercises

**Files:** Create `data/worlds/network_practice_clinic/{world.json,events.csv}`, `data/worlds/ot_ics_exposure/{world.json,events.csv}`, `data/exercises/network_basics_practice.json`, `data/exercises/ot_exposure_scan_firewall.json`, `data/replays/ot_exposure_careful.json`; tests `tests/lab/test_network_content.py`.

- Practice: a clinic where a contractor's temporary rule lets guest Wi-Fi reach a database on port 15432. Sixteen steps, "I do, we do, you do", every run step with its own coaching line.
- Graded: the OT historian reachable from the whole corporate network on port 5450 through a rule left from a vendor visit 11 days earlier. Six steps, four rubric criteria with four levels each.
- Content tests: every run step completes with its own command; every fact step accepts its expected answer; the scripted correct path finishes both exercises with all state checks met; "block everything" fails the still-needed checks; the practice and graded worlds share no addresses or ports of interest.

- [ ] Tests; run red; write content; run green; commit.

### Task 5: Page, docs

**Files:** Modify `app/lab_page.py`, `README.md`, the spec status line; test `tests/test_lab_network_smoke.py`.

- One console per tool in the exercise's `tools` order. The firewall console says it is read-only until Defend.
- [ ] Smoke test: start the practice, run a scan and a firewall command, see output; run red; implement; run green; full suite; commit.
