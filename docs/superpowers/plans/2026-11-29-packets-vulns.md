# Packet Viewer and Vulnerability Report (Plan 4c) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two more simulated Cyber tools, each with a graded lab and a practice walk-through on different data: a packet viewer with display filters for the insider exfiltration scenario, and a vulnerability report with CVSS triage for the supply chain scenario.

**Architecture:** A world file gains two optional sections: `capture` (a list of packets) and `vulns` (assets, installed packages, findings, later events). Each has one deterministic engine (`core/lab/pcap.py`, `core/lab/vuln.py`) returning the `ToolResult` the other text consoles use, so the session, log, replay, lab page and Instructor Review handle them through the existing path. The packet viewer only reads; its lab contains the incident with the firewall console from Plan 4a, so its worlds also carry a `network` section. The vulnerability report's change is triage: the student sets a priority on each finding, and the checks read those priorities.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 6, 7, 7a, 11 step 4).

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1 to 4b | Lab, tutor, practice, judge, instructor review, content package, scanner, firewall, EDR, mail | built, on `main` |
| 4c (this) | Packet viewer (insider exfiltration) and vulnerability report with CVSS triage (supply chain), each with a practice | this document |
| 4d | ATT&CK mapping board and forensic timeline builder | not written |
| 5, 6 | IT track; high school hardening | not written |

Out of scope: a friction setting (still the instructor's decision). Real capture files, packet bytes, TCP reassembly, decryption. Running a scan, patching a machine, or CVSS environmental scoring. Giving tool output to the judge.

## Global Constraints

- Tool output comes from code only, never from a model. The same commands on the same world always give the same output.
- Student input never raises or hangs. A mistake comes back as a real-style error line. A display filter is parsed by a bounded parser, never by `eval` or a regular expression built from student text.
- Existing exercises, worlds, session files, replays and packages keep working unchanged.
- Everything can be read in every phase. Triage and firewall rules can be changed only in the Defend and Verify phases.
- Practice runs on a different organisation with different values from the graded lab. Practice says what is still open; the graded lab never does.
- Nothing from the answer key reaches the page or the tutor prompt. Neither tool prints a verdict: the packet viewer does not say what is exfiltration, and the report does not say which finding matters most.
- The package loader refuses an exercise whose tools or checks need a section its world does not have, and a section that is malformed or oversized.
- Outside addresses come from the documentation ranges; invented domains end in `.example`. Finding identifiers are the scanner's own (`VS-...`), not CVE numbers, so none can collide with a real one.

## Review Focus

- A display filter with deep nesting, a very long list of terms, unknown fields, wrong types or unbalanced brackets must return an error line quickly.
- Encrypted traffic must show sizes, addresses and the server name only. Cleartext must show its content.
- The highest CVSS score must not be the right first priority, and the report must not say so.
- A finding marked as a false positive that is real, and a real one left at the lowest priority, must both show in the evidence and in Verify.
- An oversized or malformed packaged capture or findings list must be refused with a reason.

---

### Task 1: Packet viewer engine

**Files:** Create `app/core/lab/pcap.py`; test `tests/lab/test_pcap.py`.

**Produces:**
- `Capture.from_spec(spec) -> Capture` (ValueError). At most 5000 packets. Packet fields: `time`, `src`, `dst`, `proto` (`tcp`, `udp`, `icmp`), optional `sport`, `dport`, `len`, `app` (`dns`, `http`, `tls`, `smb`, `rdp`, `ssh`, ...), `info`, and application fields `dns.qry.name`, `http.host`, `http.request.uri`, `http.request.method`, `http.user_agent`, `tls.sni`, `data` (cleartext only).
- `run_pcap(text: str, capture: Capture, changes_allowed: bool = False) -> ToolResult`
- Commands: `help`, `summary`, `packets [<filter>]`, `show <number>`, `conversations [<filter>]`, `follow <number>`.
- Filter fields: `ip.addr`, `ip.src`, `ip.dst`, `tcp.port`, `tcp.srcport`, `tcp.dstport`, `udp.port`, `frame.len`, `frame.number`, `dns.qry.name`, `http.host`, `http.request.uri`, `http.request.method`, `http.user_agent`, `tls.sni`; bare protocol names; `==`, `!=`, `>`, `<`, `>=`, `<=`, `contains`; `&&`/`and`, `||`/`or`, `!`/`not`, brackets. At most 40 terms and 400 characters.
- `packets` shows the first 40 matches and says how many matched. `conversations` lists address pairs with packets and bytes each way, largest first. `follow` shows a cleartext exchange, or for TLS says the content is encrypted and gives sizes and the server name.

- [ ] Tests; run, expect failures; implement; run, expect pass; commit.

### Task 2: Vulnerability report engine

**Files:** Create `app/core/lab/vuln.py`; test `tests/lab/test_vuln.py`.

**Produces:**
- `VulnReport.from_spec(spec) -> VulnReport` (ValueError). At most 100 assets, 300 findings, 300 packages per asset, 20 follow-ups.
- `run_vuln(text: str, report: VulnReport, changes_allowed: bool) -> ToolResult`
- Commands: `help`, `show assets`, `show asset <name>`, `show findings [<asset>]` (highest CVSS first), `show finding <id>` (the CVSS vector spelled out, whether an exploit is known to be in use, evidence, fix), `find package <name>` (which assets have it, and the version), `show triage`, `triage <id> <p1|p2|p3|p4|fp>`, `show events`.
- `VulnReport.check(name, value)` and `valid_check` for `findings_first` (ids that must be p1), `findings_not_first` (ids that must not be p1), `findings_dismissed` (ids that must be fp), `findings_not_dismissed` (ids that must not be fp).
- `reveal_followups()`: once; each follow-up has `when` (`{"priority_in": [id, [levels]]}` or `{"priority_not_in": [id, [levels]]}`, an untriaged finding has level `none`) and an `event` (time, text) added to `show events`.
- `snapshot()`: one row per triaged finding with `finding`, `asset`, `cvss`, `priority`.

- [ ] Tests; run, expect failures; implement; run, expect pass; commit.

### Task 3: Wiring

**Files:** Modify `world.py`, `exercise.py`, `session.py`, `evidence.py`, `replay.py`, `lab_page.py`; test `tests/lab/test_tool_sections_4c.py`.

- `World.capture`, `World.vulns`; `TOOLS` gains `pcap` and `vuln`; `TOOL_SECTIONS`, `CHECK_TOOLS`, check labels, state table "Triage", replay actions, lab page consoles.
- [ ] Tests; implement; full suite; commit.

### Task 4: Content

**Files:** worlds `pcap_practice_office`, `insider_exfil_capture`, `vuln_practice_station`, `supply_chain_vulns`; exercises `pcap_basics_practice`, `insider_exfil_packets`, `vuln_basics_practice`, `supply_chain_vuln_triage`; replays `insider_exfil_careful`, `supply_chain_careful`; tests `tests/lab/test_pcap_vuln_content.py`, `tests/package/test_package_pcap_vuln.py`, `tests/test_lab_pcap_vuln_smoke.py`; update `README.md`.

- Exfiltration lab (packet viewer and firewall): a finance host sends a large encrypted upload to an unfamiliar file-sharing name; a remote desktop session from a workstation reaches the finance host minutes before; that workstation also makes an odd cleartext check-in to an outside address, which supports a second explanation; the finance host has a genuine payroll upload that must keep working.
- Supply chain lab (vulnerability report): the compromised package is installed on a build runner and a developer workstation but not in production; the runner holds publishing secrets; the highest CVSS finding is on an isolated lab device; an internet-facing finding with a known exploit scores lower; one finding is a false positive.
- [ ] Content tests; write content; run; real-model replay of both graded labs; commit.

### Task 5: Review and fix pass

- [ ] One independent review of the branch; one fix pass, each fix test-first; full suite twice; commit.
