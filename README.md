# Multi-Agent Cybersecurity Lab Environment

This package upgrades the original local Streamlit teaching kit into a **multi-agent cybersecurity lab environment** built around:

- **Streamlit** for the local teaching interface
- **Ollama** for local model inference
- **CrewAI** for multi-agent orchestration
- **ChromaDB + sentence-transformers** for local RAG
- A lightweight **simulation engine** for scenario-driven labs

## What this package does

It lets students and instructors run a local, scenario-based cybersecurity exercise where multiple AI agents collaborate on an incident:

- SOC Analyst
- Threat Hunter
- Incident Responder
- Security Reviewer / Explainer

The app can:
1. Load a simulated cybersecurity scenario (12 scenarios spanning phishing/credential theft, insider threats, ransomware, cloud misconfiguration, BEC, supply chain, availability, mobile, OT/ICS, leaked secrets, and AI-specific incidents)
2. Present supporting artifacts (logs, emails, configs, notes)
3. Retrieve grounding context from a local knowledge base using RAG
4. Run a CrewAI workflow over the scenario, revealing each agent's findings live as they complete rather than only at the end (**Crew Run** page — fast, good for live demos)
5. Or, run a **Guided Walkthrough** — a granular (~11-15 step) breakdown of the entire pipeline (RAG embedding, similarity search, injection-flag checking, context assembly, each agent's prompt construction and LLM call, final synthesis), pausing after every step with a "what / how / why" teaching card and a real technical-detail readout, before the student advances to the next step
6. Let students ask follow-up questions at any point — grounded in the evidence, RAG-indexed content (including uploaded files), and whatever the crew/walkthrough has found so far — via a chat panel
7. Produce a final incident report and teaching notes
8. Export run artifacts for grading, or download the Guided Walkthrough as a standalone markdown workflow document
9. Log every stage/step completion and every student question/answer to `logs/interactions.jsonl`, viewable in the Instructor Dashboard, so instructors can see what students ask about most — a proxy for where the material is weak

## Core design choices

This project is intentionally **local-first**. It is designed for instructional use and prototype experimentation, not for production SOC operations.

- If `crewai` is available, the app will use a real CrewAI-based orchestration path, running entirely against your local Ollama server (never OpenAI). If CrewAI is not installed or fails mid-run, the app falls back to a built-in sequential orchestrator so the classroom experience still works — a visible warning appears in the UI when this happens.
- Ollama must be installed and running locally. The model picker lists local models first; Ollama Cloud (`:cloud`) models are also shown if your account has access to them, but are not required.
- CrewAI's telemetry is disabled by default (`CREWAI_TRACING_ENABLED=false` in `.env`, not committed) — no run data leaves the machine.
- Uploaded RAG documents are scanned for language resembling a prompt-injection attempt and flagged in the UI and in retrieved context; this is a teaching signal, not a security guarantee.

## Recommended setup

1. Install Ollama
2. Pull at least one local chat model, for example:
   - `ollama pull llama3.1:8b`
   - `ollama pull qwen2.5:7b`
3. Pull the embedding model used for RAG: `ollama pull mxbai-embed-large` (required — RAG indexing/retrieval calls this directly via Ollama's `/api/embed`, no separate ML library or model download involved)
4. Create a Python environment and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
5. Run the app:
   ```bash
   streamlit run app/main.py
   ```

## Suggested teaching workflow

1. Instructor selects a scenario
2. Students review evidence and scenario injects
3. Students build or update the RAG index
4. Students run the multi-agent crew
5. Students critique:
   - what the agents concluded
   - what they missed
   - what evidence was weak
   - where hallucinations or overclaiming appeared
6. Students export and submit the incident report

## Hands-On Lab

The **Hands-On Lab** page is where students do the work themselves. The AI does not analyze the incident for them.

- **What students do.** They enter a student ID, pick an exercise and a class level, and work an incident in six steps across five phases: Set up, Detect, Investigate, Defend, Verify.
- **SIEM console.** A simulated search console over the scenario's events. Queries look like `search index=vpn user=jlee | stats count by src_ip | sort -count`. Supported commands: `search`, `where`, `stats`, `table`, `sort`, `head`. Mistakes return real-style error lines.
- **Response console.** Opens in the Defend phase: `block ip`, `disable user`, `kill sessions`, `show ...`, `help`. In Verify, new events arrive and show whether the containment held.
- **Network scanner.** An nmap-style scanner run from one fixed machine in the scenario: `nmap -Pn -sV -p- 10.40.2.5`. Ports show as `open`, `closed` or `filtered`, worked out from the scenario's firewall rules and the services each host runs. A default scan tries the 100 most common ports, so a service on an unusual port needs `-p-`, and a host that gives no answer on port 80 or 443 "seems down" and is not scanned without `-Pn`. The built-in help says where the simulator differs from real nmap. Supported: `-Pn`, `-sV`, `-p`, `-p-`, `-F`, one address, host name or network up to /24. TCP only.
- **Firewall console.** `show rules`, `show rule <id>` (who added it, when, and which addresses have used it), `show zones`, `test tcp from <ip> to <ip> port <n>` (names the rule that decides), and from the Defend phase on `add rule ... [before <id>]`, `delete rule`, `disable rule`, `enable rule`. Rules are checked top to bottom and the first match wins. Scan again after a change and the result changes with it.
- **EDR console.** An endpoint detection and response console over the scenario's machines: `show hosts`, `show alerts [<host>]`, `show alert <id>`, `show processes <host> [all]` (`all` adds processes that have exited), `show process <host> <pid>` (file, signer, parents, network connections, file activity), `show connections <host>`, and from the Defend phase on `isolate host`, `release host` and `kill process <host> <pid>`. The console reports what the agent saw and never says what is malicious. A program that a launcher restarts comes back under a new process ID when it is killed, so the student has to look again.
- **Mail console.** `list [from <text>]`, `show <id>` (the message as its reader saw it: the sender's name, not the address), `headers <id>` (the raw headers), `analyze <id>` (addresses, path and the SPF, DKIM and DMARC results with the domain each one checked), `lookup <domain or IP address>` (registration date and registrar, or who owns an IP address), and from the Defend phase on `block sender <address or domain>`, `unblock sender`, `quarantine <id>` and `release <id>`. It prints the checks as they were recorded and gives no verdict: a lookalike domain passes all three.
- **Packet viewer.** A recorded capture of network traffic: `summary`, `packets [<filter>]`, `show <number>`, `conversations [<filter>]` (address pairs ranked by bytes) and `follow <number>` (everything said on a connection). Display filters follow Wireshark's style: `ip.addr == 10.5.10.22 && tls`, `tcp.dstport == 3389`, `dns.qry.name contains "example"`, with `&&`, `||`, `!` and brackets. `tls.sni` is a short form of Wireshark's `tls.handshake.extensions_server_name` (both work), and text comparisons ignore case; the built-in help says so. Cleartext connections show their content. Encrypted ones show sizes, addresses and the server name only. The viewer only reads; its lab contains the incident with the firewall console.
- **Vulnerability report.** The results of a scan: `show assets` (exposure and criticality), `show asset <name>`, `show findings [<asset>]` (highest CVSS score first), `show finding <id>` (the CVSS vector spelled out, known exploitation, evidence, fix), `find package <name>` (where a package is installed and at which version), and from the Defend phase on `triage <id> <p1|p2|p3|p4|fp|clear>`. `show events` shows what followed from the priorities. The report never says which finding to fix first or which is a false positive.
- **ATT&CK mapping board.** A list of observations from an incident beside a catalogue of attacker tactics (why) and techniques (how): `show observations`, `show observation <id>`, `show tactics`, `show techniques [<tactic>]`, `show technique <id>`, `search <words>`, `map <observation> <technique> [<tactic>]`, `map <observation> none` for something that was not attacker behaviour, `unmap <observation>` and `show board`. A technique listed under several tactics is refused until the student names the tactic the observation shows. The board accepts any technique in the catalogue and never says whether it fits. `show events` shows what the team did with the map. The catalogue is a subset of MITRE ATT&CK Enterprise (15 tactics, 68 techniques) and lives in the world file, so a later ATT&CK release needs new data and no new code. Its IDs, names and tactic membership were taken from MITRE's published data of 31 July 2026, in which Defense Evasion has been split into Stealth and Defense Impairment; the descriptions are this lab's own words. ATT&CK is a registered trademark of The MITRE Corporation.
- **Timeline builder.** Records from several sources whose clocks do not agree: `show sources`, `show source <name>` (what is known about its clock), `list <source> [<words>]`, `search <words>`, `show record <id>`, `set zone <source> <UTC|UTC+H[:MM]|UTC-H[:MM]>`, `set clock <source> <fast|slow> <minutes[:seconds]>`, `add <id> ...`, `remove <id> ...` and `show timeline`, which puts the chosen records in one order in UTC with the gap from the one before. The builder orders by whatever clock settings it is given and never says whether they fit. `show events` shows what happened when the timeline was handed over.
- **Which consoles appear.** Each exercise lists its tools in `"tools"` (`siem`, `response`, `scan`, `firewall`, `edr`, `mail`, `pcap`, `vuln`, `attack`, `timeline`). An exercise without the list gets the SIEM and the response console.
- **Tutor.** A Socratic tutor is available at every step. It starts with a question only and unlocks more help with effort and time on the step (question → pointer to evidence → concept hint → worked example → narrowed choices → full answer, which needs at least one real attempt first). The High school level unlocks sooner and words hints more fully. The tutor answers from the **Tutor knowledge base** first (load it on the RAG Control page) and falls back to the model only when that has no close match. The model never receives the answer key, and every reply is checked for answer leaks before it is shown.
- **Simulated, deterministic tools.** Tool output comes from code, never from a model, so every student gets the same result for the same command. Nothing touches a real network.
- **Turn-in file.** Every prompt, command, tutor conversation and answer is saved to `logs/sessions/`. Students download a zip (`session.jsonl` plus a manifest with a hash) and submit it. Score fields are present but empty: official scores are entered by the instructor.

Exercises live in `data/exercises/` and their simulated environments in `data/worlds/`. The graded exercises are `credential_theft_vpn_siem` (SIEM and response console) and `ot_exposure_scan_firewall` (scanner and firewall console: a firewall rule left open after a vendor visit exposes a plant's historian server). A world that the scanner and firewall use has a `network` section in its `world.json`: zones, hosts with their listening services, and the ordered rule list. In a firewall exercise the containment step is checked two ways, `exposure_closed` and `needed_connections_kept`, so a student who blocks everything closes the exposure and fails the second check. `exposure_closed` is checked for a whole network, so denying one or two addresses does not count as closing a path. Both results are recorded when the student says they are done and again with every later answer, because rules can still be changed during Verify. The Instructor Review page shows both results, what each scan and firewall command printed, and the rule table the student left. The student in a graded lab is told neither result.

Two more graded exercises use the EDR console and the mail console. `ransomware_edr_contain` ("Ransomware: Contain a Spreading Infection with the EDR Console") has encryption finished on two file servers and still running on two machines, one launcher that restarts the encrypting program, evidence of a large upload on the machine the attacker worked from, and a domain controller with a false alarm that must stay online. `invoice_fraud_mail_headers` ("Invoice Fraud: Trace a Spoofed Vendor Email") has a bank-change request from a domain one character away from the vendor's that passes SPF, DKIM and DMARC, a genuine newsletter that fails them, and a second fraudulent message sitting unread in another mailbox. A world for the EDR console has an `edr` section in its `world.json` (machines, their processes, alerts, and follow-up alerts that depend on what the student left); a world for the mail console has a `mail` section (messages with their headers, lookup tables, and later mail that arrives during Verify). Their containment checks follow the same pattern as the firewall's: `hosts_isolated`, `processes_stopped` and `hosts_kept_online` (on the network and still running the service it is there for) for the EDR; `senders_blocked`, `messages_quarantined`, `senders_not_blocked` and `messages_not_quarantined` for mail. Blocking one address does not count as blocking a sender who owns the whole domain. The Instructor Review page shows each result, what every command printed, which machines were isolated and which processes killed, and which senders were blocked and messages quarantined.

Two more graded exercises use the packet viewer and the vulnerability report. `insider_exfil_packets` ("Data Exfiltration: Read the Packets, Then Close the Path") gives a capture in which a finance host sends a large encrypted upload to a file-sharing name while a remote desktop session from a workstation is open to it; the same workstation also contacts an outside address every minute in the clear, so the evidence supports two explanations and the student must not assume a motive. Containment uses the firewall console and the existing `exposure_closed` and `needed_connections_kept` checks. `supply_chain_vuln_triage` ("Supply Chain: Triage a Compromised Dependency") gives a scan report in which a compromised package is installed on a build runner and a developer workstation but not in production, the highest CVSS score is on a device nothing can reach, an internet-facing finding with a known exploit scores lower, and one finding is a false positive. Its checks are `findings_first`, `findings_soon` (p1 or p2), `findings_not_first`, `findings_dismissed` and `findings_not_dismissed`. Triage can be changed until the Verify step begins and not after, so the recorded priorities are the student's own first decision. Instructor Review shows the priorities the student set. A world for the packet viewer has a `capture` section in its `world.json`; a world for the report has a `vulns` section.

The last two graded Cyber exercises use the mapping board and the timeline builder. `leaked_key_attack_mapping` ("Leaked API Key: Map the Attack to ATT&CK") gives thirteen observations from the morning a cloud key was pushed to a public repository. Four of them are not attacker behaviour (the commit itself, the code host's alert, the usual nightly job, and the on-call engineer's own checks). The first outside use of the key is a technique listed under four tactics. One attacker step was refused by the cloud, which bounds what the key could do, and logging was stopped in one region, so billing shows usage the audit log does not. Its checks are `observations_mapped` (each listed observation has one of the accepted techniques), `tactics_mapped`, `observations_not_attack` and `observations_not_dismissed`. `insider_sabotage_timeline` ("Insider Sabotage: Rebuild the Timeline") gives 99 records from five sources after a departed administrator's access was used to delete every backup job. Two sources that matter write local time and the backup appliance's clock runs seven minutes fast. Read uncorrected, the temporary account seems to exist ten hours before the remote session blamed for it, and the jobs seem to be deleted while another administrator was in the server room. The records also hold a handover note that supports an honest mistake, so the student must not assume intent. Its checks are `clocks_corrected` (the minutes to add to each listed source's clock to get UTC), `timeline_includes`, `timeline_excludes` and `timeline_order`. Both tools are the analyst's own notes, so a map or a timeline can be changed from the first step; like triage, they are fixed when the Verify step begins, and what the student sees there depends on what they built. Instructor Review shows the map, the timeline in order, and the clock settings. A world for the board has an `attack` section in its `world.json`; a world for the builder has a `timeline` section.

### IT track

IT exercises run in five phases of their own: **Set up, Diagnose, Fix, Verify, Document**. An exercise may leave phases out, and the page shows only the phases it has; an exercise with no Fix phase is one where the right work is to decide who should fix something. Changes to the organisation's systems are open in the Fix phase and are fixed when Verify begins. The first two IT tools are:

- **Directory console.** Accounts, computers and groups, read and changed with a restricted set of the Active Directory PowerShell commands, in any letter case: `Get-ADUser`, `Get-ADComputer` and `Get-ADGroup` (a name, or `-Filter *`, or one test such as `-Filter "Department -eq 'Finance'"`; `-Properties *` adds the properties that are not shown by default), `Get-ADGroupMember <group> [-Recursive]`, `Get-ADPrincipalGroupMembership`, `Search-ADAccount -LockedOut|-AccountDisabled|-AccountExpired|-PasswordExpired`, and `Get-EventLog -LogName Security [-InstanceId n] [-Newest n]`. One pipe can shape the output: `Format-List`, `Format-Table`, `Select-Object` (each with property names) and `Measure-Object`. The changes are `Unlock-ADAccount`, `Enable-ADAccount`, `Disable-ADAccount`, `Set-ADAccountPassword <name> -Reset`, `Set-ADUser <name> -ChangePasswordAtLogon $true`, `Add-ADGroupMember` and `Remove-ADGroupMember <group> -Members <names>`, `Set-ADAccountExpiration <name> -DateTime <date>` and `Clear-ADAccountExpiration`. Output is in PowerShell's list layout, errors use the real wording, a computer's account name ends in `$`, a user is identified by account name and not by display name, and a change that works prints nothing, as in PowerShell (the console says so in brackets). Dates are written year-month-day.
- **Ticket queue.** A help desk's tickets, support groups, categories and the organisation's own knowledge articles: `show queue [mine|unassigned|all]`, `show ticket <id>`, `search <words>`, `show kb`, `show article <id>`, `show groups`, `show categories`, `set priority <id> <p1-p4>`, `set category <id> <category>`, `assign <id> <group>`, `link <id> <parent>`, `unlink <id>`, `note <id> <text>`, `reply <id> <text>`, `resolve <id> <text>` and `reopen <id>`. The queue is the student's own record, so it is open from the first step. Priority, category, group and links are fixed when Verify begins, because other teams have acted on them; notes, replies and resolving stay open to the end, which is the Document phase. At Verify, people reply on the tickets, and what they say depends on what the student did in any tool.

`access_requests_directory` ("Accounts and Access: Work Three Help-Desk Tickets") uses both tools. Three tickets each ask for something that is not what is needed: a contractor reports a bad password, and his account has expired; a supervisor is locked out for the fourth time since Friday, because a replaced laptop that was never collected keeps offering his old password; a manager asks for a new starter to have "the same access as" a senior colleague, who is in groups the manager does not own. Another technician's ticket holds a locked account that must not be touched before an identity check. The company's knowledge articles say who may approve what. Its checks are `dir_enabled` (the people being helped were not disabled), `dir_unlocked`, `dir_disabled`, `dir_password_not_reset`, `dir_expiry` (the account's end date is one of the dates listed), `dir_members`, `dir_not_members`, `dir_unchanged`, and for the Document step `tickets_noted` (at least 40 characters of work notes by the student), `tickets_replied` and `tickets_not_resolved` (tickets that belong to others). Whether the student's own tickets are resolved is not checked, because a student whose fix did not hold is right to leave the ticket open. The other directory checks are `dir_password_reset`, `dir_must_change` and `dir_not_expired`, and the other ticket check is `tickets_resolved`.

`queue_triage_no_fix` ("Service Desk Triage: Sort the Morning Queue") has no Fix phase and uses the ticket queue alone. Twelve untriaged tickets hold one network fault reported four times in different words (two of the reports call it a printer and an assignment upload), a calm payroll ticket with a bank cut-off at noon, a loud request about a font, and a password request for a senior person from an outside address. Its checks are `tickets_grouped` (the listed tickets, and no others, are linked into one group), `tickets_priority`, `tickets_category` and `tickets_assigned` (each listed ticket has one of the accepted values; a linked ticket is judged by its parent, so any of the four may be the parent), `tickets_not_resolved`, `tickets_not_replied` (no reply was sent to the false request) and `tickets_noted`.

The next two IT tools are:

- **Network configuration console.** The organisation's networks, machines, DHCP scopes and DNS records. It reads with `show hosts`, `show host <name>`, `show segments`, `show dhcp`, `show scope <name>`, `show leases <scope>`, `show dns`, `show zone <name>` and `show log [dhcp|dns]`. It runs the Windows network tools on a machine, with their real output and error wording: `on <host> ipconfig [/all|/renew|/release|/flushdns]`, `on <host> ping <name or address>`, `on <host> tracert <name or address>`, `on <host> nslookup <name> [<server>]` and `on <host> arp -a`. The changes are `set scope <name> range|router|dns|lease ...`, `enable scope` and `disable scope`, `add exclusion` and `remove exclusion`, `add reservation` and `remove reservation`, `remove lease <scope> <address>`, `add record <zone> <name> A <address>` or `CNAME <target>`, `remove record <zone> <name> [<value>]`, and `set host <name> ip dhcp`, `ip static <address> <mask or /prefix> [<gateway>]`, `gateway <address>|none` and `dns dhcp|<addresses>`. Traffic is worked out from the settings: a machine reaches its own network directly and everything else through its gateway, a reply needs the way back to work, and a machine that gets no address from DHCP takes a 169.254 address and reaches nothing. The DHCP server does not test an address before it leases it, so a range that covers a fixed address ends in two machines with one address. Asking for an address again (`/renew`) is not a change and works until Verify begins. Giving an address back (`/release`) is a change. Once Verify begins no machine's address can be changed by hand, so the evidence cannot be improved afterwards.
- **Backup console.** Backup jobs, their run history, the restore points with the files each one holds, and the files on the servers now: `show jobs`, `show job <name>`, `show runs [<job>]`, `show run <id>`, `show points [<job>]`, `show point <id>`, `list <point> [<path>]`, `find <text>` (every copy of a file, in each restore point and now), `show live [<path>]`, `show repos` and `verify <point>`, which reads a restore point back and can be done at any time. The changes are `restore <point> <path> to original` or `to <folder in the restore area>`, `run job <name>`, `add source` and `remove source <job> <path>`, `set retention <job> <days>`, `enable job`, `disable job` and `delete point <id>`. A restore to the original place replaces what is there. The console says how many files it wrote, how many it replaced and how many of those were newer than the copy written over them, and it does not stop the student. A file that a restore point cannot read back is reported and not written. Instructor Review lists the newest hundred changes in each console; reading the same restore point back again, or a renewal that changes nothing, adds no row. Paths are UNC paths without spaces, in any letter case, with either slash.

`office_network_three_tickets` ("Office Network: Work Three Connection Tickets") uses the ticket queue and the network console at an accounting firm. Three tickets each ask for the wrong thing. Three trainees have had no network since Monday and their supervisor wants the router restarted: the DHCP scope is full of 30-day leases taken by seminar visitors. The office manager wants the file server restarted: the server is up, and was moved to another network on Saturday, but the name everyone uses still leads to its old address. The post room wants a new network card for the scanning station: its gateway was mistyped when it was rebuilt, and its address must not change because both scanners deliver to it. The firm's address plan and DHCP standards are knowledge articles. Its checks are read as the network will be once every DHCP machine has asked for its address again, so a fix needs no renewing by hand and a fix that only looks right today fails: `net_addressed` (the machine is set to DHCP and holds a lease), `net_reaches` (`[host, name or address]`), `net_resolves` (`[host, name, address]`: the name leads to that address and no other), `net_keeps_address`, `net_no_conflicts` (on the listed networks no two machines hold one address and no fixed address lies where a scope can lease) and `net_unchanged` (machines whose settings are as they were). When Verify begins it is the next morning: every DHCP machine renews, the servers log what followed and the requesters reply.

`restore_requests_backup` ("Backup and Restore: Work Three Restore Tickets") uses the ticket queue and the backup console at an architects' practice. An architect saved an empty template over a spreadsheet and asks for the whole project folder to be put back to last night: last night's backup holds the damaged file, the one before holds his work, and the folder holds colleagues' drawings saved this morning that no backup has. A partner needs a deleted client folder for a meeting at 14:00: the newest restore point that holds it cannot read two of its six files, and says so only when verified. The practice manager wants "confirmed" in writing that a new share is backed up because the daily email says Success: the share was never added to a job, and the weekly offsite copy has failed twice. Its checks are `backup_restored` (`[path, [restore points]]`: every file under the path is back, in its place or in the restore area, in a version one of those points holds), `backup_not_overwritten` (files that were not part of a request are as they were), `backup_verified` (the restore point had been read back when Verify began), `backup_protects` (the path is a source of an enabled job; `[path, job]` names the job that must hold it), `backup_fresh` (the path is in a restore point the student made) and `backup_points_kept`. The other backup checks are `backup_in_place` (as `backup_restored`, but a copy in the restore area does not count) and `backup_jobs_unchanged`.

As everywhere, the checks are evidence for the instructor, who reads the tickets, the directory changes, the network changes and the backup actions on Instructor Review. Instructor Review and the judge now see up to 80 and 50 of a step's commands, since triaging a queue takes more than the earlier limit of 30 and 15. A world for the directory console has a `directory` section in its `world.json`; a world for the queue has a `tickets` section, one for the network console a `netconfig` section and one for the backup console a `backup` section. A reply on a ticket can depend on any check the world can read, and a world whose reply depends on a check it cannot read does not load.

### Practice first

Each simulated tool has a **practice walk-through** that students do before the graded lab. For the SIEM it is `siem_basics_practice` ("Practice: SIEM and Response Console Basics"), listed first on the Hands-On Lab page. For the scanner and the firewall console it is `network_basics_practice` ("Practice: Port Scanner and Firewall Basics"): sixteen steps on a clinic network where a contractor's temporary rule lets guest Wi-Fi reach a database. For the EDR console it is `edr_basics_practice` ("Practice: EDR Console Basics"): sixteen steps at a public library where a downloaded program is using a desk computer's processor for someone else and restarts itself when killed. For the mail console it is `mail_basics_practice` ("Practice: Mail Console and Email Header Basics"): seventeen steps at a youth soccer club where a gift card request uses the president's name from a free mail address. For the packet viewer it is `pcap_basics_practice` ("Practice: Packet Viewer Basics"): sixteen steps on ten minutes of traffic from a two-desk office. For the vulnerability report it is `vuln_basics_practice` ("Practice: Vulnerability Report Basics"): fifteen steps on a community radio station's weekly scan. For the mapping board it is `attack_basics_practice` ("Practice: ATT&CK Mapping Board Basics"): seventeen steps at a food bank where a volunteer opened an attachment. For the timeline builder it is `timeline_basics_practice` ("Practice: Timeline Builder Basics"): nineteen steps at a school robotics club where a weekend 3D print was cancelled and the laptop's clock is four minutes fast. For the directory console it is `directory_basics_practice` ("Practice: Directory Console Basics"): twenty steps at a community centre where a receptionist back from leave is locked out, a volunteer's account has expired and a new member of staff needs a shared folder. For the ticket queue it is `tickets_basics_practice` ("Practice: Ticket Queue Basics"): fifteen steps at a makerspace help desk, with no Fix phase. For the network configuration console it is `netconfig_basics_practice` ("Practice: Network Configuration Basics"): twenty-four steps at a bookshop where the new till has no address, the tills cannot find the stock server by name and the kiosk has no gateway. For the backup console it is `backup_basics_practice` ("Practice: Backup and Restore Basics"): twenty-two steps at a nursery school where a letter was deleted, a spreadsheet was saved over and the staff folder was never in a backup job.

- **How it teaches.** Thirteen short steps on a separate practice incident (a password spray against the student portal). Early steps explain one technique and show the command; the student must run it in the real console to continue. Later steps give only part of the command, then only a question.
- **Immediate feedback.** A wrong answer gets a coaching line at once and the answer after two tries. The containment step says what is still open. A model answer follows each accepted answer. Graded labs give none of this.
- **Different data.** The practice incident shares no address, user or file with a graded lab, so it cannot give a graded answer away.
- **Not graded, but logged.** The session file is marked `"mode": "practice"`, so the instructor can see who did it and where they stumbled.
- **Making it required.** A graded exercise names its practice in `"prerequisite"`. Set `"prerequisite_required": true` in the graded exercise file and the lab will not start until that student ID has a finished practice session on that computer. The default is recommended, not required. The check is local and is a nudge, not a security control.

To add a walk-through for a new tool, write an exercise file with `"mode": "practice"`. Steps may carry `teach` and `example_command`, and may use the response type `run` with `run_terms` in the answer key.

### Setting up a class (instructor)

The **Authoring** page (instructor copies only) sets up a class and exports it as one file for students.

- **Class settings.** Choose the track (IT, Cyber or both), the class level, whether models that run off the device are allowed, and whether the practice walk-through must be finished before a graded lab. Hint timing for college and high school can be changed level by level.
- **Class level changes hints only.** High school students get hints sooner and with more explanation. The tools, the exercises and the answer checks are the same for everyone.
- **Rubrics.** For each graded exercise, edit what each criterion looks for, its weight, what each score means, and which criterion each step counts toward. A rubric that would leave a step or a criterion with nothing to score cannot be saved. The file you replace is kept in `data/exercises/_history/`.
- **Tutor knowledge base.** Add your own course documents to `kb_instructor/`. The tutor answers from them first. A document with wording that looks like an instruction to the model is flagged, and such passages are never given to the tutor. Press "Index for the tutor" after adding documents.
- **Package.** Choose the exercises and build the package. It holds those exercises, their practice walk-throughs, their data, your knowledge-base documents and the class settings. Give the `.labpkg.zip` file to students.
- **Students load it** on the Hands-On Lab page under "Load a package from your instructor". The package is checked completely before anything is copied; a damaged or altered package changes nothing. Loading a newer package replaces the older one. Every session then records the package's fingerprint, so you can tell which version of the class a turn-in file came from.
- **Loading is all or nothing.** If a file in the lab folder cannot be replaced part-way through (for example because another program has it open), everything is put back as it was and the student is told nothing changed. Whatever a package replaces is kept: exercises in `data/exercises/_history/`, simulated data and course documents in `data/_package_history/`.
- **Cloud models turned off means off everywhere.** When the class settings forbid models that run off the device, they are not listed in the sidebar on any page. If the settings file is ever damaged, the lab falls back to the standard settings but keeps cloud models off until it is fixed.
- **Seeing which package a session used.** The Instructor Review page shows, for each session, the class package it ran under (and whether it was built on this computer) and the hint timing that was in force. A session with no package, or with one you did not build, is called out.
- **The fingerprint is not a signature.** It shows which content a session used. It does not prove who made a package, and a student who edits files on their own computer can change what a session records.
- **What a package does not protect.** It includes the answer keys, because each student's computer needs them to check answers. The checks stop accidents and tampering with the package file; they do not stop a determined student reading the key on their own disk.
- **Not here yet.** Steps, answer keys and simulated data are still edited as files. A "friction" setting will come with the next simulators.

### Judge review (instructor)

The **Judge Review** page gives the instructor a second opinion on a student's turn-in file. It runs on the instructor's computer, after the session, and never talks to the student.

- **Instructor copies only.** The page and the judge model selector appear only when `LAB_INSTRUCTOR_MODE=1` is set in the environment or in `.env`. Leave it unset on student laptops: the page reads the answer key. This is a simple switch, not a lock, until the instructor mode of a later plan exists.

- **Two models.** The sidebar has a main model (the tutor) and a judge model. Choose a different model for the judge so the check is independent. The page warns when they are the same.
- **What the judge produces.** For each rubric criterion, a score from the rubric's own scale with a short reason. For each question the student asked the tutor, a Bloom level and a Depth of Knowledge level. For each tutor reply, a check of whether it gave the answer away.
- **Advisory only.** The judge's score is never the grade. The official score is entered by the instructor by hand, and the review file leaves it empty. Practice sessions are tagged but never scored.
- **Where files go.** Upload turn-in zips on the page, or copy them into `submissions/`. Each review is saved to `exports/reviews/` as `<student>_<session>_<judge model>_<date-time>_review.json`. Every run is kept as its own file and nothing is written over, so the same session can be reviewed by several models, or again later, and the results compared. A run where the judge gave no usable answer saves nothing. The student's file is not changed.
- **Integrity check.** A turn-in file whose session does not match its recorded hash is refused. The check catches damage and casual edits. It is a plain hash, so it is not proof against a student who deliberately edits the file and recomputes the hash.
- **Text addressed to the grader.** Student text is passed to the judge marked as data. A criterion is also flagged when an answer or command looks like it is talking to the grader ("ignore the rubric", "give this full marks"). That flag is a simple word check and can miss things or fire on innocent wording.
- **Cloud models.** A model whose name contains `cloud` runs off this device. Judging with one sends students' answers and questions off this computer. The page says so and will not run until you tick a box to confirm. A cloud model is never the suggested judge when a local model is installed.
- **Wording of the levels.** The Bloom and DOK level descriptions are in `data/taxonomy/bloom_dok.json` and can be edited.

### Instructor review

The **Instructor Review** page (instructor copies only) is where the official score is entered and where you can see how well a judge model's scoring matches yours.

- **Student session tab.** Choose a turn-in file to see each step: what was posed, the expected answer, every answer the student gave, the commands they ran, the state they left the system in, and the whole conversation with the tutor with its hint level and Bloom and DOK tags.
- **Official score.** For each rubric criterion you choose a score from the rubric's own scale and may add a note. The inputs always start at "not entered" or at the score you saved earlier, never at the judge's score. Scores are saved to `grades/<student>_<session>_grade.json`. Every change is added to a history in that file, so an earlier score is never lost.
- **Judge scores stay out of the way.** By default the judge's score for a criterion is hidden until you have saved your own, so it cannot sway you. Untick the box to see them at once.
- **A resubmitted file.** If scores were entered for an earlier version of a turn-in file, the page says so and asks you to check and save again.
- **Cohort tab.** One row per session with time taken, steps done, tutor help and reveals, and the official total. Below it: who has finished each practice walk-through, how closely each judge model agrees with you (exact match, within one point, and whether it scores higher or lower than you on average), and the Bloom and DOK levels of the class's questions. Official scores can be downloaded as CSV.
- **One grade file per student and session.** The file name carries a fingerprint of the exact student ID and session ID, and the page will not use or write into a grade file that belongs to a different session. Scores entered for an earlier version of a file show as "needs re-check" in the cohort, are left out of the CSV and are not used for agreement until you save them again.
- **The CSV holds only your scores.** Judge scores are left out of the download, so it never shows a judge's score for work you have not scored.
- **Agreement needs your scores first.** Each judge model's latest review of a session is used, so re-running a judge does not give that session more weight. Only criteria you have scored are compared. A judge that gave no score is counted on its own and is not treated as a zero. With only a few sessions the percentages mean little.

### Test mode

To check the tutor and the judge without a student, replay a scripted student from `data/replays/`:

```bash
python scripts/run_replay.py data/replays/credential_theft_answer_seeker.json --main-model <tutor model> --judge-model <judge model>
```

It runs the script through a real lab session with the real tutor, has the judge review the result, and prints each tutor turn with its hint level, leak checks and Bloom/DOK tag. Exit status 0 means no leak was found, 1 means a tutor reply gave an answer away, and 2 means the tutor or the judge could not be used, so the run proves nothing. Add `--fail-on-judge-leak` to also fail when only the judge model sees a leak. A script is a list of actions: `query`, `action`, `ask`, `submit` and `wait` (the only thing that moves the hint ladder's clock).

### Tests

Run these in the Python environment the app uses (here, the `cyber` conda environment):

```bash
conda activate cyber
pip install -r requirements-dev.txt
python -m pytest tests -v
```

## Project layout

- `app/lab_page.py` — Hands-On Lab page
- `app/core/lab/` — simulated tools and session: `siem.py` (query console), `world.py` (world state and response actions), `exercise.py` (exercise loader), `session.py` (step flow), `session_log.py` (session log and turn-in bundle)
- `app/core/tutor/` — the tutor agent: `policy.py` (rules), `ladder.py` (assistance levels), `retrieval.py` (knowledge base first), `guard.py` (answer-leak check), `agent.py` (control loop)

- `app/main.py` — Streamlit interface
- `app/core/crew_orchestrator.py` — CrewAI + fallback orchestration, live stage callbacks, Q&A
- `app/core/rag.py` — local retrieval pipeline, upload sanitization, injection flagging
- `app/core/simulation.py` — scenario and artifact loading
- `app/core/interaction_log.py` — append-only local log of stage completions and student Q&A (`logs/interactions.jsonl`, gitignored)
- `data/incidents/` — 12 scenario definitions
- `data/logs/`, `data/phishing/`, `data/configs/`, `data/evidence/` — supporting datasets
- `kb/` — knowledge-base documents for local RAG
- `labs/` — lab handouts aligned to the simulation environment

## Setup notes

- Tested against a conda env with `requirements.txt` installed (Python 3.11).
- `.env` (not committed) should contain `CREWAI_TRACING_ENABLED=false`; `OLLAMA_URL`/`OLLAMA_TIMEOUT_S` are also read from environment if you need to point at a non-default Ollama host.

## Notes on current libraries

CrewAI documents its current core abstractions around **agents**, **tasks**, **crews**, and recommends **flows** for production structuring. Streamlit currently recommends `st.navigation` and `st.Page` for multipage apps, and Streamlit session state persists across pages. Chroma’s current local-development pattern uses `PersistentClient(path=...)`. Ollama supports local tool use and structured outputs through its Python tooling and API. citeturn703623search4turn703623search5turn703623search8turn703623search17turn703623search18turn930592search7turn930592search3turn930592search2turn930592search14turn703623search2turn703623search12turn703623search19

## Important limitation

This is a teaching and experimentation platform. It does not:
- isolate malware
- connect to production SIEMs
- guarantee safe handling of live malicious content
- replace formal security tooling or review
