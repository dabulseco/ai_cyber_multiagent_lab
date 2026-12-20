# Curriculum Coverage Checklist

Gap analysis of the lab against typical IT and Cybersecurity course expectations
(CompTIA A+/Network+/Security+/CySA+, NICE Framework, ACM IT2017/CSEC2017, NSA CAE Knowledge Units).
Built from the exercise files, their simulated worlds, the tabletop scenarios, evidence artifacts, and KB documents.
It is not an official accreditation audit.

**Last refreshed:** 20 December 2026, against the 42 exercises in `data/exercises/` and the 12 tabletop
scenarios in `data/incidents/`. For the chapter-by-chapter comparison with the companion textbook, see
`TEXTBOOK_ALIGNMENT.md`.

**Summary:** Students now *operate* simulated tools on both tracks: eighteen consoles, each with a practice
walk-through and at least one graded exercise (the alert queue has two of each). The lab is strong on incident analysis, response and everyday
IT administration. What remains missing is mostly conceptual or needs real infrastructure: cryptography, web
application security, governance and compliance, scripting, and offensive work.

**Status:** ✅ covered · 🟡 partial · ❌ missing
**Track:** IT = IT/help-desk/sysadmin/networking · CY = cybersecurity · Both = teach in both

**Hands-on or tabletop.** "Hands-on" means a Hands-On Lab exercise with a simulated console. "Tabletop" means
the older scenario pages (Scenario Lab, Crew Run, Guided Walkthrough), which the high school preset hides from
students by default. A topic covered by tabletop only is marked as such in the notes.

## 1. IT foundations

| Topic / tool | Track | Status | Notes |
|---|---|---|---|
| Hardware, OS install, troubleshooting | IT | ❌ | Nothing in the lab. |
| Windows/Linux admin: users, groups, permissions, services | IT | 🟡 | Hands-on: directory console for users, groups, lockouts and expiry. No file permissions, services or Linux. |
| Active Directory / identity (SSO, MFA, least privilege) | Both | ✅ | Hands-on: directory console, `directory_basics_practice`, `access_requests_directory`. MFA appears as evidence in the credential theft lab. No SSO or MFA configuration. |
| Networking basics: TCP/IP, DNS, DHCP, subnetting, VLANs | IT | ✅ | Hands-on: network configuration console, `netconfig_basics_practice`, `office_network_three_tickets` (DHCP scopes, DNS records, gateways, addressing). No VLANs, and subnetting is not drilled. |
| Firewalls, VPN, load balancers | Both | 🟡 | Hands-on: firewall console with rule changes, `network_basics_practice`, `ot_exposure_scan_firewall`, `web_alert_exposed_admin` (close a port left open to the internet without cutting off the office). VPN is log evidence only. Load balancer notes are read-only tabletop evidence. |
| Backup and recovery, DR/BCP | IT | ✅ | Hands-on: backup console with restore and verify, `backup_basics_practice`, `restore_requests_backup`. The practice explains RPO and RTO in words; no task sets or measures them. No DR/BCP plan. |
| Cloud basics (IaaS/SaaS, IAM, storage) | Both | ✅ | Hands-on: `leaked_key_attack_mapping`. Tabletop: bucket misconfiguration, leaked key, billing anomaly. No cloud console. |
| Mobile/endpoint management (MDM, BYOD) | IT | ✅ | Hands-on: MDM console, `mdm_basics_practice`, `device_requests_mdm`. Tabletop: BYOD scenario + MDM log. |
| Patch and asset management, change management | IT | ✅ | Hands-on: patch manager, `patch_basics_practice`, `patch_rollout_three_tickets`, and a change request in `change_request_no_fix`. Assets appear in the vulnerability report only; no asset inventory tool. |
| Scripting/automation (PowerShell, Bash, Python) | Both | ❌ | The directory console takes single PowerShell commands. No scripts are written. |
| Help-desk workflow, ticketing, documentation (ITIL) | IT | ✅ | Hands-on: ticket queue with knowledge articles, `tickets_basics_practice`, `queue_triage_no_fix`, and tickets in every graded IT exercise. ITIL is not named. |
| Virtualization and containers | Both | ❌ | |

## 2. Cybersecurity core

| Topic / tool | Track | Status | Notes |
|---|---|---|---|
| CIA triad, risk, threat modeling | CY | 🟡 | Implied in tabletop goals only. No STRIDE or risk-register exercise. |
| Incident response lifecycle (NIST 800-61) | CY | ✅ | Every Cyber exercise runs Detect, Investigate, Defend, Verify. `kb/04_incident_response_basics.md` + all scenarios. NIST 800-61 is not cited. |
| Phishing, smishing, BEC, social engineering | Both | ✅ | Hands-on: mail console, `mail_basics_practice`, `invoice_fraud_mail_headers`; payments console, `payments_basics_practice`, `payout_changes_linked` (payout fraud across several accounts, with one emailed request). Tabletop: three scenarios + email artifacts. No deepfake voice or video. |
| Log analysis (auth, web, cloud audit, egress) | CY | ✅ | Hands-on: SIEM console, `siem_basics_practice`, `credential_theft_vpn_siem`, `web_alert_exposed_admin` (a web log: scanner or visitor), `machine_speed_intrusion` (a week of history against one fast night). Strongest area. |
| Insider threat | CY | ✅ | Hands-on: `insider_exfil_packets`, `insider_sabotage_timeline`. Both forbid assuming intent. |
| Ransomware and extortion | CY | ✅ | Hands-on: `ransomware_edr_contain`. No pay-or-not decision or recovery plan. |
| Supply chain / SBOM / dependency risk | CY | ✅ | Hands-on: `supply_chain_vuln_triage`; connected apps console, `apps_basics_practice`, `vendor_app_signin` (a supplier's app signs in from a new network: keys, permissions, address limits). Tabletop: scenario + dependency diff. No SBOM. |
| Secrets management | Both | ✅ | Hands-on: `leaked_key_attack_mapping`. |
| DDoS and availability | Both | ✅ | Tabletop only: traffic-spike scenario. |
| OT/ICS security | CY | ✅ | Hands-on: `ot_exposure_scan_firewall`. Beyond typical course coverage. |
| AI/LLM security (prompt injection, agentic threats) | CY | ✅ | Hands-on: AI agent activity console, `agent_basics_practice`, `agent_tool_calls_injection` (find the calls a hidden instruction caused, then limit what the agent can reach without stopping its work). Tabletop: two scenarios + KB 03 and 05. The agent is simulated, so no prompt is written or tested. |
| SIEM use (Splunk, Elastic, Sentinel) | CY | ✅ | Hands-on: SIEM console with `search`, `where`, `stats`, `table`, `sort`, `head`. A simulated query language, not a vendor's. |
| Alert triage (queues, severity, false positives) | CY | ✅ | Hands-on: alert queue, `alerts_basics_practice`, `alert_queue_morning` (decide 18 alerts, settle two look-alikes in the SIEM, link the intrusion into one case). Severity is the rule's opinion, not a verdict. Rule tuning: `alert_tuning_practice`, `alert_rule_tuning` (precision and recall counted by hand, a threshold chosen from the cost of each mistake, what to count as well as how many, and a rule to leave alone). No rule is written from nothing. |
| Packet analysis (Wireshark, tcpdump) | CY | ✅ | Hands-on: packet viewer with Wireshark-style display filters, `pcap_basics_practice`, `insider_exfil_packets`. |
| Network scanning (nmap) | CY | ✅ | Hands-on: nmap-style scanner, `network_basics_practice`, `ot_exposure_scan_firewall`. TCP only. |
| Vulnerability management (Nessus/OpenVAS, CVSS) | CY | ✅ | Hands-on: vulnerability report with CVSS vectors, known exploitation and triage, `vuln_basics_practice`, `supply_chain_vuln_triage`. Students read a scan; they do not run one. |
| Malware analysis (static/dynamic, sandboxing) | CY | ❌ | The EDR console shows process details only. Out of scope per README. |
| Digital forensics (disk/memory, chain of custody) | CY | 🟡 | Hands-on: timeline builder with clock correction, `timeline_basics_practice`, `insider_sabotage_timeline`. The practice explains chain of custody in words; no custody record is kept. No Autopsy/FTK/Volatility. |
| Threat intel: MITRE ATT&CK, IOCs, STIX/TAXII | CY | 🟡 | Hands-on: ATT&CK mapping board (15 tactics, 68 techniques), `attack_basics_practice`, `leaked_key_attack_mapping`. No IOC handling or STIX/TAXII. |
| Threat hunting methodology | CY | ✅ | Hands-on: `quiet_app_hunt` starts with no alert and a behaviour to look for; the student states the hunt before searching, works across six weeks of sign-in, mail and firewall records, and writes what is shown, suggested and not known. One exercise only. A Threat Hunter agent exists on the tabletop side. |
| EDR/XDR, IDS/IPS (Snort, Suricata) | CY | 🟡 | Hands-on: EDR console, `edr_basics_practice`, `ransomware_edr_contain`, `machine_speed_intrusion`. No IDS/IPS rule work. |
| Cryptography, PKI, TLS | Both | ❌ | SPF, DKIM and DMARC results and TLS server names are read as evidence. Nothing is taught about how they work. |
| Web app security (OWASP Top 10, SQLi, XSS) | CY | ❌ | `web_alert_exposed_admin` covers scanning and an exposed management page from the web log. No injection or cross-site scripting. |
| Pen testing / red team (Kali, Metasploit, Burp) | CY | ❌ | Needs a sandboxed range. |
| Hardening and secure config (CIS Benchmarks) | Both | 🟡 | Hands-on: firewall rule changes and MDM compliance policies. No benchmarks. |
| Governance, risk, compliance (NIST CSF, ISO 27001, HIPAA, PCI, FERPA) | Both | ❌ | The ATT&CK practice names CSF 2.0 and SP 800-53 and says what each is for. No exercise uses them, and no law is named. |
| Security awareness and policy writing | IT | 🟡 | Knowledge articles act as policy in the IT exercises. No policy writing. |
| Legal, ethics, privacy | Both | 🟡 | `device_requests_mdm` separates personal data from company data. No law is taught. |

## 3. What has been built, and what is left

**Built since the first version of this checklist:** the IT and Cyber track selector; the ATT&CK mapping,
vulnerability triage, SIEM query and packet capture exercises; the IT exercises for a failed patch
rollout, a DHCP and DNS outage, account lockouts and a restore from backup; and, for the companion textbook's
Chapters 16 and 23, the AI agent activity console and the alert queue, each with a practice and a graded lab;
and, for Chapters 14, 19 and 20, the connected apps console and the payments console, each with a practice,
and three graded labs between them.

**Still open, cheapest first:**

1. ~~Text additions to existing exercises~~ Done on 19 December 2026, in the three practice walk-throughs:
   RPO and RTO (backup), chain of custody (timeline), CSF 2.0 and SP 800-53 (ATT&CK board). The graded
   exercises were left as they were, so none of these is yet something a student is graded on.
2. ~~New scenarios the companion textbook promises~~ Done on 20 December 2026. The last three (a vendor app
   sign-in, multi-account payout fraud, and a hunt with no alert) are built, so every scenario a "Take it to
   the lab" box points to now exists. `TEXTBOOK_ALIGNMENT.md` has the list.
3. New topics with no console yet: a compliance or breach-notification scenario, a risk register, hash and
   signature verification, web application attacks.
4. Needs real infrastructure (out of scope): pen testing, malware analysis, live forensics, scripting at
   scale. Pair with an external range.
