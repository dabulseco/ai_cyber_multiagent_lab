# Curriculum Coverage Checklist

Gap analysis of the lab against typical IT and Cybersecurity course expectations
(CompTIA A+/Network+/Security+/CySA+, NICE Framework, ACM IT2017/CSEC2017, NSA CAE Knowledge Units).
Built from the scenario files, evidence artifacts, and KB documents. It is not an official accreditation audit.

**Summary:** The lab is strong on incident analysis and response reasoning. It does not yet teach students to
*operate* the tools that produce evidence (SIEM, Wireshark, nmap, scanners) or most IT-administration foundations.

**Status:** ✅ covered · 🟡 partial · ❌ missing
**Track:** IT = IT/help-desk/sysadmin/networking · CY = cybersecurity · Both = teach in both

## 1. IT foundations

| Topic / tool | Track | Status | Notes |
|---|---|---|---|
| Hardware, OS install, troubleshooting | IT | ❌ | Nothing in the lab. |
| Windows/Linux admin: users, groups, permissions, services | IT | 🟡 | `fileshare_access_review` and offboarding touch on it. No hands-on admin. |
| Active Directory / identity (SSO, MFA, least privilege) | Both | 🟡 | Concepts via credential theft, insider, sabotage. No AD/Entra tooling. |
| Networking basics: TCP/IP, DNS, DHCP, subnetting, VLANs | IT | ❌ | Only implied by logs. |
| Firewalls, VPN, load balancers | Both | 🟡 | VPN/WAF notes are read-only evidence. No rule-writing. |
| Backup and recovery, DR/BCP | IT | 🟡 | Ransomware and sabotage cover backups. No restore drill or RTO/RPO. |
| Cloud basics (IaaS/SaaS, IAM, storage) | Both | ✅ | Bucket misconfiguration, leaked key, billing anomaly. |
| Mobile/endpoint management (MDM, BYOD) | IT | ✅ | BYOD scenario + MDM log. Hands-on: MDM console, `mdm_basics_practice`, `device_requests_mdm`. |
| Patch and asset management, change management | IT | 🟡 | Hands-on: patch manager, `patch_basics_practice`, `patch_rollout_three_tickets`, and a change request in `change_request_no_fix`. No asset inventory. |
| Scripting/automation (PowerShell, Bash, Python) | Both | ❌ | |
| Help-desk workflow, ticketing, documentation (ITIL) | IT | ❌ | Poisoned ticket is an AI scenario, not an ITIL one. |
| Virtualization and containers | Both | ❌ | |

## 2. Cybersecurity core

| Topic / tool | Track | Status | Notes |
|---|---|---|---|
| CIA triad, risk, threat modeling | CY | 🟡 | Implied in goals. No STRIDE or risk-register exercise. |
| Incident response lifecycle (NIST 800-61) | CY | ✅ | `kb/04_incident_response_basics.md` + all scenarios. |
| Phishing, smishing, BEC, social engineering | Both | ✅ | Three scenarios + email artifacts. |
| Log analysis (auth, web, cloud audit, egress) | CY | ✅ | Six log files. Strongest area. |
| Insider threat | CY | ✅ | Exfiltration and sabotage. |
| Ransomware and extortion | CY | ✅ | |
| Supply chain / SBOM / dependency risk | CY | ✅ | Scenario + dependency diff. |
| Secrets management | Both | ✅ | Leaked API key. |
| DDoS and availability | Both | ✅ | Traffic-spike scenario. |
| OT/ICS security | CY | ✅ | Beyond typical course coverage. |
| AI/LLM security (prompt injection, agentic threats) | CY | ✅ | Two scenarios + KB 03 and 05. |
| SIEM use (Splunk, Elastic, Sentinel) | CY | ❌ | No query practice. |
| Packet analysis (Wireshark, tcpdump) | CY | ❌ | |
| Network scanning (nmap) | CY | ❌ | |
| Vulnerability management (Nessus/OpenVAS, CVSS) | CY | ❌ | |
| Malware analysis (static/dynamic, sandboxing) | CY | ❌ | Out of scope per README. |
| Digital forensics (disk/memory, chain of custody) | CY | 🟡 | Evidence reasoning only. No Autopsy/FTK/Volatility. |
| Threat intel: MITRE ATT&CK, IOCs, STIX/TAXII | CY | ❌ | Would map directly onto existing scenarios. |
| Threat hunting methodology | CY | 🟡 | An agent exists, but hunting isn't taught as a method. |
| EDR/XDR, IDS/IPS (Snort, Suricata) | CY | ❌ | |
| Cryptography, PKI, TLS | Both | ❌ | |
| Web app security (OWASP Top 10, SQLi, XSS) | CY | ❌ | WAF notes only. |
| Pen testing / red team (Kali, Metasploit, Burp) | CY | ❌ | Needs a sandboxed range. |
| Hardening and secure config (CIS Benchmarks) | Both | 🟡 | Config notes are read-only. |
| Governance, risk, compliance (NIST CSF, ISO 27001, HIPAA, PCI, FERPA) | Both | ❌ | |
| Security awareness and policy writing | IT | 🟡 | |
| Legal, ethics, privacy | Both | 🟡 | BYOD scenario touches privacy. |

## 3. Recommended build order

1. Add an IT vs. Cyber track selector and tag each scenario.
2. Cheap additions (text/CSV artifacts): ATT&CK mapping, vulnerability-scan triage (CVSS), SIEM-style query
   exercise on existing logs, packet-capture excerpt, compliance/breach-notification scenario, risk register.
3. New IT-only scenarios: failed patch rollout, DNS/DHCP outage, AD lockout storm, restore-from-backup drill.
4. Needs real infrastructure (out of scope): pen testing, malware analysis, live forensics. Pair with an external range.
