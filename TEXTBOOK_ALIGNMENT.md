# Textbook Alignment Assessment

How this lab lines up with the online textbook *Cybersecurity in Layers: Foundations, Attacks and Defense
for a World with AI* (<https://ai-steps.org/cyber_text/front-matter/>), so that we can decide whether to
develop the lab toward it.

**Assessed:** 16 December 2026, against the textbook's "Beta for review, December 2026" draft and this
repository at commit `74c1cd5`.

**Summary:** the lab aligns strongly with 8 chapters, partially with 14 and weakly with 6.

## How this was done

- **Textbook side:** the front page, all 28 chapters and the nine back-matter pages were read. The external
  links are source citations (CISA, NIST, DOIs) and were not crawled.
- **Lab side:** the 29 exercises in `data/exercises/`, the 12 tabletop scenarios in `data/incidents/`, the
  five knowledge-base documents in `kb/`, and the README.
- **Ratings are a judgment.** They compare each chapter's learning objectives and headings with the exercise
  descriptions, backed by keyword searches of the lab's data. Chapter body text was not read in full.
- **"Tabletop"** means the older multi-agent scenario pages (Scenario Lab, Crew Run, Guided Walkthrough),
  which the high school preset hides from students by default.

**Alignment:** Strong = the lab has hands-on work on the chapter's main ideas · Partial = some hands-on work,
or tabletop only · Weak = little or nothing.

## Alignment by chapter

| Ch | Textbook topic | What the lab has | Alignment | Main gap |
|---|---|---|---|---|
| 1 | Assets, CIA triad, risk rating, attacker types, privacy law | Nothing hands-on; CIA appears in two tabletop files | Weak | No risk-ranking exercise; no HIPAA or FERPA anywhere |
| 2 | Computers, permissions, cloud, malware kinds, patching, CVE/CVSS/KEV | Directory console, patch manager, vulnerability report | Strong | Malware kinds, virtual machines and containers |
| 3 | Packets, DNS, ports, firewall rules, Wi-Fi, OSI, zero trust | Network configuration console, port scanner, firewall console, packet viewer | Strong | OSI model, Wi-Fi safety, zero trust |
| 4 | Authentication and authorization, second proofs, tokens, least privilege | Directory console exercises; credential theft lab | Partial | Token theft, passkeys, phishing that defeats second proofs |
| 5 | Encryption, hashes, signatures, certificates, post-quantum | Only incidental: mail checks, signer field in EDR, TLS in packets | Weak | No hash or signature verification task; no quantum content |
| 6 | Reading logs, baselines, timelines, stating confidence | SIEM console, timeline builder with clock correction | Strong | Chain of custody is never mentioned |
| 7 | Language models, agents, safe sharing, checking AI claims | Four-agent crew to critique; guided walkthrough; KB 01 and 03 | Partial | No "safe to share" sorting; no MITRE ATLAS |
| 8 | Attack map: way in, shared path, outcome | ATT&CK mapping board; 12 scenarios to place | Partial | The book's ten-category map is not in the lab |
| 9 | Reconnaissance, initial access, persistence | Scanner, credential theft lab, ATT&CK mapping | Partial | No lab starting from an alert on an internet-facing system with ways back in to find |
| 10 | Privilege escalation, lateral movement, exfiltration | Ransomware EDR lab, exfiltration packets lab, sabotage timeline | Partial | No Kerberos or domain attack techniques |
| 11 | Social engineering, phishing forms, deepfakes, callback rule | Mail console, invoice fraud lab, gift card practice; smishing tabletop | Strong | Deepfake voice and video; writing a callback procedure |
| 12 | Password spraying, exposed secrets, token theft | Credential theft SIEM lab, password spray practice, leaked key lab | Strong | Token theft; the chapter expects several consoles, the lab uses one |
| 13 | Exposed services, injection, XSS, misconfiguration, patch priority | OT exposure scan and firewall lab; vulnerability triage; cloud bucket tabletop | Partial | No web attack content; no web-log "scanner or visitor" incident |
| 14 | Supplier access, tampered software, app permissions, SBOM | Compromised dependency triage; supply chain tabletop | Partial | No vendor-app sign-in incident; no download verification; no SBOM |
| 15 | Agentic attack frameworks, machine speed, what to automate | KB 05 and tabletop only | Weak | No machine-paced incident; no automation decisions |
| 16 | Prompt injection, agent permissions, agent tool-call logs | Prompt injection tabletop with chatbot transcript; KB 03 | Partial | No hands-on agent log to read |
| 17 | Data theft, staging, extortion, keeping less data, notification | Exfiltration packets lab; cloud bucket tabletop | Partial | No counting of records taken; no data minimization or notification duty |
| 18 | Ransomware steps, 3-2-1 backups, restore tests, RTO/RPO | Ransomware EDR lab, backup console with restore verification, sabotage timeline | Strong | RTO/RPO not taught explicitly; no recovery plan or pay decision |
| 19 | Payment fraud, change-then-pay, link analysis, payment controls | Invoice fraud lab only | Partial | No multi-account payout fraud; no control design |
| 20 | Espionage, hunting without an alert, dwell time, attribution | SIEM could support it; no such exercise | Weak | No hunt scenario; no multi-week logs; no attribution task |
| 21 | Denial of service, insiders, physical access, limits of taxonomies | Two insider labs that forbid assuming intent; DDoS tabletop | Partial | DDoS is tabletop only; nothing on physical access |
| 22 | Seven control layers, prevent or detect, budget choices | No control-selection exercise | Weak | The book's main defense exercise has no lab counterpart |
| 23 | Alert overload, thresholds, triage, precision and recall | EDR alerts with false alarms; a false positive in vulnerability triage | Partial | No alert-queue scenario; no threshold setting |
| 24 | Detect, investigate, defend, verify; containment; evidence; who to tell | Same four phases; checks reward the smallest containment that works | Strong | Notification and chain of custody |
| 25 | AI for defenders, automation guard rails, reviewing an AI crew | The same four agent roles, built to be critiqued | Strong | Designing an automated response |
| 26 | Framework map: ATT&CK, CSF 2.0, SP 800-53, NIST guides | ATT&CK mapping board (15 tactics, 68 techniques) | Partial | No CSF or SP 800-53 anywhere in the lab |
| 27 | Reading an advisory, checking it applies, writing a briefing | Advisory files appear as evidence; incident report export | Weak | No advisory-reading or briefing exercise |
| 28 | Work roles, NICE Framework, pathways, authorized testing | IT and Cyber tracks; tutor, crew and judge as the chapter describes | Partial | No NICE mapping or careers content |

## Scenarios the textbook already promises

Each chapter from 8 on has a "Take it to the lab" box pointing at the companion simulator. Most say the
matching scenario "will be named here once the lab's list is final". These are the ones the lab cannot yet
satisfy:

| Ch | What the textbook tells students to look for |
|---|---|
| 13 | An alert about unusual requests to a public website, worked from the web log |
| 14 | A trusted vendor's app signing in from an unfamiliar network |
| 15 | Several attack stages within minutes of each other |
| 16 | An internal AI agent making tool calls that do not fit its task |
| 19 | Payout details changing on several accounts in a short time |
| 20 | A hunt with no starting alert, across weeks of identity, mail and network logs |
| 23 | An incident that opens with a queue of alerts |

Chapters 11, 12, 17, 18, 21, 24 and 25 point at things the lab already has, so those only need the scenario
named in the textbook.

## In the lab but not in the textbook

| Lab content | Notes |
|---|---|
| Help desk ticket queue and triage | The whole IT track's service-desk workflow has no chapter |
| DHCP and DNS troubleshooting | Ch 3 explains names and addresses but not fixing them |
| Patch rings, rollout and change requests | Ch 2 and 13 cover patch priority only |
| Device management and BYOD | Phones get a mention in Ch 2 |
| OT/ICS exposure | Not covered |
| Tool operation skills | SIEM queries, Wireshark-style filters, nmap flags, Active Directory PowerShell |
| RAG and agent pipeline walkthrough | The book explains the agent loop but not retrieval |

## Other mismatches

- **Setting.** The textbook uses one organization throughout, the Riverbend Community Clinic. The lab uses a
  different organization per exercise, and "Riverbend" appears in only one lab file.
- **Levels.** The book has three reading levels (Explore, Investigate, Professional) plus a middle school
  route. The lab has two class levels and nothing for grades 7 and 8.
- **ATT&CK catalogue.** By pattern match, 24 of the textbook's technique numbers are in the lab's catalogue
  and about 24 are not. The missing ones include the Kerberos ticket, token reuse, denial of service, supply
  chain and AI-capability techniques. This count was not checked by hand.
- **Hidden pages.** The crew is the lab's best match for Ch 7 and Ch 25, and the tabletop scenarios are its
  only coverage of Ch 15, Ch 16 and DDoS. The high school preset hides all of them.

## Recommendation

Align, but selectively.

1. **Build the seven promised scenarios first**, because the textbook already tells students they exist.
   Start with the agent tool-call log (Ch 16) and the alert queue (Ch 23): they have no hands-on counterpart
   at all and sit on the book's AI theme and one of its three full-period exercises.
2. **Name the existing scenarios** in the textbook for Chapters 11, 12, 17, 18, 21, 24 and 25.
3. **Leave Ch 1, 5, 22, 27 and 28 to the textbook's own in-page simulations** rather than build consoles for
   them.
4. **Decide the IT track separately.** It is content the textbook lacks, so the open question is whether the
   book should grow toward it, not the reverse.

## Relation to `COVERAGE_CHECKLIST.md`

`COVERAGE_CHECKLIST.md` compares the lab with general course expectations (CompTIA, NICE, CAE). It was
refreshed on the same date as this assessment and against the same exercises, so the two agree.

The two use different scales. The checklist marks a topic ✅ when the lab covers it at all, including by
tabletop only (DDoS, AI and LLM security). This assessment rates such chapters Partial or Weak, because it
asks whether the lab meets the chapter's own objectives.
