# Hands-On Simulated-Tool Lab with a Socratic Tutor Agent — Design

Status: APPROVED by the instructor. Build steps 1 and 1b (section 11) are built and on `main`.
Step 2 is built and on `main`. Step 3 is split: 3a (official scores, judge agreement, student and cohort views) is built
(plan: `docs/superpowers/plans/2026-11-28-instructor-review.md`); 3b (class settings, rubric editing, knowledge-base folder, content package) is built
(plan: `docs/superpowers/plans/2026-11-28-content-package.md`). Step 4 is split by tool: 4a (tool framework, port scanner, firewall console, the OT exposure lab and its practice) is built (plan: `docs/superpowers/plans/2026-11-28-network-tools.md`); 4b (EDR console, mail console) is built (plan: `docs/superpowers/plans/2026-11-29-edr-email-tools.md`); 4c (packet viewer, vulnerability report) is built (plan: `docs/superpowers/plans/2026-11-29-packets-vulns.md`); 4d (ATT&CK mapping board, forensic timeline builder) is built (plan: `docs/superpowers/plans/2026-11-29-attack-timeline.md`), which completes the Cyber tool list in section 7. Step 5 is split the same way: 5a (IT phases per track, directory console, ticket queue, a graded lab with a Fix phase and one without) is built (plan: `docs/superpowers/plans/2026-11-29-it-directory-tickets.md`); 5b (network configuration console, backup and restore console, a graded lab and a practice for each) is built (plan: `docs/superpowers/plans/2026-11-29-it-network-backup.md`); 5c (patch manager, MDM console, a graded lab and a practice for each, and the second exercise with no Fix phase, a change request) is built (plan: `docs/superpowers/plans/2026-12-01-it-patch-mdm.md`), which completes the IT tool list in section 7 and build step 5. Step 6 (hardening for high school use: what a student copy shows, a fuller privacy notice and a check on student IDs, a model the instructor can fix, a high school preset, and a content review with a sign-off) is built (plan: `docs/superpowers/plans/2026-12-01-high-school-hardening.md`). Every step in section 11 is now built. A friction setting is not built: it conflicts with the ruling in section 11b item 3 and needs the instructor's decision. **Deferred by the instructor on 2026-12-01:** the friction setting stays an open item and its design is not to be started until the instructor asks for it; no plan may include it before then. Step 7a (an alert queue and an AI agent activity console, a graded lab and a practice for each, for the companion textbook's Chapters 23 and 16) is built (plan: `docs/superpowers/plans/2026-12-16-textbook-scenarios-round1.md`; design: `docs/superpowers/specs/2026-12-16-textbook-scenarios-design.md`).
Items marked **[my call]** are assumptions made by the author, not decisions made by the instructor.

## 1. Intent and why

The current lab gives students finished evidence and asks them to reason about an incident, with four AI agents
doing the analysis. The instructor wants students to **operate** the tools that produce evidence, through every
phase, in a simulation as realistic as possible, and to learn through guided struggle. The lab stays a teaching
tool. Its audiences are high school and community college students, in IT and Cybersecurity courses.

Success looks like: a student finishes a session having typed real-looking queries and commands into imitation
tools, made detect/defend (or diagnose/fix) decisions, asked a tutor questions that nudged without telling, and
produced a session file the instructor can evaluate for understanding, not just completion.

## 2. Goals

1. **Simulated tools students operate.** Faithful imitations of real tools, built into the app, driven by
   scenario data. No real network, malware or external system is touched.
2. **Phased experience per tool.**
   - Cyber: Set up → Detect → Investigate → Defend → Verify.
   - IT: Set up → Diagnose → Fix → Verify → Document. Some IT exercises have no defend phase.
3. **Track selection.** The instructor chooses IT, Cyber or Both once; tools and scenarios follow.
4. **Coaching, never answering.** A Socratic tutor is available at every step. Assistance increases slowly
   (a scaffolding ladder, section 6). Friction is intentional and part of the design.
5. **Session log for turn-in.** Every session saves a single file the student submits. It records what was posed
   to the student, what the student did and answered, and every tutor conversation.
6. **Instructor-authored content.** Instructors enter a rubric per exercise and supply knowledge-base content
   for the tutor. Tutor answers come from that knowledge base first; the local model is used only when retrieved
   content is judged insufficient.
7. **Cognitive-level analysis.** Each student/tutor interaction is categorized by Bloom's Taxonomy or Webb's
   Depth of Knowledge for instructor analysis.
8. **Testing support.** A separate LLM-judge, using a different model from the main app, cross-checks answers and
   results. Both models are chosen from a drop-down of local and cloud models available via Ollama.
9. **Local-first.** Runs on a student laptop.
10. **Learn before doing.** Every simulated tool ships with a guided practice walk-through (section 7a), so a
    student learns how to operate the tool and what a sound response looks like before taking on a graded lab.

## 3. Non-goals and anti-goals

Non-goals: real malware or live attack tooling; connection to production systems; a real range (VMs, containers);
replacing the instructor's grading; an LMS integration (for now).

Anti-goals (a failure even if it technically works):
- The tutor hands over answers, or students learn to extract them by rephrasing.
- The simulated tools feel like multiple-choice quizzes rather than tools.
- A high school student is overwhelmed by tooling meant for a college cyber course, or a college student is bored.
- The judge model's opinion silently becomes the grade.
- Student conversations leave the laptop without the instructor knowing.

## 4. Constraints

- Local-first on student laptops; Ollama is the only model runtime. The existing stack (Streamlit, Ollama,
  ChromaDB, optional CrewAI) is reused.
- Community college and high school use means: minors' data privacy, no required accounts, and a
  difficulty/assistance preset per audience.
- Cloud (`:cloud`) models send student text off-device. **[my call]** Default to local models; cloud models show
  a visible "leaves this device" label, and the instructor can disable them.
- Simulated tools must be **deterministic** so the same student action gives the same result, and grading is fair.

## 5. Single agent or multi-agent? (recommendation)

**Recommendation: one tutoring agent, plus deterministic simulators, plus two evaluator roles. Not a multi-agent crew.**

| Component | Is it an agent? | Why |
|---|---|---|
| Socratic tutor | **Yes — the single agent** | One coherent voice with one memory of the student. Several agents talking to a student would fragment the scaffolding ladder and leak answers across roles. |
| Tool simulators (SIEM, packet viewer, firewall, AD console…) | No — plain code | Must be deterministic and reproducible. An LLM-generated tool output would vary between students and make grading unfair. |
| Adversary / scenario events | No — scripted state machine | Same reason. Adaptive adversary is a later option, not a starting point. |
| LLM-judge | Separate evaluator, different model | Independence is the point. It runs after the fact or at test time and never talks to the student. |
| Bloom/DOK classifier | Separate evaluator pass | Offline over logged turns. It can share the judge model or use its own. |
| Existing four-agent crew (SOC, Hunter, Responder, Reviewer) | Demoted | Kept as an optional "expert walkthrough" mode and as a source of reference answers for the judge. It is no longer the student experience. |

Revisit multi-agent only if (a) an adaptive red-team opponent is wanted, or (b) a separate "peer teammate" persona
is wanted for team exercises. Both are post-v1.

## 6. Tutor agent harness — essential elements

The tutor is organized into the elements every well-built single agent needs. Existing code is noted where it helps.

| # | Element | In this design | Existing code / gap |
|---|---|---|---|
| 1 | **Model interface** | Main model and judge model each selected from a drop-down fed by Ollama's installed list (local + cloud). Warn if both are the same model. | `ollama_client.list_models/chat` exist. Needs a second selector and a "same model" check. |
| 2 | **Policy / system prompt** | Socratic persona and pedagogy rules: ask before telling, never state the answer, stay inside the current step, respect the audience preset. | New. |
| 3 | **Tools (actions the agent can take)** | `search_instructor_kb`, `get_rubric_criteria` (criteria only, never the answer key text), `get_student_state`, `get_step_context`, `get_hint_level`, `record_event`. | New. |
| 4 | **Memory / state** | Per-session student model: attempts per step, hints used, current ladder level, misconceptions seen, elapsed time. | New. Streamlit session state holds some today. |
| 5 | **Knowledge / retrieval** | Two collections: instructor KB (first) and the general course KB (fallback context). Retrieval returns a confidence score. | `rag.py` retrieve/ingest exist. Add collection separation and confidence. |
| 6 | **Control loop (plan → act)** | Per student question: observe state → choose ladder level → retrieve → if confidence is below threshold, call the model with the retrieved context → draft → guard → respond → log. | New. Replaces the one-shot `answer_student_question`. |
| 7 | **Guardrails** | Answer-leak check on every draft (compare against rubric key terms and expected answers; regenerate at a lower level on a hit); scope check; prompt-injection flag on instructor-uploaded KB content. | `flag_suspicious_content` exists in `rag.py`. Leak check is new. |
| 8 | **Observability / logging** | Append-only session log of every event (section 8). | `interaction_log.py` exists but is not session-scoped. |
| 9 | **Evaluation** | LLM-judge cross-check and Bloom/DOK classification. | New. |
| 10 | **Human oversight** | Instructor sets the ladder thresholds, rubric, KB, track, and can review and override the judge's findings. | New. |

**Scaffolding ladder [my call on the exact levels; the principle is the instructor's]:**
L0 Socratic question → L1 point back to a specific piece of evidence or tool output → L2 concept hint from the
instructor KB → L3 worked example from a *different* scenario → L4 narrowed choices → L5 reveal, available only
after the student has submitted an attempt and exhausted L0–L4. Each rung is unlocked by a combination of failed
attempts and elapsed time. High school and college are two threshold presets, and instructors can edit them.

**Friction:** tools return realistic noise (irrelevant hits, verbose output, ambiguous results), commands can be
mistyped and fail with real-style errors, and some first approaches are dead ends. Friction is configurable per
exercise so an instructor can soften it for a younger class.

## 7. Simulated tools

Each tool is a deterministic engine running against a per-scenario **world state** (JSON): hosts, accounts,
logs, firewall rules, backups, tickets. Student actions can change the world state (isolate a host, block an IP,
disable an account, restore a backup). The **Verify** phase checks the resulting state.

Candidate starting set **[my call on ordering, based on the coverage checklist]**:

| Track | Tools |
|---|---|
| Cyber | SIEM query console (simplified SPL-style), packet viewer with display filters, port-scan tool (nmap-style output), vulnerability scan report with CVSS triage, EDR console (isolate/kill), firewall rule editor, email header analyzer, ATT&CK mapping board, forensic timeline builder, alert queue, AI agent activity console |
| IT | Account/group admin console (AD-style), backup & restore console, DHCP/DNS/network config console with ping/traceroute/ipconfig, patch manager, MDM console, help-desk ticket queue with documentation step |

Existing scenarios and evidence files become the data that these tools read; most of the 12 scenarios need a
world-state file added, not a rewrite.

## 7a. Guided practice walk-throughs (instructor decision, added after step 1 was built)

The instructor wants students to learn what should be done **before** they take on a graded lab or scenario.
Every simulated tool therefore ships with a practice walk-through. No simulator is complete without one.

- **Structure: "I do, we do, you do".** Early steps explain one technique and show the exact command; the
  student types it into the real simulator and reads real output. Middle steps give part of the command and a
  goal. Late steps ask a question the student must answer with their own queries.
- **Different data from the graded lab.** Each walk-through runs on its own small practice world with its own
  incident. It teaches the same techniques with different values, so it cannot hand over a graded answer and
  the graded lab keeps its friction.
- **Instruction, not assessment.** Feedback is immediate and authored by the instructor: a wrong answer gets a
  coaching line at once, and the answer after two wrong attempts. A containment step tells the student what is
  still open. A model answer is shown after each accepted answer. None of this applies to graded labs.
- **Same simulators and same tutor.** Practice uses the same engines, so nothing is simplified. The tutor stays
  available under the usual ladder for questions the authored text does not cover.
- **Logged, never scored.** A practice session writes the same session file, marked `mode = practice`, so the
  instructor can see who did it, how long it took and where they stumbled. It carries no rubric and gets no
  official or judge score.
- **Prerequisite.** A graded exercise can name its practice walk-through. The start page recommends it. The
  instructor can make it required, in which case the graded lab will not start until this student ID has a
  finished practice session on this computer. **[my call]** Shipped default is recommended, not required; the
  check is local and is a nudge, not a security control.
- **Scenario examples.** The existing Guided Walkthrough page (the four-agent crew working an incident) stays
  as the "watch an expert reason about it" view. It is a companion to practice, not a substitute.

## 8. Session log and instructor view

One JSONL file per session, exportable as a single turn-in bundle with an integrity hash. Event types:
`session_start` (pseudonymous student ID, track, scenario, audience preset, models, config hash),
`prompt_posed` (step, text, objective), `tool_command` (command, output, world-state delta),
`tutor_turn` (student question, ladder level, source = instructor KB or model, response, Bloom/DOK tag),
`submission` (answer, rubric scores), `judge_review`, `session_end`.

Instructor view shows, per student and per cohort: what was posed, what the student did and answered, every tutor
conversation, time and hints per step, Bloom/DOK distribution of the student's questions, and rubric scores.
**[my call]** Bloom is the primary tag and DOK a secondary tag, since instructors can apply both to the same turns.

## 9. Instructor authoring

- Track selector: IT, Cyber, Both.
- Per-exercise rubric: criteria, levels, weights; mapped to steps.
- Knowledge-base upload for the tutor's instructor KB, with the existing injection-language scan.
- Audience preset and ladder thresholds; friction level; cloud-model permission.

## 10. Evaluation of the lab itself (test mode)

A test mode replays recorded or scripted student sessions through the tutor and lets the judge model, a different
model from the main one, check: did the tutor leak an answer, did a student answer meet the rubric, is the
Bloom/DOK tag reasonable. Judge output is advisory and shown to the instructor next to the rubric score.

## 11. Suggested build order

1. Session log + world-state engine + **one** simulator (SIEM console on `credential_theft_vpn`) end to end,
   with the tutor ladder and a rubric. This proves the whole loop. **Built.**
   - 1b. Guided practice mode and the SIEM practice walk-through (section 7a). **Built.**
2. Judge model + second model selector + Bloom/DOK classifier.
3. Instructor authoring (track, rubric, KB, presets) and the instructor review view.
4. Expand Cyber tools, one per scenario.
5. IT track tools and the no-defend exercises.
6. Hardening for high school use (privacy, presets, content review).

Steps 4 and 5 deliver a practice walk-through with every simulator they add. Step 3 gives the instructor a
switch for "practice required".

## 11a. Calls made after the builder check (all **[my call]**)

- **Configurable by design.** Ladder levels and thresholds, the tag taxonomy (Bloom/DOK), friction, and the
  audience presets are data, not code, so any of the [my call] items above are cheap to change.
- **Answer-leak guard.** Each rubric step gets instructor-authored `expected_answer` and `key_terms` fields,
  stored in instructor config and never placed in the tutor's prompt. The guard runs a lexical check first
  and, if enabled, a second check by the *main* model (not the judge, so the judge stays independent and
  post-hoc). A hit regenerates the reply one ladder level lower; after two hits it falls back to a plain
  Socratic question.
- **"Knowledge base first".** When retrieval is confident (a per-collection, instructor-tunable distance
  threshold, with a sensible default), the model still *phrases* the reply Socratically but is grounded only in
  the retrieved text. "Insufficient" means the threshold was missed; only then does the model answer from its own
  knowledge, and the log marks the turn `source = model`.
- **Simulator fidelity.** Version 1 of the SIEM console accepts a restricted, documented SPL-like grammar
  (search, where, stats, table, sort, head) with realistic output formatting and real-style error messages. It
  does not accept arbitrary SPL.
- **Existing code.** `guided_workflow.py` is left in place; its step definitions inform the new step model, and
  it is not extended. `interaction_log.py` is superseded by a session-scoped log.
- **Student ID.** A student types an ID that the instructor tells them to use. No accounts. **[my call]**
- **Integrity.** The turn-in hash is tamper-evidence only (a plain hash), not a signed value. The log is plain
  text on the student's laptop. The first-run screen tells the student what is saved and where. **[my call]**

## 11b. Decisions from the instructor (after the builder check)

1. **Distribution.** Instructor and student laptops are separate in this version. The instructor exports a
   **content package** (scenarios, world states, rubrics, instructor knowledge base, track, audience preset,
   ladder settings). Students download and load it; the package's hash is recorded in `session_start`. Students
   turn in session files, and the instructor loads many of them into a cohort view. Where local GPU hosting is
   provided, students reach a lab-hosted Ollama server (the app already reads `OLLAMA_URL`), so the model
   drop-down must list models from whichever Ollama host is configured. **[my call]** The package is a single zip with a
   manifest; the app has a Student mode and an Instructor mode.
2. **Scoring.** The **official rubric score is always entered or confirmed by the instructor by hand.** The
   judge model produces a **separate, advisory score** on the same rubric. The instructor view shows both side by
   side and records agreement per criterion, so the instructor can evaluate how well judge-model grading works.
   The judge score never replaces or auto-fills the official score. **[my call]** Simulation state checks
   (for example "host isolated") are shown to the instructor as evidence, not as a score.
3. **Audience difficulty.** High school and college students get the **same simulators, with no simplified
   tools.** The audience preset changes only hint behavior: lower thresholds so the ladder escalates sooner,
   and more elaborate hint wording for high school. This replaces the open question about per-audience tools.
4. **Guided practice.** Students get a guided walk-through for each hands-on tool before the graded lab, so
   they learn what should be done first. Details are in section 7a.

## 11c. Calls made while building step 2 (all **[my call]**)

- **Review file, not log events.** The judge's output is saved as a separate review file beside the turn-in file.
  It is not appended to the session log as `judge_review` events, because that would change the file whose hash
  the student turned in. The `judge_score`, `bloom` and `dok` fields in the session log stay empty.
- **Instructor switch.** Until step 3 builds the instructor mode, instructor pages appear only when
  `LAB_INSTRUCTOR_MODE=1` is set. It keeps the answer-key-reading judge page off student copies. It is not a lock.
- **Cloud judge needs a confirmation** on the page, and is never the default when a local model exists.
- **Unreached work is "no score"**, not zero. An unusable judge reply is "no score", never a guess.

## 12. Left to the builder

UI layout, query-language grammar for each simulated tool, world-state schema details, storage format for
rubrics, and prompt wording for the tutor and judge, subject to the rules above.
