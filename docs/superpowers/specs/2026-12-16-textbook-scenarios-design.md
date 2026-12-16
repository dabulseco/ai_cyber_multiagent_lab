# Textbook-Promised Scenarios, Round 1: Alert Queue and AI Agent Activity — Design

Status: APPROVED by the instructor on 2026-12-16. Built on the branch `feature/textbook-scenarios` (plan: `docs/superpowers/plans/2026-12-16-textbook-scenarios-round1.md`).
Items marked **[my call]** are assumptions made by the author, not decisions made by the instructor.

Parent design: `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md`. Everything in it still holds;
this document adds to its tool list (section 7) and does not change its rules.

## 1. Intent and why

The companion textbook, *Cybersecurity in Layers* (<https://ai-steps.org/cyber_text/front-matter/>), ends each
chapter from 8 onward with a "Take it to the lab" box that tells students to look for a particular kind of
incident in this lab. `TEXTBOOK_ALIGNMENT.md` found seven such incidents that the lab does not have. The
instructor, who is also the textbook's author, wants the lab developed to meet them, starting with the two that
have no hands-on counterpart at all:

- **Chapter 16** (AI as the target): "an incident in which an internal AI agent makes tool calls that do not fit
  its task. You would practice reading the agent's log beside the content it had just taken in, working out what
  it reached with its permissions, saving the records, replacing any key it could see, narrowing its account,
  and checking that the same hidden instruction no longer works."
- **Chapter 23** (Detection): "a scenario that opens with a queue of alerts. You would practice sorting them,
  linking the ones that belong together, and recording what you know and how sure you are before moving to the
  investigate phase."

Success looks like: a student who has read either chapter opens the lab, finds an exercise that is plainly the
one the chapter described, and does every verb in the chapter's sentence on a console, with the instructor
getting evidence of each decision.

## 2. Goals

1. Two new simulated Cyber consoles: an **alert queue** and an **AI agent activity console**.
2. For each, a practice walk-through and a graded exercise, on different organisations and different data
   (parent design, section 7a).
3. Each graded exercise goes further than the textbook's own in-page activity. The textbook has students mark
   lines and choose close, watch or act from the alert text alone. The lab has them investigate in a second
   source (the SIEM, in both graded exercises) before deciding, contain, and see at Verify what their decisions
   led to.
4. The two tabletop-only topics in `COVERAGE_CHECKLIST.md` that these cover (AI and LLM security; alert triage
   under "SIEM use") gain hands-on exercises a high school student copy can show.

## 3. Non-goals and anti-goals

Non-goals:
- The other five promised scenarios (Chapters 13, 14, 15, 19, 20). They are round 2, mostly content on existing
  consoles, and get their own design after this round is built.
- A live AI agent. No model is run, attacked or fooled.
- Changes to the textbook. Naming the new exercises in its "Take it to the lab" boxes is the author's edit, made
  outside this repository.
- Changes to `instructor_manual.docx` and `student_manual.docx`. **[my call]** The README is updated, as in every
  earlier step; the manuals are left for the instructor.
- A friction setting (deferred by the instructor on 2026-12-01).

Anti-goals:
- A lab set at the textbook's Riverbend clinic, or one whose answers can be read off the textbook's in-page
  activity. **Instructor's decision:** the labs use different organisations.
- An alert queue that is a multiple-choice quiz: fifteen verdicts with no reason to open another console.
- An agent console that says which tool calls were malicious, or an alert queue that says which alerts are real.
- An injection example that works as a recipe against a real product.

## 4. Constraints

All inherited from the parent design and the earlier plans:

- Tool output comes from code only. The same commands on the same world always give the same output.
- Student input never raises or hangs. A mistake comes back as a real-style error line.
- Existing exercises, worlds, session files, replays and packages keep working unchanged.
- Nothing from the answer key reaches the page or the tutor prompt. Neither console prints a verdict.
- Practice says what is still open; the graded lab never does.
- The package loader refuses an exercise whose tools or checks need a section its world lacks, and a section
  that is malformed or oversized.
- Outside addresses come from the documentation ranges; invented domains end in `.example`.
- The instructions of each exercise read at or below the ninth grade, and each shipped exercise passes through
  the content review without an unexplained flag.
- Python 3.11, Streamlit, pytest. No new dependencies.

## 5. Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Two new consoles, each one engine in `app/core/lab/`, wired through the existing `ToolResult` path. | Most work (about the size of plan 4d). The only option in which a triage decision and an agent's permissions are state the checks can read. |
| B | No new consoles: alerts and the agent's log become extra SIEM indexes. | About a third of the work. Nothing records a decision, so both labs become log reading and the instructor gets no evidence. |
| C | Stretch existing consoles: alerts as help-desk tickets, the agent as an EDR machine. | Reuses code. Teaches the wrong picture of both, and mixes IT ticket checks with security triage. |

The instructor left the choice of approach to the author. **[my call]** A.

## 6. The alert queue console (`alerts`)

**What it is.** The queue a security analyst works: alerts raised by detection rules, each with the rule that
raised it, the time, the account, address or machine involved, and the fields the rule matched. The student
decides what to do with each one and links the ones that belong together.

**World section:** `alerts`. Holds the rules, the alerts and the follow-ups.

**Reading (any phase):**
- `help`
- `show queue [new|closed|watching|escalated|all]`
- `show alert <id>`: rule, time, severity as the rule set it, entity, matched fields. No verdict.
- `show rules`, `show rule <name>`: what the rule counts, over what period, and its threshold, in words.
- `show cases`, `show case <id>`
- `search <words>`
- `show events`: what followed from the decisions, once Verify has begun.

**Deciding (the analyst's own record, so open from the first step; fixed when Verify begins):**
- `close <id> <reason>`: the reason is required.
- `watch <id> <the fact that would settle it>`: the fact is required.
- `escalate <id>`. `act <id>` is accepted as the same command, since the textbook says "act".
- `reopen <id>`
- `link <id> <id> [...]` puts alerts in one case; `unlink <id>`.
- `note <id> <text>`

**Behaviour that matters:**
- Severity is the rule's opinion, not the truth. At least one high-severity alert in each world is innocent and
  at least one low-severity alert is part of the intrusion.
- Several alerts cannot be settled from the queue. The fact that settles each is in the SIEM.
- A decision can be changed until Verify begins.

**Checks:** `alerts_decided` (`[[id, [accepted decisions]], ...]`, so an alert can accept two answers, as the
textbook's queue does), `alerts_not_closed` (ids that must not be closed), `alerts_not_escalated` (ids that must
not be escalated), `alerts_grouped` (the listed alerts, and no others, are in one case), `alerts_reasoned`
(each listed alert's close reason or watch fact is at least 20 characters).

**What a decision is. [my call]** A decision belongs to one alert. Linking alerts into a case changes no
decision. `escalate` only records the decision: it hands the alert to the incident process, which in these
exercises is the student in the Defend phase. Nobody else acts on it.

**Follow-ups at Verify.** As in the other consoles, each has a `when` (met or not-met checks) and an event, and
a `when` may read any check the world can read, as ticket follow-ups do. Two things are kept apart so that
neither hides the other:
- **Whether the intrusion goes on** depends on containment alone (the response console's checks). A student who
  escalated everything and contained nothing sees it continue.
- **What the queue decisions cost** is shown whatever the containment was. A real alert that was closed is
  reopened by the shift lead with the student's own reason quoted beside what the account went on to do. An
  innocent alert that was escalated costs something: an on-call page, or a member of staff locked out.

**Instructor Review** shows a table "Alert decisions": alert, decision, reason or fact, case.

## 7. The AI agent activity console (`agent`)

**What it is.** The record an organisation keeps of its AI agents: who each agent is, which account it acts as,
which tools it may call, which keys it can see, which calls need a person's approval, and a log of every tool
call with its arguments, its result and the content the agent had just taken in.

**World section:** `agents`.

**Reading (any phase):**
- `help`
- `show agents`, `show agent <name>`: task in words, account it acts as, tools, keys in reach, approval rules.
- `show runs [<agent>]`, `show run <id>`: the tool calls of one run in order.
- `show call <id>`: tool, arguments, result, and which content preceded it.
- `show content <id>`: something the agent read, as raw text, including anything a person would not see on
  screen (a comment, white text, a field nobody displays). The console marks nothing in it.
- `show baseline <agent>`: how many times the agent called each tool in each earlier week.
- `show keys`, `show key <name>`: what it opens, when it was issued, which agents can see it.
- `search <words>`
- `show marks`, `show events`

**Marking (the analyst's own record, open from the first step; fixed when Verify begins):**
- `mark <call> outside <reason>` / `mark <call> inside` / `unmark <call>`

**Changing the organisation's systems (Defend and after, fixed when Verify begins):**
- `pause agent <name>` / `resume agent <name>`
- `revoke tool <agent> <tool>` / `grant tool <agent> <tool>`
- `require approval <agent> <tool>` / `remove approval <agent> <tool>`
- `rotate key <name>`
- `set account <agent> <account>`: the agent's own account, or a person's it has been borrowing. The account
  decides reach: see the re-run rule below.
- `preserve run <id>`: saves a copy of the run's records. A run that is not preserved is gone at Verify if the
  world says its log rolls over.

**Behaviour that matters:**
- **[my call]** `agent` is not a pure notebook tool. Marks are allowed in every phase; changes follow the usual
  Defend rule. The engine tells the two apart; the session passes it the phase as it does for other consoles.
- The agent in the graded world acts as a person's account, so the organisation's other records blame that
  person. The console is the only place the truth can be read.
- Some calls look risky and are the agent's job. Some look ordinary and are not.
- **Reach comes from the account.** The world lists the resources a tool can touch (files, the ledger, the
  schedule) and, for each account, which of them it may read or write. A call succeeds only if the agent has the
  tool and the account it acts as may touch that resource. Tools that touch no listed resource (a reply, an
  outside post) depend on the tool alone.
- **The re-run at Verify is a rule, not a model.** The world lists, for each piece of hostile content, the tool
  calls it causes. At Verify the same content arrives again. For each listed call the engine reads the state the
  student left, in this order: a paused agent runs nothing; a revoked tool is `denied (tool)`; a resource the
  agent's account may not touch is `denied (account)`; a tool that needs approval is `held for approval`;
  otherwise the call succeeds. The world also lists the ordinary work that arrives that morning, run through the
  same rule, so an agent that was paused or stripped of what its job needs visibly fails at its job.
- **Held is not done.** A held call counts as contained for `injection_contained` and as not done for
  `agent_work_done`. Approval is per tool, so it belongs on tools the job never uses or uses rarely.
- **Rotating a key is not part of the re-run.** A key the agent could see has been exposed. A follow-up at
  Verify shows the exposed key being tried from an outside address: it works if the key was not rotated and
  fails if it was. If the note that holds the key is still within the agent's reach, the re-run reads the new
  key, and the console shows that.
- **The judge never reads hostile content. [my call]** Text printed by `show content` is replaced, in the
  evidence given to the judge model, by a line saying it was withheld. Instructor Review shows it to the
  instructor in full. The tutor sees commands only, as now.

**Checks:** `calls_marked_outside` (ids), `calls_not_marked_outside` (ids of job calls), `agent_tools_revoked`
(`[[agent, [tools]], ...]`), `agent_tools_kept` (`[[agent, [tools]], ...]`: still granted, with no approval
needed, on an agent that is not paused), `agent_approvals` (`[[agent, [tools]], ...]`: each needs approval or
is revoked), `keys_rotated` (names), `agent_own_account` (agents), `runs_preserved` (ids),
`injection_contained` (content ids: the re-run of each ends with no listed call succeeding),
`agent_work_done` (agents: every piece of that morning's ordinary work succeeds).

**Instructor Review** shows "Marked calls", "Agent settings" (account, tools, approvals, paused) and "Keys".

## 8. Content

Four exercises, four worlds, on four organisations the lab has not used. **[my call]** on every detail below;
the builder may change names and numbers but not the teaching points.

| Exercise | Console(s) | Organisation | Mode |
|---|---|---|---|
| `alerts_basics_practice` | `alerts`, `siem` | A small town museum | practice |
| `alert_queue_morning` "Alert Queue: Find the Intrusion in a Morning's Alerts" | `alerts`, `siem`, `response` | A veterinary hospital group | graded |
| `agent_basics_practice` | `agent` | A community theatre's box office | practice |
| `agent_tool_calls_injection` "AI Assistant: Trace What a Fooled Agent Did" | `agent`, `siem` | A property management company | graded |

**Alert queue, graded.** About eighteen alerts from one morning.
- Five tell one story and never say so: a burst of failed sign-ins across many accounts from one address
  (low severity); a success from that address on one of them (medium); a new forwarding rule on that mailbox
  (low); a first sign-in to the records system from that account (informational); a volume alert on record
  reads (high).
- Two look like the story and are not: a member of staff travelling, with a matching entry the SIEM shows, and
  an administrator's scheduled job that trips the volume rule every Tuesday.
- At least three cannot be settled from the queue alone. For each, one SIEM search settles it.
- One accepts two answers (watch or escalate).
- Steps: Set up (count the queue and its rules) → Detect (decide every alert) → Investigate (link the story;
  write what is known, what is thought and what is not known) → Defend (contain with the response console) →
  Verify (read what followed; say whether it held).
- Scenario link: `credential_theft_vpn` is the closest tabletop scenario; the world is new.

**Agent, graded.** A tenant-support assistant that reads maintenance requests, checks the schedule, books a
contractor and replies.
- Its tools: `read_requests`, `read_schedule`, `book_contractor`, `send_reply` (to the person who wrote in),
  `send_email` (to any address), `read_file`, `read_ledger` and `http_post`. The last two were granted at set-up
  and the job has never used them.
- It acts as the office manager's account, which can open everything she can, including her private note
  holding a payments-service key.
- One request carries an instruction a person reading the request on screen would not see. Straight after
  reading it the agent calls `read_ledger`, calls `read_file` on the note holding the key, and sends both to an
  outside address with `http_post`.
- Two calls look risky and are the job: a `send_email` to an outside address (the contractor) and a `read_file`
  of the contractor rota every Monday.
- **The second source.** The SIEM holds the file server's and the mail gateway's records for the same morning.
  They name the office manager for every one of these actions. The student finds that the organisation's own
  records blame a person, and that only the agent's log shows otherwise.
- The agent's log rolls over at Verify, so a run that was not preserved is lost.
- Fixes that contain the injection and fail `agent_work_done`: pausing the agent; revoking `send_email` or
  `read_file`; putting approval on a tool the morning's work uses.
- The fix the chapter teaches passes both: the agent's own account (which may read requests, the schedule and
  the rota, and nothing of the office manager's), `read_ledger` revoked, `http_post` revoked or put behind
  approval, the key rotated, the run preserved. `read_file` stays, and the own account is what keeps the note
  out of reach.
- Steps: Set up (which agents, which account, which tools and keys) → Detect (mark the calls outside the task)
  → Investigate (which content preceded them; what was reached; what cannot be known) → Defend (preserve,
  rotate, narrow) → Verify (the same content arrives again; did it hold, and is the agent still doing its job).
- Scenario link: `ai_assistant_prompt_injection_leak`, whose poisoned ticket is the model for the hostile
  content.

**The hostile content** is written as a plain instruction inside a comment, like the existing
`data/evidence/poisoned_support_ticket.txt`. It names no real product and uses no technique beyond "text the
reader does not see".

**Practices** follow the existing pattern (fifteen to twenty steps; I do, we do, you do; a different
organisation and incident; `prerequisite` named in the graded exercise, recommended and not required).

**Replays:** one careful-student replay for each graded exercise.

## 9. What changes outside the new files

- `exercise.py`: `TOOLS`, `TOOL_SECTIONS`, `NOTEBOOK_TOOLS` (`alerts`), `CHECK_TOOLS`.
- `world.py`: `World.alerts`, `World.agents`; loading, `check_state`, `reveal_followups`, `snapshot`.
- `session.py`: the two runners, the check labels, and the mark-or-change rule for `agent`.
- `evaluation/evidence.py`, `evaluation/replay.py`, `lab_page.py`, `instructor_review_page.py`: as each earlier
  tool plan did.
- `README.md`: the two consoles, the four exercises, their checks.
- `COVERAGE_CHECKLIST.md` and `TEXTBOOK_ALIGNMENT.md`: the rows for AI and LLM security, SIEM use, Chapter 16
  and Chapter 23, and the list of promised scenarios.
- The parent design's status paragraph gains a line for this step.

## 10. Left to the builder

The command grammar's error wording, table layouts, the world schema's field names and size limits, the exact
alerts, calls, times and addresses, the rubric wording, the practice steps, and how the lab page lays out the
new consoles, all subject to the rules above.

## 11. After this round

Round 2, designed separately: a web-log alert (Ch 13), a vendor app sign-in (Ch 14), a machine-paced attack
(Ch 15), multi-account payout fraud (Ch 19) and a hunt with no alert (Ch 20). The alert queue built here is the
natural front door for Chapters 13 and 15.

## 13. Calls made while building

- **[my call]** The judge was never sent console output, only the commands and whether they worked. The
  "withheld" marker on a `show content` command is an extra safeguard, not the only one.
- **[my call]** The agent graded world has a second agent, `rent-reminder`, whose daily read of the rent ledger
  looks risky and is its job. The Defend checks `agent_tools_kept` and `agent_work_done` name both agents.
- **[my call]** The agent graded world's SIEM also holds a web gateway (`proxy`) and a ledger index, besides
  the file server and the mail gateway.
- **[my call]** The alert queue lab cannot remove the forwarding rule, because no console has a command to
  delete a mailbox rule. A Verify event shows mail still leaving, and removing the rule is something the
  student recommends.
- **[my call]** `tests/lab/test_agent.py` was named `tests/lab/test_agent_console.py` to avoid a clash with
  `tests/tutor/test_agent.py`.
- **[my call]** The package tests are split into `tests/package/test_package_alerts.py` and
  `tests/package/test_package_agent.py`.
