# Instructor Review (Plan 3a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An instructor can open a student's turn-in file, see what was posed and everything the student did and asked, enter the official rubric score by hand, and see across a cohort how closely each judge model agrees with those official scores.

**Architecture:** Three small read-only modules over files already produced (turn-in zips, review files) plus one new file type, the **grade file**, which holds the instructor's official scores with a full history of changes. A new instructor-only page shows a cohort tab and a student tab. Judge scores are never copied into a grade file and are hidden on the student tab until the instructor's own score is saved.

**Tech Stack:** Python 3.11, Streamlit, pandas, pytest. No new dependencies. No model calls.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 8, 11b item 2, 11c).

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1, 1b, 2 | Lab, tutor, practice, judge, Bloom/DOK, replay | built, on `main` |
| 3a (this) | Official scores, judge agreement, student view, cohort view | this document |
| 3b | Content package, authoring of track, rubric, knowledge base and presets, "practice required" switch | not written |
| 4–6 | More Cyber tools; IT track; high school hardening | not written |

## Global Constraints

- The official score is entered by a person. No code path writes a judge score into a grade file, pre-selects it in a score input, or computes an official score.
- A grade file is never written over without keeping what was there: every save appends to its `history`.
- An official score must be one of the scores the rubric defines for that criterion, or "not entered".
- Practice sessions are shown as done or not done and never get a score input.
- Turn-in zips and review files are never modified.
- A file that cannot be read (turn-in, review or grade) is skipped and reported; it never stops the page.
- The page is registered only when `core.app_mode.instructor_mode()` is true.
- Student-supplied text (student ID, answers, questions, commands) is shown as plain text or in a table, never as Markdown or HTML.
- Do not modify `app/core/lab/*`, `app/core/tutor/*`, `app/core/evaluation/judge.py`, `classify.py`, `audit.py`, `llm.py`.
- Branch: `feature/instructor-review`. Tests: `/c/Users/dabul/anaconda3/envs/cyber/python.exe -m pytest tests -q`; the suite starts at 269 passing.

## Review Focus

1. **A resubmitted file.** Scores entered for one version of a turn-in file are not silently applied to a different version (different hash): the grade is shown with a warning and the instructor is asked to confirm or re-enter. → Task 1, Task 4.
2. **Judge anchoring and leakage into the official score.** With "hide judge scores until I save mine" on, no judge score for an unscored criterion is on the page; the score inputs start at "not entered" whatever the judge said. → Task 4.
3. **Agreement on thin data.** No official scores, no reviews, a judge that gave "no score", one criterion scored out of four: no division by zero, "no score" is counted separately and not treated as 0. → Task 2.
4. **Several sessions per student.** A retake, a practice and a graded session, an unfinished session, and two copies of the same session each appear correctly and once. → Task 2.
5. **Bad files in the folders.** A damaged zip, a review that is not JSON, a grade file with a score the rubric does not define. → Tasks 1, 2.

---

### Task 1: Grade file

**Files:** Create `app/core/evaluation/grading.py`, `tests/evaluation/test_grading.py`.

**Produces:**
- `GRADE_VERSION = 1`
- `grade_path(grade_dir, student_id, session_id) -> Path` → `<safe student>_<session8>_grade.json` (same prefix rule as review files; reuse `review._session_prefix`)
- `load_grade(grade_dir, student_id, session_id) -> Optional[dict]` — `None` when missing or unreadable
- `record_scores(grade_dir, review_meta: dict, exercise, entries: Dict[str, dict], marker: str, now=datetime.now) -> Path` — `review_meta` needs `student_id, session_id, exercise_id, session_sha256`; each entry is `{"score": Optional[int], "note": str}`. Raises `ValueError` naming the criterion for an unknown criterion or a score the rubric does not define, and for a practice exercise. Only criteria whose score or note changed are appended to `history` as `{"ts", "marker", "criterion_id", "score", "note", "session_sha256"}`. Writes via a temporary file then replace.
- `current_scores(grade: Optional[dict]) -> Dict[str, dict]` — latest `{"score", "note", "ts", "marker", "session_sha256"}` per criterion
- `official_total(grade, exercise) -> Optional[dict]` — `{"points", "max_points", "percent"}` weighted by criterion `weight`, or `None` unless every criterion has a score
- `grade_matches(grade, session_sha256) -> bool` — false when any current score was entered against a different hash

- [ ] Failing tests: saving two criteria creates the file with two history entries and `current_scores` returns them; saving again with one changed score appends exactly one entry and keeps the old one; clearing a score (`None`) is recorded and `official_total` becomes `None`; a score of 7, a criterion `c_nope`, and a practice exercise each raise and write nothing; `official_total` with all four at 2 → `{"points": 8, "max_points": 12, "percent": 67}`; weights are respected (weight 2 on one criterion); `grade_matches` false after the hash changes; a grade file containing junk → `load_grade` is `None` and a new save starts a fresh file while keeping the junk as `<name>.unreadable`; marker text longer than 80 characters is cut.
- [ ] Run → FAIL. Implement. Run suite → pass. Commit `feat(review): grade file for official scores`.

### Task 2: Cohort and agreement

**Files:** Create `app/core/evaluation/cohort.py`, `app/core/evaluation/agreement.py`, `tests/evaluation/test_cohort.py`, `tests/evaluation/test_agreement.py`.

**Produces:**
- `cohort.SessionRow` dataclass: `file, student_id, session_id, exercise_id, exercise_title, mode, finished, verified, sha256, started, minutes: Optional[int], steps_done, steps_total, help_requests, reveals, reviews: List[dict]` (each loaded review, oldest first), `grade: Optional[dict]`, `duplicate_of: Optional[str]`
- `cohort.load_cohort(inbox_dir, review_dir, grade_dir, exercises) -> Tuple[List[SessionRow], List[str]]` — rows newest first, plus plain-language problems (`"<file>: not a turn-in file"`, `"<file>: exercise '<id>' is not installed"`, `"<file>: does not pass its integrity check"`). A second file with the same session hash is kept as a row with `duplicate_of` set to the first file's name and is left out of all statistics.
- `cohort.bloom_dok_totals(rows) -> Tuple[Dict[str,int], Dict[str,int]]` — from each session's latest review
- `cohort.grades_csv(rows, exercises) -> str` — one line per graded, non-duplicate session: student, exercise, file, finished, each criterion's official score (blank when not entered), total percent, and for each judge model the latest judge score per criterion
- `agreement.pairs(rows) -> List[dict]` — one per (session, criterion, review) where the official score exists: `{"judge_model", "criterion_id", "official", "judge": Optional[int], "max_score"}`; only reviews made against the session's current hash
- `agreement.summarise(pairs, by="judge_model") -> List[dict]` — per group: `n` (pairs with a judge score), `no_score`, `exact_percent`, `within_one_percent`, `mean_difference` (judge minus official, 2 decimals), all `None` when `n == 0`

- [ ] Failing tests (cohort): a folder with one graded and one practice session for `s-101`, a retake, an unfinished session, a duplicate copy, a damaged zip and a session for an uninstalled exercise → four statistical rows plus one duplicate row, and three problems; `help_requests`, `steps_done`, `minutes` correct for a known session; reviews attach to the right session and are ordered oldest first; a review file that is not JSON is ignored; the CSV has a header, one line per graded non-duplicate session, blank cells for unentered scores, and survives a student ID containing a comma or a leading `=` (prefixed with `'`).
- [ ] Failing tests (agreement): official 2 vs judge 2, 3, 0 and "no score" across four criteria → `n 3, no_score 1, exact 33, within_one 67, mean_difference -0.33`; no official scores → `[]` pairs; two judge models summarised separately; `by="criterion_id"` groups by criterion; a review made against an older hash is left out.
- [ ] Run → FAIL. Implement. Run suite → pass. Commit `feat(review): cohort loading and judge agreement`.

### Task 3: Session transcript

**Files:** Create `app/core/evaluation/transcript.py`, `tests/evaluation/test_transcript.py`.

**Produces:** `transcript.build(events, exercise, review: Optional[dict] = None) -> List[dict]` — one item per step in exercise order: `step_id, phase, prompt, objective, criterion_id, reached, seconds, expected_answer, attempts` (answer, accepted, message), `commands` (tool, command, error, total), `tutor` (question, reply, level_name, source, bloom, dok — tags joined from the review by `seq`), `state_evidence`. Uses `evidence.step_evidence` for the counts and reads the raw events for the conversation text.

- [ ] Failing tests: a played graded session gives six steps in order with the wrong then right attempt on `s1_orient` including the message shown; the tutor exchange on `s2_detect` carries question, reply and level name; tags appear when a review is passed and are `None` without one; an abandoned session marks later steps `reached False`; malformed events are skipped.
- [ ] Run → FAIL. Implement. Run suite → pass. Commit `feat(review): per-step session transcript`.

### Task 4: Instructor Review page

**Files:** Create `app/instructor_review_page.py`, `tests/test_instructor_review_page_smoke.py`. Modify `app/main.py` (navigation, instructor mode only, after Judge Review), `README.md`, the spec's status line.

**Produces:** `instructor_review_page(project_root, inbox_dir=None, review_dir=None, grade_dir=None)`; grades default to `project_root/"grades"` (add `grades/` to `.gitignore`).

**Cohort tab:** problems as `st.warning`; a table of sessions (student, exercise, practice or graded, finished, minutes, hints, reveals, official total or "not scored yet", number of judge reviews, duplicate note); a practice completion table (student → done / not done per practice exercise); the agreement table per judge model and per criterion with the caption `"Agreement compares the judge's advisory score with your official score, for criteria you have scored. Small numbers of sessions say little."`; Bloom and DOK bar charts over the cohort; a download button for the grades CSV.

**Student tab:** a selectbox of turn-in files (label `student · exercise · date`); integrity and unfinished notes; for a graded session, a checkbox `"Hide judge scores until I have saved my own"` (default on) and a form with, per criterion, the description, the rubric levels, `st.selectbox` of `["not entered"] + level scores` whose starting value is the saved official score or "not entered" and never the judge's, a note field, then a "Marker" text field and `"Save official scores"`. If the grade was entered against a different version of the file: `st.warning("These scores were entered for an earlier version of this file. Check them and save again.")`. After the form, the judge's scores per review (model, time, score, reason) — for each criterion shown only when the checkbox is off or that criterion has a saved official score. Then the transcript: one expander per step with what was posed, the expected answer, attempts, commands, the tutor conversation with level, source, Bloom and DOK, and the containment checks. Student text is rendered with `st.text` or in a dataframe.

- [ ] Failing tests (AppTest, folders pre-filled with the `play` helper and a review written by `write_review`): the page loads and the cohort table lists the session; with hiding on and no official score, the judge's rationale text is not on the page, and every score selectbox reads "not entered"; choosing scores and saving writes a grade file whose history has those scores and the marker, with no judge score in it; after saving, the judge scores for the scored criteria are visible and the cohort tab shows agreement numbers; a practice session shows no score inputs; replacing the turn-in file with a different session for the same id shows the earlier-version warning; a student ID with Markdown in it is not rendered as formatting; an empty inbox shows a plain hint and no error.
- [ ] Run → FAIL. Implement page, navigation, `.gitignore`, README section "Instructor review".
- [ ] Run suite → pass. Commit `feat(review): Instructor Review page`.
