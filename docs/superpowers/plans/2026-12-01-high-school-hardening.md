# Step 6: Hardening for High School Use — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Make a student copy of the lab safe to hand to a high school class: one privacy story that is true on every page a
student can reach, class settings a student cannot undo, and a content review an instructor signs before a package goes out.

**Architecture:** Three new class settings travel in the content package as the existing ones do. Small pure modules decide
which pages a copy shows, whether a student ID is acceptable, and what the privacy notice says; `main.py` and `lab_page.py`
only call them. Content review is a deterministic report (no model) over every text a student can be shown, with a sign-off
file keyed by a hash of that text, read by the Authoring page before a package is built.

**Tech stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 3, 4, 9, 11 step 6, 11a, 11b).

## Design

**Decided by the instructor (2026-12-01):** on a student copy the older pages (Scenario Lab, Crew Run, Guided Walkthrough,
RAG Control) are hidden unless the instructor turns them on in the class settings. The friction setting stays deferred.

**Approaches considered for the older pages:** (1) hide them unless turned on, chosen: one privacy story to explain and
test; (2) keep them and bring each under the same rules: more work, and a second, unsessioned log of student text remains.

**Calls made in this plan (all [my call]):**
- The Instructor Dashboard shows on instructor copies only. It displays what students typed.
- On a student copy the older pages, when turned on, do not write to `logs/interactions.jsonl`.
- A student ID with `@` or a space is refused. One with no digit needs a tick: "This is the ID my instructor gave me. It
  is not my name." The check is a nudge, not proof.
- The privacy notice is longer and specific: what is saved, in which folder, who sees it, and which machine the tutor's
  model runs on. A class setting can require a tick before the first session starts.
- The instructor can name the model students use. When it is installed, a student copy uses it and offers no choice.
- A "High school" button on the Authoring page sets: class level high school, cloud models off, practice required,
  privacy tick required, older pages hidden. It changes nothing else and says what it changed.
- Content review flags words and patterns from an editable list and reports a reading level. It does not judge. A package
  for a high school class cannot be built until every exercise in it has a sign-off that matches its current text.
- Sign-offs stay on the instructor's computer. They are not put in the package.
- Not in scope: deleting a student's files from the app, accounts, encryption of session files, the `.docx` manuals.

## Global Constraints

- Local-first. Nothing new leaves the device. No new dependency.
- No required accounts. A student types an ID the instructor gave them.
- Same simulators for high school and college. The audience preset changes only hint behavior.
- Nothing from the answer key reaches the student page or the tutor prompt.
- A settings file or package made before this step loads and behaves as it did, except that a student copy no longer shows
  the older pages or the Instructor Dashboard.
- A damaged settings file gives the cautious choice for every new setting, as it does for cloud models.
- Existing exercises, session files, packages and tests keep working unchanged.

## Review Focus

1. A settings file or a package with none of the new fields, with one of them of the wrong type, or damaged: loads with the
   defaults, names the wrong field, or falls back to the cautious choices. It never raises on a student copy.
2. What a student types as an ID: an email address, a first and last name, a name in another script, 300 characters, only
   punctuation, spaces at the ends. None starts a session under an ID that is plainly a name or an address; none raises.
3. A student copy asked for a hidden page by its address (`/crew`, `/instructor`). The page is not there.
4. Content review of an exercise or world that is damaged, very large or deeply nested, or whose text holds control
   characters. The report never raises, and a sign-off stops matching when any text a student can see changes, in the
   exercise or in its world.
5. The instructor names a model that a student's computer does not have. The student is told and can choose another
   allowed model; the lab still starts.

---

### Task 1: Class settings for a student copy

**Files:** modify `app/core/package/settings.py`; test `tests/package/test_settings_hs.py`.

**Produces:**
- `LabSettings.show_expert_pages: bool = False`, `student_model: str = ""` (at most 80 characters), `require_privacy_ack: bool = False`.
- `to_dict` / `from_dict` carry them; a missing field takes its default; a wrong type raises `ValueError` naming the field.
- `load_settings` on a damaged file returns `allow_cloud_models=False, show_expert_pages=False, require_privacy_ack=True`.
- `high_school_preset(settings) -> Tuple[LabSettings, List[str]]`: the settings with `audience="high_school"`,
  `allow_cloud_models=False`, `require_practice=True`, `require_privacy_ack=True`, `show_expert_pages=False`, and one plain
  line for each value it changed. Track, title, ladders, exercise list and `student_model` are untouched.

### Task 2: Student ID check and privacy notice

**Files:** create `app/core/lab/student_id.py`, `app/core/lab/privacy.py`; modify `app/lab_page.py`;
tests `tests/lab/test_student_id.py`, `tests/lab/test_privacy.py`, `tests/test_lab_privacy_smoke.py`.

**Produces:**
- `student_id.id_problem(raw) -> Optional[str]`: a plain sentence when the ID is empty, holds `@`, holds a space between
  characters, or is longer than 40 characters; otherwise `None`.
- `student_id.may_be_a_name(raw) -> bool`: true when the ID has no digit.
- `privacy.model_place(ollama_url, model) -> str`: `"this computer"` for localhost and loopback addresses, otherwise the
  host name; a cloud model adds that questions leave the device.
- `privacy.privacy_notice(log_dir, ollama_url, model) -> List[str]`: what is saved (the ID, every command, every answer,
  every question to the tutor and its reply, and the times), the folder it is saved in, that the student turns the file in
  and the instructor reads it, where the model runs, and that the lab has no accounts and sends nothing else anywhere.
  The first line is the existing `PRIVACY_NOTE` sentence.
- Lab page: shows the notice; refuses an ID with a problem; shows the "not my name" tick when `may_be_a_name`, and the
  "I have read what is saved" tick when `settings.require_privacy_ack`, and will not start without them.

### Task 3: Pages and sidebar on a student copy

**Files:** modify `app/core/app_mode.py`, `app/main.py`; tests `tests/test_app_mode.py`, additions to `tests/test_main_smoke.py`.

**Produces:**
- `app_mode.page_names(instructor: bool, settings: LabSettings) -> List[str]`: instructor copy: every page as today. Student
  copy: `Home`, `Hands-On Lab`, and the four older pages only when `settings.show_expert_pages`. Never `Instructor Dashboard`,
  `Judge Review`, `Instructor Review` or `Authoring` on a student copy.
- `app_mode.student_model_choice(models, settings) -> Tuple[Optional[str], Optional[str]]`: the fixed model and no notice
  when `student_model` is installed and allowed; otherwise `None` and, when a model was named, a notice saying it is not
  installed here.
- `main.py`: builds its navigation from `page_names`; on a student copy shows the fixed model as text instead of a
  selector, shows the RAG and run-mode controls only when the older pages are shown, and writes nothing to
  `logs/interactions.jsonl`.

### Task 4: Content review

**Files:** create `app/core/package/content_review.py`, `data/content_review_terms.json`; modify `app/authoring_page.py`,
`.gitignore` (`data/content_review.json`); tests `tests/package/test_content_review.py`, additions to
`tests/test_authoring_page_smoke.py`.

**Produces:**
- `student_texts(exercise_path, world_dir) -> List[Tuple[str, str]]`: (where, text) for the title, the briefing, each
  step's objective, prompt, teach and example command, each practice step's feedback and model answer, and every string in
  the world file with its place. Never raises: a file that cannot be read gives one entry saying so.
- `content_hash(texts) -> str`.
- `load_terms(data_dir) -> Dict[str, List[str]]`: categories of words and phrases; the shipped file when the instructor's
  cannot be read.
- `review(texts, terms) -> Report` with `flags` (`category`, `found`, `where`, `excerpt` of at most 160 characters; at most
  500), `reading_grade` (Flesch-Kincaid over the title, briefing, prompts and teaching text) and `word_count`. Whole-word
  matching, any letter case. Built-in pattern categories: `email address` and `web address` outside the reserved example
  domains, and `phone number`.
- `sign_off(data_dir, exercise_id, text_hash, reviewer, note, today)`, `review_status(data_dir, exercise_id, text_hash) ->
  "reviewed" | "changed since review" | "not reviewed"`, `unreviewed(data_dir, exercises, project_root) -> List[str]`.
- Authoring page: a "Content review" tab (choose an exercise; flags table; reading grade; every student-visible text in an
  expander; reviewer initials, note, "Mark as reviewed"); the Package tab lists each chosen exercise's status, warns when
  any is not reviewed, and refuses to build when the class level is high school.
- Settings tab: the three new settings and the "High school" button from Task 1.

### Task 5: Review the shipped content

Run the report over every shipped exercise. Fix what is a real fault (an address or name that looks real, wording unfit
for a fourteen-year-old). Record in the ledger what was flagged and left, and why. Test `tests/package/test_shipped_content_review.py`:
every shipped exercise produces a report; none has an `email address`, `web address` or `phone number` flag; none has a flag
in the `profanity` category. Sign-offs are not shipped: the instructor signs.

### Task 6: Docs

README (a section "Using the lab with a high school class": the button, what a student copy shows, what is saved, the
content review and its limits), spec status line (step 6 built; friction still deferred), `COVERAGE_CHECKLIST.md` if a row changes.
