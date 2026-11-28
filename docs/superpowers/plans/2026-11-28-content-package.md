# Content Package and Authoring (Plan 3b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An instructor sets up a class on their own laptop (track, class level, hint timing, cloud permission, practice requirement, rubrics, tutor knowledge base), exports it as one package file, and each student loads that file so their lab matches the instructor's setup. Every session records which package it ran under.

**Architecture:** A `core/package/` package with four small modules: class settings (one JSON file), rubric editing (validated rewrite of an exercise file), package build, and package read and install. The package is a zip with a manifest of file hashes. Loading a package validates everything before anything is copied. The Hands-On Lab page reads the class settings; an instructor-only Authoring page writes them.

**Tech Stack:** Python 3.11, Streamlit, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-26-hands-on-tutor-lab-design.md` (sections 9, 11a, 11b items 1 and 3, 7a "Prerequisite").

## Where this sits

| Plan | Covers | Status |
|---|---|---|
| 1, 1b, 2, 3a | Lab, tutor, practice, judge, instructor review | built, on `main` |
| 3b (this) | Class settings, rubric editing, tutor knowledge base folder, content package, student loading | this document |
| 4–6 | More Cyber tools; IT track; high school hardening | not written |

Out of scope: a friction setting (no simulator has a friction control yet; it comes with Plans 4 and 5), authoring of steps, answer keys or worlds through the screen (they are edited as files), signing of packages, hiding the answer key from a student's disk.

## Global Constraints

- With no settings file the lab behaves exactly as it does now.
- The audience setting changes hint timing and hint wording only. Simulators, exercises and answer checks are the same for every audience.
- A package is checked completely before any file is copied. A package that fails any check installs nothing.
- No entry in a package can be written outside `data/exercises`, `data/worlds`, `kb_instructor` or `data/lab_settings.json`.
- An exercise file is replaced only by a version that loads with `load_exercise`. The file it replaces is kept in a history folder.
- A rubric edit never touches steps, prompts or the answer key.
- The package's hash is recorded in every session's `session_start` event.
- Cloud models: when the class settings forbid them, a session cannot start on a cloud model.
- The Authoring page is registered only when `instructor_mode()` is true.
- Do not modify `app/core/tutor/*`, `app/core/lab/siem.py`, `app/core/lab/world.py`, `app/core/evaluation/*`. `app/core/lab/session.py` changes only in `LabSession.start` (two new optional arguments).
- Branch: `feature/content-package`. Tests: `/c/Users/dabul/anaconda3/envs/cyber/python.exe -m pytest tests -q`; the suite starts at 336 passing.

## Review Focus

1. **A hostile or broken package.** Path traversal names, an absolute path, a file not listed in the manifest, a hash that does not match, an oversized entry, an exercise that does not load, a world that is missing, a settings file with bad values: refused with a plain message and nothing installed. → Task 3.
2. **Loading a second package.** Exercises from the first package that are not in the second are no longer offered; replaced files are kept; the knowledge base folder holds only the new package's documents. → Task 3.
3. **Settings that would break a session.** Ladder thresholds that go down, negative or non-numeric values, an unknown track or audience, a damaged file: refused on save; on load the lab falls back to defaults and says so. → Task 1.
4. **A rubric edit that orphans a step or a score.** Deleting a criterion a step still points to, duplicate criterion ids, a criterion with fewer than two levels, duplicate level scores, an empty descriptor. → Task 2.
5. **Audience must not change the simulator.** Same exercise, same world, same accepted answers under both audiences; only the ladder differs. → Task 1.

---

### Task 1: Class settings and their effect on the lab

**Files:** Create `app/core/package/__init__.py`, `app/core/package/settings.py`, `tests/package/test_settings.py`, `tests/test_lab_settings_smoke.py`. Modify `app/core/lab/session.py` (`LabSession.start` only), `app/lab_page.py`.

**Produces:**
- `settings.SETTINGS_FILE = "lab_settings.json"` (in `data/`), `TRACKS = ("both", "cyber", "it")`, `AUDIENCES = ("student_chooses", "college", "high_school")`
- `LabSettings` dataclass: `title: str = ""`, `track: str = "both"`, `audience: str = "student_chooses"`, `ladders: Dict[str, LadderConfig]` (defaults = `core.tutor.ladder.PRESETS`), `allow_cloud_models: bool = True`, `require_practice: bool = False`, `exercise_ids: Optional[List[str]] = None` (None = every installed exercise), `package_hash: Optional[str] = None`
- `to_dict(settings) -> dict`, `from_dict(data) -> LabSettings` (raises `ValueError` naming the field)
- `load_settings(data_dir) -> Tuple[LabSettings, Optional[str]]` — defaults and `None` when the file is missing; defaults and a plain warning when it is damaged or invalid
- `save_settings(data_dir, settings) -> Path` — validates through `from_dict(to_dict(...))`, writes via a temporary file
- `visible_exercises(exercises, settings) -> List[Exercise]` — filtered by `exercise_ids` and by track; a practice exercise that is the prerequisite of a visible exercise stays visible
- `LabSession.start(..., ladder: Optional[LadderConfig] = None, package_hash: Optional[str] = None)` — `ladder` overrides the preset lookup; `package_hash` is logged in `session_start`

Ladder rules: exactly five `(effort, seconds)` pairs of non-negative integers, each not lower than the one before in both numbers; `hint_style` is `concise` or `elaborate`.

Lab page: read settings from `project_root/data`; show the warning if any; offer only `visible_exercises`; when `audience` is not `student_chooses`, do not show the class-level selector and use the set audience; build the session with that audience's ladder from the settings and the package hash; refuse to start on a cloud model when `allow_cloud_models` is false (`"Your instructor has turned off models that run off this device. Choose a different model in the sidebar."`); when `require_practice` is true, treat every exercise that names a prerequisite as requiring it.

- [ ] Failing tests (`test_settings.py`): defaults round-trip; each bad value in Review Focus 3 raises naming its field; a missing file gives defaults and no warning; a damaged file gives defaults and a warning; `visible_exercises` for track `it` hides the two cyber exercises, for `exercise_ids=["credential_theft_vpn_siem"]` keeps that exercise and its practice prerequisite; `LabSession.start` with a custom ladder reaches level 1 sooner than the preset and logs `package_hash`; under `college` and `high_school` the same answers are accepted and the same query returns the same rows.
- [ ] Failing tests (`test_lab_settings_smoke.py`, AppTest on a temporary project root holding a copy of `data/exercises` and `data/worlds`): no settings file → class-level selector present; audience `high_school` → no selector and the started session logs `audience == "high_school"` and the package hash; cloud model with `allow_cloud_models` false → start refused with the message; `require_practice` true → the graded lab is refused until practice is done; a damaged settings file → a warning and a working start form.
- [ ] Run → FAIL. Implement. Run suite → pass. Commit `feat(package): class settings applied to the lab`.

### Task 2: Rubric editing

**Files:** Create `app/core/package/rubric_edit.py`, `tests/package/test_rubric_edit.py`.

**Produces:**
- `validate_rubric(rubric: dict, step_criteria: Dict[str, Optional[str]], exercise) -> List[str]` — plain-language problems, empty when valid. Rules: at least one criterion for a graded exercise; ids match `[a-z][a-z0-9_]{0,39}` and are unique; description not empty; weight a positive number; at least two levels; level scores unique whole numbers starting at 0 with no gaps; every descriptor not empty; `step_criteria` names exactly the exercise's steps; each value is `None` or a criterion id; every criterion is used by at least one step.
- `save_rubric(exercise_path, rubric, step_criteria, now=datetime.now) -> Path` — raises `ValueError` with the problems joined; otherwise copies the current file to `data/exercises/_history/<id>.<YYYYMMDD-HHMMSS>.json` (numbered if taken), rewrites only `rubric` and each step's `criterion_id`, checks the result with `load_exercise` on a temporary file, then replaces. Returns the history copy's path.

- [ ] Failing tests: the shipped graded rubric validates unchanged; each rule in Review Focus 4 produces a problem that names the criterion or step; saving a changed descriptor and weight rewrites the file, leaves `steps[*].prompt` and `answer_key` byte-for-byte equal in content, and keeps a history copy equal to the original; an invalid rubric raises and leaves the file untouched with no history copy; two saves in the same second keep two history copies; `list_exercises` still lists exactly the installed exercises (the history folder is not picked up).
- [ ] Run → FAIL. Implement. Run suite → pass. Commit `feat(package): validated rubric editing`.

### Task 3: Building, reading and installing a package

**Files:** Create `app/core/package/bundle.py`, `tests/package/test_bundle.py`.

**Produces:**
- `KB_DIR = "kb_instructor"`, `MAX_FILES = 500`, `MAX_FILE_BYTES = 20 * 1024 * 1024`, `MAX_TOTAL_BYTES = 100 * 1024 * 1024`
- `build_package(project_root, exercise_ids: List[str], settings: LabSettings, out_dir, title: str, now=datetime.now) -> Path` — adds each exercise's prerequisite; includes every file of each world folder and every file in `kb_instructor/`; writes `<safe title>_<YYYYMMDD-HHMM>.labpkg.zip` containing `manifest.json`, `settings.json`, `exercises/<id>.json`, `worlds/<world>/<file>`, `kb/<file>`. The settings inside carry `title`, `exercise_ids` (the chosen ones plus prerequisites) and no `package_hash`. Raises `ValueError` for an unknown exercise id, an empty selection, or a file name that would not pass the reader's name rule.
- Manifest: `{"format": 1, "title", "created", "exercise_ids", "files": {name: sha256}, "package_hash"}` where `package_hash` is the SHA-256 of the lines `name:sha256` sorted by name.
- `PackageInfo` dataclass: `title, created, package_hash, exercise_ids, kb_files, settings: LabSettings, files: Dict[str, bytes]`
- `read_package(path) -> PackageInfo` — raises `ValueError("<plain reason>")`. Checks, in order: is a zip; entry count and sizes within the limits (declared sizes are checked before reading and actual sizes after); `manifest.json` parses and `format == 1`; the set of entries equals the manifest's files plus `manifest.json`; every name matches `settings\.json | exercises/[A-Za-z0-9_-]+\.json | worlds/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+ | kb/[A-Za-z0-9_.-]+` and contains no `..`; every hash matches; `package_hash` matches; settings pass `from_dict`; each exercise loads, its id equals its file name, its world folder is in the package and loads with `World.load`, its prerequisite (if any) is in the package.
- `install_package(path, project_root, now=datetime.now) -> InstallResult(title, package_hash, exercise_ids, kb_files, replaced: List[str])` — `read_package` first; then copies exercises (keeping any different existing file in `data/exercises/_history/`), replaces each world folder, empties and refills `kb_instructor/`, and saves the settings with `package_hash` set. Files are written to a staging folder inside `data/` and moved into place.
- `installed_package(project_root) -> Optional[dict]` — `{"title", "package_hash", "exercise_ids"}` from the settings when a package is installed

- [ ] Failing tests: build then read round-trips title, exercises (graded plus its practice prerequisite), settings and knowledge-base files; the hash is the same for two builds of the same content at different times and changes when one byte of an exercise changes; installing into an empty project root makes the exercises loadable, the worlds loadable, the settings loadable with `package_hash` set, and the knowledge-base folder filled; each case in Review Focus 1 raises and leaves the project root unchanged (compare a recursive listing with hashes before and after); installing package B after package A leaves only B's knowledge-base files, offers only B's exercises through `visible_exercises`, and keeps A's replaced exercise file in history; installing the same package twice is harmless.
- [ ] Run → FAIL. Implement. Run suite → pass. Commit `feat(package): build, check and install a content package`.

### Task 4: Authoring page and student loading

**Files:** Create `app/authoring_page.py`, `tests/test_authoring_page_smoke.py`. Modify `app/lab_page.py` (load a package), `app/main.py` (navigation), `.gitignore`, `README.md`, the spec's status line.

**Authoring page** `authoring_page(project_root, db_dir, export_dir=None)`, four tabs:
1. **Class settings** — track, class level (`Students choose`, `College`, `High school`), for each of college and high school the five hint levels' "after this many attempts or questions" and "after this many seconds" plus hint wording (`Brief` / `More explanation`), "Allow models that run off this device", "Students must finish the practice walk-through first". Save shows the validation message on failure.
2. **Rubrics** — choose a graded exercise; per criterion: description, weight, one descriptor per level; add and remove a criterion; per step, which criterion it counts toward (or none). Save through `save_rubric`.
3. **Tutor knowledge base** — the files in `kb_instructor/`, an uploader that saves into it (names made safe), a warning for any file containing text that looks like an instruction to the model (`core.rag.flag_suspicious_content`), remove buttons, and "Index for the tutor" which rebuilds the instructor collection from that folder and reports a plain message if the embedding model cannot be reached.
4. **Package** — title, exercises to include (practice prerequisites added automatically and listed), "Build package", then a download button and the package hash.

**Lab page:** on the start screen, an expander "Load a package from your instructor" with a `.zip` uploader and a button. Success shows the title, the exercises and the first 12 characters of the package hash, and a note to index the knowledge base (done on the spot when the embedding model is reachable). Failure shows the reader's reason. When a package is installed the start screen names it.

- [ ] Failing tests (AppTest on a temporary project root): the settings tab saves a chosen track and audience to `lab_settings.json`; a ladder with a lower later threshold is refused with a message and nothing is written; editing a descriptor and saving changes the exercise file and keeps a history copy; building a package writes a `.labpkg.zip` that `read_package` accepts and that contains the practice prerequisite; a knowledge-base file with injection wording is flagged on the page.
- [ ] Run → FAIL. Implement. README section "Setting up a class". Run suite → pass. Commit `feat(package): Authoring page and package loading for students`.
