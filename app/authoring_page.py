"""Authoring page (instructor): set up a class and export it as one package file.

Five parts: the class settings, the rubrics, the tutor's knowledge base, the content
review, and the package students load. Steps, answer keys and worlds are edited as files, not here.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Dict, List, Optional
import copy

import pandas as pd
import streamlit as st

from core.lab.exercise import Exercise, list_exercises
from core.page_guides import page_guide
from core.package.bundle import KB_DIR, build_package, read_package
from core.package.content_review import (
    LIMIT, fingerprint_of, load_terms, review, review_status, reviewed_by, sign_off, texts_of, unreviewed,
)
from core.package.kb import ALLOWED_SUFFIXES, flagged_files, kb_files, reindex, remove_kb_file, save_kb_upload
from core.package.rubric_edit import save_rubric, validate_rubric
from core.package.settings import LADDER_LEVELS, LabSettings, high_school_preset, load_settings, save_settings
from core.textsafe import plain
from core.tutor.ladder import LEVEL_NAMES, LadderConfig

TRACK_LABELS = {"both": "IT and Cyber", "cyber": "Cyber only", "it": "IT only"}
AUDIENCE_LABELS = {"student_chooses": "Students choose", "college": "College", "high_school": "High school"}
STYLE_LABELS = {"concise": "Brief", "elaborate": "More explanation"}
LADDER_AUDIENCES = {"college": "College", "high_school": "High school"}
NO_CRITERION = "none"
AUDIENCE_NOTE = (
    "The class level changes only when hints unlock and how they are worded. "
    "Every student gets the same tools, the same exercises and the same checks."
)


def _message(key: str) -> None:
    kind, text = st.session_state.pop(key, (None, None))
    if kind == "ok":
        st.success(text)
    elif kind == "error":
        st.error(text)


# ---- class settings ----------------------------------------------------------------

def _settings_tab(data_dir: Path) -> None:
    settings, warning = load_settings(data_dir)
    if warning:
        st.warning(warning)
    if settings.package_hash:
        st.caption("These settings came from a loaded package. Saving here makes them your own again.")

    def save() -> None:
        state = st.session_state
        ladders: Dict[str, LadderConfig] = {}
        for name in LADDER_AUDIENCES:
            unlocks = tuple(
                (int(state[f"au_{name}_effort_{level}"]), int(state[f"au_{name}_seconds_{level}"]))
                for level in range(1, LADDER_LEVELS + 1)
            )
            ladders[name] = LadderConfig(name, unlocks, state[f"au_{name}_style"])
        new = LabSettings(
            title=settings.title, track=state["au_track"], audience=state["au_audience"], ladders=ladders,
            allow_cloud_models=bool(state["au_cloud"]), require_practice=bool(state["au_practice"]),
            exercise_ids=None, package_hash=None, show_expert_pages=bool(state["au_expert"]),
            student_model=str(state.get("au_student_model") or ""), require_privacy_ack=bool(state["au_ack"]),
        )
        try:
            save_settings(data_dir, new)
            st.session_state["au_settings_msg"] = ("ok", "Class settings saved.")
        except (ValueError, OSError) as exc:
            st.session_state["au_settings_msg"] = ("error", f"The settings were not saved: {exc}")

    def high_school() -> None:
        new, changed = high_school_preset(replace(settings, package_hash=None))
        try:
            save_settings(data_dir, new)
            # The form's widgets keep what they last showed, so they are set to the saved values here.
            st.session_state.update(au_audience=new.audience, au_cloud=new.allow_cloud_models, au_practice=new.require_practice,
                                    au_ack=new.require_privacy_ack, au_expert=new.show_expert_pages)
            st.session_state["au_settings_msg"] = ("ok", " ".join(changed) if changed else
                                                   "These settings are already set up for a high school class. Nothing was changed.")
        except (ValueError, OSError) as exc:
            st.session_state["au_settings_msg"] = ("error", f"The settings were not saved: {exc}")

    st.button("Set up for a high school class", key="au_hs", on_click=high_school)
    st.caption(
        "One step for a younger class: class level High school, models that run off this device off, practice required, "
        "students tick that they have read what is saved, and the older pages hidden. It changes nothing else, and every one "
        "of these can be changed again below."
    )
    _message("au_settings_msg")
    with st.form("au_settings_form"):
        st.selectbox("Track", list(TRACK_LABELS), index=list(TRACK_LABELS).index(settings.track),
                     format_func=TRACK_LABELS.get, key="au_track")
        st.selectbox("Class level", list(AUDIENCE_LABELS), index=list(AUDIENCE_LABELS).index(settings.audience),
                     format_func=AUDIENCE_LABELS.get, key="au_audience")
        st.caption(AUDIENCE_NOTE)
        st.checkbox("Allow models that run off this device (cloud models)", value=settings.allow_cloud_models, key="au_cloud")
        st.checkbox("Students must finish the practice walk-through before a graded lab", value=settings.require_practice,
                    key="au_practice")
        st.checkbox("Students must tick that they have read what is saved about them before they start",
                    value=settings.require_privacy_ack, key="au_ack")
        st.checkbox("Show the older pages on student copies (Scenario Lab, Crew Run, Guided Walkthrough, RAG Control)",
                    value=settings.show_expert_pages, key="au_expert")
        st.caption("A student copy always shows Home and the Hands-On Lab, and never an instructor page.")
        st.text_input("Model for students (leave empty to let each student choose)", value=settings.student_model, max_chars=80,
                      key="au_student_model")
        st.caption("Used on a student's computer when that model is installed there. Otherwise the student is told and chooses.")
        for name, label in LADDER_AUDIENCES.items():
            ladder = settings.ladders[name]
            with st.expander(f"Hint timing: {label}"):
                st.caption(
                    "A hint level unlocks when the student has made this many attempts or tutor requests on the step "
                    "and has spent this many seconds on it. Later levels must not unlock sooner than earlier ones."
                )
                for level in range(1, LADDER_LEVELS + 1):
                    effort, seconds = ladder.unlocks[level - 1]
                    left, right = st.columns(2)
                    left.number_input(f"Level {level} ({LEVEL_NAMES[level].replace('_', ' ')}): attempts or requests",
                                      min_value=0, step=1, value=effort, key=f"au_{name}_effort_{level}")
                    right.number_input(f"Level {level}: seconds on the step", min_value=0, step=10, value=seconds,
                                       key=f"au_{name}_seconds_{level}")
                st.selectbox("Hint wording", list(STYLE_LABELS), index=list(STYLE_LABELS).index(ladder.hint_style),
                             format_func=STYLE_LABELS.get, key=f"au_{name}_style")
        st.form_submit_button("Save class settings", type="primary", on_click=save)


# ---- rubrics -------------------------------------------------------------------------

def _working_rubric(exercise: Exercise) -> dict:
    key = f"au_rubric_{exercise.id}"
    if key not in st.session_state:
        st.session_state[key] = {
            "criteria": copy.deepcopy(exercise.rubric.get("criteria", [])),
            "steps": {s.id: s.criterion_id for s in exercise.steps},
        }
    return st.session_state[key]


def _collect(exercise: Exercise, working: dict) -> tuple:
    """Read the rubric as it stands in the widgets."""
    state = st.session_state
    criteria = []
    for criterion in working["criteria"]:
        cid = criterion["id"]
        criteria.append({
            "id": cid,
            "description": state.get(f"au_desc_{exercise.id}_{cid}", criterion.get("description", "")),
            "weight": state.get(f"au_weight_{exercise.id}_{cid}", criterion.get("weight", 1)),
            "levels": [
                {"score": level["score"],
                 "descriptor": state.get(f"au_level_{exercise.id}_{cid}_{level['score']}", level.get("descriptor", ""))}
                for level in criterion["levels"]
            ],
        })
    steps: Dict[str, Optional[str]] = {}
    for step in exercise.steps:
        choice = state.get(f"au_step_{exercise.id}_{step.id}", working["steps"].get(step.id) or NO_CRITERION)
        steps[step.id] = None if choice == NO_CRITERION else choice
    return {"criteria": criteria}, steps


def _graded_sessions(project_root: Path, exercise_id: str) -> int:
    """How many sessions of this exercise already have official scores on this computer."""
    import json

    count = 0
    for path in (project_root / "grades").glob("*_grade.json") if (project_root / "grades").is_dir() else []:
        try:
            if json.loads(path.read_text(encoding="utf-8")).get("exercise_id") == exercise_id:
                count += 1
        except (OSError, ValueError, AttributeError):
            continue
    return count


def _rubric_tab(exercise_dir: Path, exercises: List[Exercise]) -> None:
    graded = {ex.title: ex for ex in exercises if ex.mode != "practice"}
    if not graded:
        st.caption("No graded exercises are installed.")
        return
    exercise = graded[st.selectbox("Exercise", list(graded), key="au_rubric_exercise")]
    working = _working_rubric(exercise)
    scored = _graded_sessions(exercise_dir.parent.parent, exercise.id)
    if scored:
        st.warning(
            f"{scored} session(s) of this exercise already have official scores. Changing a weight changes their totals, "
            "and adding or removing a criterion leaves them without a total until you score them again."
        )
    st.caption(
        "Editing a rubric changes how the work is scored, not what students see or what answers are accepted. "
        "The file you replace is kept in data/exercises/_history."
    )

    def add() -> None:
        rubric, steps = _collect(exercise, working)
        taken = {c["id"] for c in rubric["criteria"]}
        number = 1
        while f"c_new{number}" in taken:
            number += 1
        rubric["criteria"].append({
            "id": f"c_new{number}", "description": "", "weight": 1,
            "levels": [{"score": score, "descriptor": ""} for score in range(4)],
        })
        st.session_state[f"au_rubric_{exercise.id}"] = {"criteria": rubric["criteria"], "steps": steps}

    def remove(criterion_id: str) -> None:
        rubric, steps = _collect(exercise, working)
        rubric["criteria"] = [c for c in rubric["criteria"] if c["id"] != criterion_id]
        steps = {step: (None if target == criterion_id else target) for step, target in steps.items()}
        for step in steps:
            st.session_state.pop(f"au_step_{exercise.id}_{step}", None)
        st.session_state[f"au_rubric_{exercise.id}"] = {"criteria": rubric["criteria"], "steps": steps}

    def save() -> None:
        rubric, steps = _collect(exercise, working)
        try:
            kept = save_rubric(exercise_dir / f"{exercise.id}.json", rubric, steps)
            st.session_state.pop(f"au_rubric_{exercise.id}", None)
            st.session_state["au_rubric_msg"] = ("ok", f"Rubric saved. The earlier file was kept as {kept.name}.")
        except (ValueError, OSError) as exc:
            st.session_state["au_rubric_msg"] = ("error", f"The rubric was not saved. {exc}")

    _message("au_rubric_msg")
    for criterion in working["criteria"]:
        cid = criterion["id"]
        with st.container(border=True):
            st.caption(f"Criterion id: {cid}")
            st.text_input("What this criterion looks for", value=criterion.get("description", ""), key=f"au_desc_{exercise.id}_{cid}")
            st.number_input("Weight", min_value=0.0, step=1.0, value=float(criterion.get("weight", 1)), key=f"au_weight_{exercise.id}_{cid}")
            for level in criterion["levels"]:
                st.text_input(f"Score {level['score']} means", value=level.get("descriptor", ""),
                              key=f"au_level_{exercise.id}_{cid}_{level['score']}")
            st.button("Remove this criterion", key=f"au_remove_{exercise.id}_{cid}", on_click=remove, args=(cid,))
    st.button("Add a criterion", key=f"au_add_{exercise.id}", on_click=add)

    st.markdown("**Which criterion each step counts toward**")
    options = [NO_CRITERION] + [c["id"] for c in working["criteria"]]
    for number, step in enumerate(exercise.steps, start=1):
        current = working["steps"].get(step.id) or NO_CRITERION
        st.selectbox(f"Step {number}: {step.prompt[:80]}", options,
                     index=options.index(current) if current in options else 0, key=f"au_step_{exercise.id}_{step.id}")

    rubric, steps = _collect(exercise, working)
    for problem in validate_rubric(rubric, steps, exercise):
        st.caption(f"To fix before saving: {problem}")
    st.button("Save rubric", type="primary", key=f"au_save_{exercise.id}", on_click=save)


# ---- knowledge base -------------------------------------------------------------------

def _kb_tab(project_root: Path, db_dir: str) -> None:
    st.caption(
        f"Documents in the {KB_DIR} folder travel in the class package. The tutor answers from them first "
        "and only falls back to the model when they do not cover the question."
    )
    uploads = st.file_uploader("Choose documents", type=[s.lstrip(".") for s in ALLOWED_SUFFIXES], accept_multiple_files=True, key="au_kb_upload")

    def add() -> None:
        errors = []
        for upload in uploads or []:
            try:
                save_kb_upload(project_root, upload.name, upload.getvalue())
            except ValueError as exc:
                errors.append(str(exc))
        st.session_state["au_kb_add_errors"] = errors

    # Saved only when asked, so a document you remove does not come back while it is still listed above.
    st.button("Add to the knowledge base", key="au_kb_add", on_click=add, disabled=not uploads)
    for error in st.session_state.pop("au_kb_add_errors", []):
        st.error(plain(error))

    files = kb_files(project_root)
    if not files:
        st.caption("No documents yet.")
    flagged = flagged_files(project_root)
    for path in files:
        left, right = st.columns([4, 1])
        left.text(f"{path.name}  ({path.stat().st_size // 1024 + 1} KB)")
        right.button("Remove", key=f"au_kb_remove_{path.name}", on_click=remove_kb_file, args=(project_root, path.name))
        if path.name in flagged:
            st.warning(
                "This document holds wording that looks like an instruction to the model. Parts with such wording "
                "are never given to the tutor. Check that it is what you meant to add."
            )
            st.text(f"{path.name}: " + "; ".join(flagged[path.name]))

    def index() -> None:
        ok, text = reindex(project_root, db_dir)
        st.session_state["au_kb_msg"] = ("ok" if ok else "error", text)

    _message("au_kb_msg")
    st.button("Index for the tutor", type="primary", key="au_kb_index", on_click=index)


# ---- package --------------------------------------------------------------------------

# ---- content review ------------------------------------------------------------------

REVIEW_NOTE = (
    "This lists everything in an exercise that can reach a student's screen, and points at words and patterns worth a look. "
    "It does not judge: a flag means \"look here\", and most flags in a security lab are harmless. It cannot tell you that an "
    "exercise suits your class. Read the text, then sign."
)


def _review_tab(project_root: Path, exercises: List[Exercise]) -> None:
    data_dir = project_root / "data"
    st.caption(REVIEW_NOTE)
    if not exercises:
        st.info("No exercises are installed.")
        return
    by_title = {ex.title: ex for ex in sorted(exercises, key=lambda ex: (ex.mode != "practice", ex.title))}
    st.selectbox("Exercise", list(by_title), key="au_review_exercise")
    exercise = by_title[st.session_state.get("au_review_exercise") or next(iter(by_title))]
    texts = texts_of(project_root, exercise)
    text_hash = fingerprint_of(project_root, exercise)
    report = review(texts, load_terms(data_dir))
    status = review_status(data_dir, exercise.id, text_hash)
    entry = reviewed_by(data_dir, exercise.id) if status != "not reviewed" else None
    st.text(f"Review: {status}" + (f" (signed {plain(str(entry.get('reviewer', '')))}, {plain(str(entry.get('date', '')))})" if entry else ""))
    if entry and entry.get("note"):
        st.caption(f"Note: {plain(str(entry['note']))}")
    grade = "not measured (no prose)" if report.reading_grade is None else f"about school grade {report.reading_grade:g}"
    st.text(f"Reading level of the instructions: {grade}, from {report.word_count} words. An estimate from sentence and word length.")
    if report.partial:
        st.warning(plain(report.partial_note))
    if report.flags:
        st.text(f"Worth a look: {len(report.flags)}" + (" (more were found than are listed)" if report.truncated else ""))
        st.dataframe(pd.DataFrame(report.flags, columns=["category", "found", "where", "excerpt"]), hide_index=True)
    else:
        st.text("Worth a look: nothing was flagged. That is not the same as suitable.")
    with st.expander(f"Everything a student can be shown ({len(texts)} pieces of text)"):
        for where, text in texts[:400]:
            if where == LIMIT:
                continue
            st.caption(plain(where) + (f" (the first 3,000 of {len(text):,} characters; the whole text was scanned)" if len(text) > 3000 else ""))
            st.text(text[:3000])
        if len(texts) > 400:
            st.caption(f"{len(texts) - 400} more pieces are in the world file: data/worlds/{plain(exercise.world)}/world.json")

    def sign() -> None:
        try:
            sign_off(data_dir, exercise.id, text_hash, st.session_state.get("au_review_initials", ""),
                     st.session_state.get("au_review_note", ""), date.today().isoformat())
            st.session_state["au_review_msg"] = ("ok", f"Marked as reviewed: {exercise.title}")
        except (ValueError, OSError) as exc:
            st.session_state["au_review_msg"] = ("error", str(exc))

    st.text_input("Your initials", max_chars=40, key="au_review_initials")
    st.text_input("Note (optional)", max_chars=300, key="au_review_note")
    st.button("Mark as reviewed", type="primary", key="au_review_sign", on_click=sign)
    st.caption("The sign-off is for this exercise as it now stands. It stops counting if its wording, or any file in its world "
               "folder, is changed. Your knowledge-base documents are not part of this review: read those yourself.")
    _message("au_review_msg")


def _package_tab(project_root: Path, exercises: List[Exercise], export_dir: Path) -> None:
    settings, _ = load_settings(project_root / "data")
    by_title = {ex.title: ex for ex in exercises}
    st.caption(
        "A package holds the exercises you choose, their practice walk-throughs, your knowledge-base documents "
        "and the class settings. Students load it on the Hands-On Lab page."
    )
    st.text_input("Package title (for example the class and term)", value=settings.title, max_chars=80, key="au_pkg_title")
    st.multiselect("Exercises to include", list(by_title), default=[t for t, ex in by_title.items() if ex.mode != "practice"],
                   key="au_pkg_exercises")

    by_id = {ex.id: ex for ex in exercises}
    chosen = [by_title[title] for title in st.session_state.get("au_pkg_exercises", []) if title in by_title]
    carried = chosen + [by_id[ex.prerequisite] for ex in chosen if ex.prerequisite in by_id and by_id[ex.prerequisite] not in chosen]
    waiting = unreviewed(project_root / "data", carried, project_root)
    high_school = settings.audience == "high_school"
    if waiting:
        listed = "; ".join(plain(title) for title in waiting)
        st.warning(
            f"These exercises have not been reviewed as they now stand: {listed}. See the Content review tab. "
            + ("A package for a high school class is not built until each one is." if high_school else
               "The package can still be built.")
        )
    elif carried:
        st.caption("Every exercise in this package has been reviewed as it now stands.")

    def build() -> None:
        ids = [by_title[title].id for title in st.session_state.get("au_pkg_exercises", [])]
        picked = [by_id[i] for i in ids]
        needed = picked + [by_id[ex.prerequisite] for ex in picked if ex.prerequisite in by_id and by_id[ex.prerequisite] not in picked]
        missing = unreviewed(project_root / "data", needed, project_root)
        if high_school and missing:
            st.session_state.pop("au_pkg_built", None)
            st.session_state["au_pkg_msg"] = ("error", "The package was not built. This class is a high school class, and these "
                                              "exercises have not been reviewed as they now stand: "
                                              + "; ".join(plain(title) for title in missing) + ". Review them on the Content review tab.")
            return
        try:
            path = build_package(project_root, ids, settings, export_dir, st.session_state.get("au_pkg_title", ""))
            info = read_package(path)  # prove a student's computer will accept it
            st.session_state["au_pkg_built"] = {
                "path": str(path), "hash": info.package_hash, "exercises": info.exercise_ids, "kb": info.kb_files,
            }
            st.session_state["au_pkg_msg"] = ("ok", f"Package built: {path.name}")
        except (ValueError, OSError) as exc:
            st.session_state.pop("au_pkg_built", None)
            st.session_state["au_pkg_msg"] = ("error", f"The package was not built. {exc}")

    st.button("Build package", type="primary", key="au_pkg_build", on_click=build)
    _message("au_pkg_msg")
    built = st.session_state.get("au_pkg_built")
    if built and Path(built["path"]).is_file():
        titles = {ex.id: ex.title for ex in exercises}
        st.text("Exercises in the package: " + "; ".join(titles.get(i, i) for i in built["exercises"]))
        st.text(f"Knowledge-base documents: {len(built['kb'])}")
        st.text(f"Package fingerprint: {built['hash'][:12]} (recorded in every session a student starts with it)")
        st.download_button("Download package", data=Path(built["path"]).read_bytes(), file_name=Path(built["path"]).name,
                           mime="application/zip", key="au_pkg_download")
        st.caption(
            "The package includes the answer keys, because each student's computer needs them to check answers. "
            "A determined student can read them from the file."
        )


def authoring_page(project_root: Path, db_dir: str, export_dir: Optional[Path] = None) -> None:
    project_root = Path(project_root)
    export_dir = Path(export_dir) if export_dir else project_root / "exports" / "packages"
    st.subheader("Authoring")
    page_guide(st, "Authoring")
    exercises = list_exercises(project_root / "data" / "exercises")
    settings_tab, rubric_tab, kb_tab, review_tab, package_tab = st.tabs(
        ["Class settings", "Rubrics", "Tutor knowledge base", "Content review", "Package"])
    with settings_tab:
        _settings_tab(project_root / "data")
    with rubric_tab:
        _rubric_tab(project_root / "data" / "exercises", exercises)
    with kb_tab:
        _kb_tab(project_root, db_dir)
    with review_tab:
        _review_tab(project_root, exercises)
    with package_tab:
        _package_tab(project_root, exercises, export_dir)
