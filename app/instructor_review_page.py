"""Instructor Review page: read a student's session, enter the official rubric score by hand,
and see how closely each judge model agrees with those official scores.

The official score is typed in by the instructor. Judge scores are advisory:
they are never copied into a score input, and by default they stay hidden for a
criterion until the instructor has saved their own score for it.
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import pandas as pd
import streamlit as st

from core.evaluation.agreement import pairs, summarise
from core.evaluation.classify import NOT_CONTENT
from core.evaluation.cohort import SessionRow, bloom_dok_totals, grades_csv, latest_review, load_cohort
from core.evaluation.grading import current_scores, grade_matches, official_total, read_grade, record_scores
from core.evaluation.transcript import build as build_transcript
from core.lab.exercise import Exercise, list_exercises
from core.lab.session_log import read_bundle, safe_student_id
from core.model_choice import model_label
from core.package.bundle import built_packages

NOT_ENTERED = "not entered"
OFFICIAL_NOTE = (
    "The official score is the one you enter here by hand. The judge model's score is a second opinion "
    "and is never filled in for you."
)
AGREEMENT_NOTE = (
    "Agreement compares the judge's advisory score with your official score, for criteria you have scored, "
    "using each judge model's latest review of a session. Small numbers of sessions say little, and on a "
    "four-point scale two scores land within one point of each other more often than not by chance alone."
)
HIDE_LABEL = "Hide judge scores until I have saved my own"
STALE_GRADE = "These scores were entered for an earlier version of this file. Check them and save again."
PHASE_LABELS = {"setup": "Set up", "detect": "Detect", "investigate": "Investigate", "defend": "Defend", "verify": "Verify"}


def _table(records: List[dict]) -> None:
    st.dataframe(pd.DataFrame(records), hide_index=True, use_container_width=True)


def _total_text(row: SessionRow, exercise: Exercise) -> str:
    if row.mode == "practice":
        return "practice"
    if not grade_matches(row.grade, row.sha256):
        return "needs re-check (the file changed after scoring)"
    total = official_total(row.grade, exercise, row.sha256)
    if total:
        return f"{total['percent']}% ({total['points']} / {total['max_points']})"
    entered = sum(1 for e in current_scores(row.grade, row.sha256).values() if e["score"] is not None)
    return f"{entered} of {len(exercise.rubric.get('criteria', []))} criteria scored" if entered else "not scored yet"


# ---- cohort tab ---------------------------------------------------------------------

def _cohort_tab(rows: List[SessionRow], problems: List[str], exercises: List[Exercise]) -> None:
    by_id = {ex.id: ex for ex in exercises}
    if problems:
        st.warning("Some files could not be used. They are listed below.")
        for problem in problems:
            st.text(problem)  # plain text: file names and ids come from the files themselves
    if not rows:
        return
    _table([
        {
            "Student": safe_student_id(r.student_id),
            "Exercise": r.exercise_title,
            "Kind": "practice" if r.mode == "practice" else "graded",
            "Finished": "yes" if r.finished else "no",
            "Minutes": r.minutes if r.minutes is not None else "",
            "Steps done": f"{r.steps_done} / {r.steps_total}",
            "Tutor help": r.help_requests,
            "Answers revealed": r.reveals,
            "Official score": _total_text(r, by_id[r.exercise_id]),
            "Judge reviews": len(r.reviews),
            "Note": f"same session as {r.duplicate_of}" if r.duplicate_of else "",
            "File": r.file,
        }
        for r in rows
    ])
    real = [r for r in rows if r.duplicate_of is None]

    practice = [ex for ex in exercises if ex.mode == "practice"]
    if practice:
        st.markdown("#### Practice walk-throughs")
        students = sorted({safe_student_id(r.student_id) for r in real})
        done = {(safe_student_id(r.student_id), r.exercise_id) for r in real if r.mode == "practice" and r.finished}
        _table([{"Student": s, **{ex.title: "done" if (s, ex.id) in done else "not done" for ex in practice}} for s in students])

    st.markdown("#### How closely the judge agrees with you")
    st.caption(AGREEMENT_NOTE)
    found = pairs(real)
    if not found:
        st.caption("Nothing to compare yet. Enter official scores for sessions that have a judge review.")
    else:
        criterion_names = {c["id"]: c.get("description", c["id"]) for ex in exercises for c in ex.rubric.get("criteria", [])}
        for by, heading in (("judge_model", "Judge model"), ("criterion_id", "Criterion")):
            _table([
                {
                    heading: model_label(s[by]) if by == "judge_model" else criterion_names.get(s[by], s[by]),
                    "Sessions": s["sessions"],
                    "Scores compared": s["n"],
                    "Judge gave no score": s["no_score"],
                    "Exact match": "" if s["exact_percent"] is None else f"{s['exact_percent']}%",
                    "Within one point": "" if s["within_one_percent"] is None else f"{s['within_one_percent']}%",
                    "Judge minus official (average)": "" if s["mean_difference"] is None else s["mean_difference"],
                }
                for s in summarise(found, by=by)
            ])

    bloom, dok = bloom_dok_totals(real)
    if any(bloom.values()) or any(dok.values()):
        st.markdown("#### Thinking level of students' questions to the tutor")
        st.caption("From the latest judge review of each session.")
        bloom_col, dok_col = st.columns(2)
        with bloom_col:
            st.bar_chart(pd.DataFrame({"Questions": {("not about the material" if k == NOT_CONTENT else k): v for k, v in bloom.items()}}))
        with dok_col:
            st.bar_chart(pd.DataFrame({"Questions": {f"DOK {k}": v for k, v in dok.items()}}))

    st.download_button(
        "Download official scores (CSV)", data=grades_csv(rows, exercises), file_name="official_scores.csv",
        mime="text/csv", key="ir_csv",
    )


# ---- student tab --------------------------------------------------------------------

def _score_form(row: SessionRow, exercise: Exercise, grade_dir: Path, label: str) -> None:
    saved = current_scores(row.grade)
    prefix = row.sha256[:16]  # unique to this exact file, so one student's choices never show in another's form
    criteria = exercise.rubric.get("criteria", [])

    def save() -> None:
        if st.session_state.get("ir_session") != label:
            st.session_state["ir_message"] = ("error", "The scores were not saved: another session was selected. Try again.")
            return
        entries = {}
        for criterion in criteria:
            choice = st.session_state.get(f"ir_score_{prefix}_{criterion['id']}", NOT_ENTERED)
            entries[criterion["id"]] = {
                "score": None if choice == NOT_ENTERED else choice,
                "note": st.session_state.get(f"ir_note_{prefix}_{criterion['id']}", ""),
            }
        meta = {"student_id": row.student_id, "session_id": row.session_id, "session_sha256": row.sha256}
        try:
            record_scores(grade_dir, meta, exercise, entries, st.session_state.get("ir_marker", ""))
            st.session_state["ir_message"] = ("ok", "Official scores saved.")
        except (ValueError, OSError) as exc:
            st.session_state["ir_message"] = ("error", f"The scores were not saved: {exc}")

    st.markdown("#### Official score")
    st.info(OFFICIAL_NOTE)
    if not grade_matches(row.grade, row.sha256):
        st.warning(STALE_GRADE)
    kind, message = st.session_state.pop("ir_message", (None, None))
    if kind == "ok":
        st.success(message)
    elif kind == "error":
        st.error(message)

    with st.form(f"ir_form_{prefix}"):
        for criterion in criteria:
            levels = sorted(criterion.get("levels", []), key=lambda level: int(level["score"]))
            descriptors = {int(level["score"]): level.get("descriptor", "") for level in levels}
            st.markdown(f"**{criterion.get('description', criterion['id'])}**")
            options = [NOT_ENTERED] + list(descriptors)
            current = saved.get(criterion["id"], {}).get("score")
            st.selectbox(
                "Official score", options, index=options.index(current) if current in descriptors else 0,
                format_func=lambda v, d=descriptors: v if v == NOT_ENTERED else f"{v}: {d[v]}",
                key=f"ir_score_{prefix}_{criterion['id']}",
            )
            st.text_input("Note (optional)", value=saved.get(criterion["id"], {}).get("note", ""), max_chars=1000,
                          key=f"ir_note_{prefix}_{criterion['id']}")
        st.text_input("Marker (your name or initials)", key="ir_marker")
        st.form_submit_button("Save official scores", type="primary", on_click=save)

    total = official_total(row.grade, exercise, row.sha256)
    if total:
        st.markdown(f"Official total: **{total['percent']}%** ({total['points']} of {total['max_points']} points)")


def _judge_scores(row: SessionRow, exercise: Exercise) -> None:
    st.markdown("#### Judge model's advisory scores")
    reviews = [r for r in row.reviews if r.get("session_sha256") == row.sha256]
    older = len(row.reviews) - len(reviews)
    if older:
        st.caption(f"{older} review(s) of an earlier version of this file are not shown.")
    if not reviews:
        st.caption("No judge review yet. Run one on the Judge Review page.")
        return
    hide = st.checkbox(HIDE_LABEL, value=True, key="ir_hide_judge")
    scored = {cid for cid, e in current_scores(row.grade, row.sha256).items() if e["score"] is not None}
    names = {c["id"]: c.get("description", c["id"]) for c in exercise.rubric.get("criteria", [])}
    hidden = 0
    for review in reviews:
        visible = [c for c in review.get("criteria", []) if isinstance(c, dict) and (not hide or c.get("criterion_id") in scored)]
        hidden += len(review.get("criteria", [])) - len(visible)
        if not visible:
            continue
        st.caption(f"{model_label(str(review.get('judge_model') or ''))} · reviewed {str(review.get('generated') or '')[:16]}")
        _table([
            {
                "Criterion": names.get(c.get("criterion_id"), c.get("criterion_id")),
                "Judge score (advisory)": (
                    f"{c['judge_score']} / {c.get('max_score')}" if type(c.get("judge_score")) is int else "no score"
                ),
                "Why": str(c.get("rationale") or ""),
                "Flags": ", ".join(str(f) for f in c.get("flags", [])) if isinstance(c.get("flags"), list) else "",
            }
            for c in visible
        ])
    if hidden:
        st.caption("Some judge scores are hidden until you save your own score for that criterion.")


def _transcript(row: SessionRow, exercise: Exercise, events: List[dict]) -> None:
    st.markdown("#### What the student did")
    for number, step in enumerate(build_transcript(events, exercise, latest_review(row)), start=1):
        phase = PHASE_LABELS.get(step["phase"], step["phase"])
        state = "" if step["reached"] else " · not reached"
        with st.expander(f"Step {number} · {phase}{state}", expanded=step["reached"] and number == 1):
            st.markdown(f"**Posed to the student:** {step['prompt']}")
            if step["objective"]:
                st.caption(f"What this step teaches: {step['objective']}")
            st.caption(f"Expected answer (instructor only): {step['expected_answer']}")
            if not step["reached"]:
                continue
            if step["seconds"] is not None:
                st.caption(f"Time on this step: {step['seconds']} seconds")
            if step["attempts"]:
                st.markdown("Answers")
                for attempt in step["attempts"]:
                    st.text(f"[{'accepted' if attempt['accepted'] else 'not accepted'}] {attempt['answer']}")
            if step["state_evidence"]:
                st.markdown("System state at the student's last answer on this step")
                _table([{"Check": name, "Result": "met" if met else "not met"} for name, met in step["state_evidence"].items()])
            if step["commands"]:
                st.markdown("Commands")
                _table([
                    {"Tool": c["tool"], "Command": c["command"],
                     "Result": "error" if c["error"] else (f"{c['total']} rows" if c["total"] is not None else "ok")}
                    for c in step["commands"]
                ])
                printed = [c for c in step["commands"] if c.get("output")]
                if printed:
                    with st.expander(f"What the tools printed ({len(printed)})"):
                        for c in printed:
                            st.text(f"{c['tool']}> {c['command']}\n{c['output']}")  # plain text: it can hold student wording
            if step.get("firewall_rules"):
                st.markdown("Firewall rules at the student's last answer on this step, in the order they are checked")
                _table(step["firewall_rules"])
            for title, rows in (step.get("state_tables") or {}).items():
                st.markdown(f"{title}: what the student had changed at their last answer on this step")
                _table(rows)
            if step["tutor"]:
                st.markdown("Conversation with the tutor")
                _table([
                    {
                        "Student asked": t["question"], "Tutor replied": t["reply"],
                        "Hint level": t["level_name"].replace("_", " "), "Source": t["source"],
                        "Bloom": ("not about the material" if t["bloom"] == NOT_CONTENT else t["bloom"]) or "",
                        "DOK": t["dok"] if t["dok"] is not None else "",
                    }
                    for t in step["tutor"]
                ])


def _class_setup(project_root: Path, events: List[dict]) -> None:
    """Which class package and hint timing this session ran under, as the session itself recorded them."""
    start = next((e for e in events if isinstance(e, dict) and e.get("type") == "session_start"), {})
    st.markdown("#### Class setup this session ran under")
    package_hash = start.get("package_hash")
    known = {p["package_hash"]: p for p in built_packages(project_root)}
    if not isinstance(package_hash, str) or not package_hash:
        st.warning("No class package was loaded for this session, so it ran on the standard settings.")
    elif package_hash in known:
        st.text(f"Class package: {known[package_hash].get('title', '')} ({package_hash[:12]}), built on this computer.")
    else:
        st.warning("This session ran under a class package that was not built on this computer.")
        st.text(f"Package fingerprint: {package_hash[:12]}")
    ladder = start.get("ladder")
    if isinstance(ladder, dict) and isinstance(ladder.get("unlocks"), list):
        st.text(f"Class level: {start.get('audience', '')}. Hint levels unlock at (attempts or requests, seconds): "
                + ", ".join(str(tuple(pair)) for pair in ladder["unlocks"] if isinstance(pair, list)))
    st.caption(
        "The fingerprint shows which content a session used. It is not a signature: a student who edits the "
        "files on their own computer can change what a session records."
    )


def _student_tab(rows: List[SessionRow], exercises: List[Exercise], inbox_dir: Path, grade_dir: Path, project_root: Path) -> None:
    by_id = {ex.id: ex for ex in exercises}
    # The file name is part of each label, so every label is different even for look-alike students.
    real = {
        f"{safe_student_id(r.student_id)} · {r.exercise_title} · {r.started[:16]} · {r.file}": r
        for r in rows if r.duplicate_of is None
    }
    if not real:
        return
    chosen = st.selectbox("Session", list(real), key="ir_session")
    row, exercise = real[chosen], by_id[real[chosen].exercise_id]
    st.markdown(f"### {safe_student_id(row.student_id)} · {exercise.title}")
    if not row.verified:
        st.warning("This file does not pass its integrity check. The session inside is not the one that was exported, or the file is damaged.")
    if not row.finished:
        st.warning("This session was not finished.")

    if exercise.mode == "practice":
        st.markdown("Practice session: not scored.")
    else:
        row.grade, status = read_grade(grade_dir, row.student_id, row.session_id)
        if status in ("unreadable", "unavailable", "other_session"):
            st.warning("The grade file for this session could not be read. Nothing has been deleted. Saving may not be possible until it is fixed.")
        _score_form(row, exercise, grade_dir, chosen)
        _judge_scores(row, exercise)
    try:
        events = read_bundle(inbox_dir / row.file).events
    except ValueError:
        st.error("This file can no longer be read.")
        return
    _class_setup(project_root, events)
    _transcript(row, exercise, events)


def instructor_review_page(
    project_root: Path,
    inbox_dir: Optional[Path] = None,
    review_dir: Optional[Path] = None,
    grade_dir: Optional[Path] = None,
) -> None:
    project_root = Path(project_root)
    inbox_dir = Path(inbox_dir) if inbox_dir else project_root / "submissions"
    review_dir = Path(review_dir) if review_dir else project_root / "exports" / "reviews"
    grade_dir = Path(grade_dir) if grade_dir else project_root / "grades"

    st.subheader("Instructor Review")
    exercises = list_exercises(project_root / "data" / "exercises")
    rows, problems = load_cohort(inbox_dir, review_dir, grade_dir, exercises)
    if not rows and not problems:
        st.caption(f"No turn-in files yet. Add them on the Judge Review page, or copy them into {inbox_dir}.")
        return
    cohort_tab, student_tab = st.tabs(["Cohort", "Student session"])
    with cohort_tab:
        _cohort_tab(rows, problems, exercises)
    with student_tab:
        _student_tab(rows, exercises, inbox_dir, grade_dir, project_root)
