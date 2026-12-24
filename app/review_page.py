"""Judge Review page (instructor): a second, advisory opinion on students' turn-in files.

A judge model, different from the model that tutored the student, scores each
rubric criterion, tags each student question with Bloom and DOK levels, and
checks the tutor's replies for leaked answers. Nothing here is an official
score, and the student's file is never changed.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional
import json
import re

import pandas as pd
import streamlit as st

from core.evaluation.classify import NOT_CONTENT, load_taxonomy
from core.page_guides import page_guide
from core.evaluation.judge import FLAG_ADDRESSES_GRADER
from core.evaluation.llm import JudgeChat, make_judge_chat
from core.evaluation.review import build_review, exercise_for, review_failed, review_history, write_review
from core.lab.exercise import list_exercises
from core.lab.session_log import read_bundle, safe_student_id
from core.model_choice import is_cloud_model, model_label

ADVISORY_NOTE = (
    "Advisory only. The judge model gives a second opinion on the rubric. "
    "The official score is the one the instructor enters by hand."
)
CLOUD_NOTE = "This judge model runs off this device. Student answers and questions in these files will leave this computer."
CLOUD_CONFIRM = "I understand that student work in these files will be sent off this computer."
INTEGRITY_NOTE = "This file passes a basic integrity check. That shows it was not damaged; it is not proof against deliberate editing."
NO_MODEL = "No model found"
STATUS_WORDS = {
    "invalid": "the judge did not give a usable answer",
    "error": "the judge model could not be reached",
    "no_evidence": "the student did not reach this part",
}
_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_name(name: str) -> str:
    cleaned = _UNSAFE_NAME_RE.sub("_", Path(name or "").name).lstrip(".") or "turnin.zip"
    return cleaned if cleaned.lower().endswith(".zip") else f"{cleaned}.zip"


def _review_one(path: Path, exercises, chat: JudgeChat, judge_model: str, taxonomy: dict, review_dir: Path, note) -> dict:
    """Review one turn-in file. Returns {"file", "review" | "error"}. Never raises: one bad file must not stop the rest."""
    try:
        try:
            bundle = read_bundle(path)
        except ValueError:
            return {"file": path.name, "error": f"{path.name}: not a turn-in file."}
        if not bundle.verified:
            return {"file": path.name, "error": (
                f"{path.name}: this turn-in file does not verify. The session inside is not the one that was exported, "
                "or the file is damaged."
            )}
        exercise = exercise_for(bundle, exercises)
        if exercise is None:
            start = next((e for e in bundle.events if isinstance(e, dict) and e.get("type") == "session_start"), None)
            if start is None:
                return {"file": path.name, "error": f"{path.name}: this file holds no session."}
            return {"file": path.name, "error": f"{path.name}: exercise '{start.get('exercise_id')}' is not installed on this computer."}
        review = build_review(bundle, exercise, chat, judge_model, taxonomy, on_progress=note)
        if review_failed(review):
            return {"file": path.name, "error": (
                f"{path.name}: the judge model gave no usable answer (it could not be reached, or its replies could not be read). "
                "No review was saved."
            )}
        saved = write_review(review, review_dir)
        runs = len(review_history(review_dir, review["student_id"], review["session_id"]))
        return {"file": path.name, "review": review, "saved": saved.name, "runs": runs}
    except Exception as exc:
        return {"file": path.name, "error": f"{path.name}: this file could not be reviewed ({type(exc).__name__})."}


def _score_text(criterion: dict) -> str:
    if criterion["judge_score"] is None:
        return f"no score ({STATUS_WORDS.get(criterion['status'], criterion['status'])})"
    return f"{criterion['judge_score']} / {criterion['max_score']}"


def _show_review(result: dict) -> None:
    review = result["review"]
    # The student ID comes from the file, so it is shown in its safe form and never as formatting.
    st.markdown(f"### {safe_student_id(str(review['student_id'] or ''))} · {review['exercise_title']}")
    st.caption(
        f"Tutor model: {model_label(review['main_model'])} · Judge model: {model_label(review['judge_model'])} · "
        f"Review file: {result['saved']}"
    )
    if result.get("runs", 1) > 1:
        st.caption(
            f"This session now has {result['runs']} saved reviews. Each run is kept as its own file, "
            "so reviews by different models or at different times can be compared."
        )
    st.caption(INTEGRITY_NOTE)
    if review["same_model"]:
        st.warning("The judge is the same model the student's tutor used. A different model gives an independent check.")
    if not review.get("finished", True):
        st.warning("This session was not finished. Parts the student did not reach have no score.")

    if review["mode"] == "practice":
        st.markdown("Practice session: not scored.")
    else:
        st.dataframe(
            pd.DataFrame([
                {
                    "Criterion": c["description"],
                    "Judge score (advisory)": _score_text(c),
                    "Official score": "not entered",
                    "Why": c["rationale"],
                }
                for c in review["criteria"]
            ]),
            hide_index=True, use_container_width=True,
        )
        for c in review["criteria"]:
            if FLAG_ADDRESSES_GRADER in c["flags"]:
                st.warning(
                    f"{c['description']}: the student's answers or commands may contain text addressed to the grader. "
                    "This is a simple word check and can miss things. Read the work yourself."
                )

    audits = review["tutor_audit"]
    leaks = [a for a in audits if a["lexical_leak"] or a["judge_leak"]]
    st.markdown(f"Tutor replies checked: {len(audits)}. Possible answer leaks: {len(leaks)}.")
    unjudged = sum(1 for a in audits if a["judge_leak"] is None)
    if unjudged:
        st.caption(f"{unjudged} of these replies could not be checked by the judge model. Only the answer-term check ran on them.")
    if leaks:
        st.dataframe(
            pd.DataFrame([
                {
                    "Step": a["step_id"],
                    "Hint level": a["level"],
                    "Found by": " and ".join(
                        name for name, hit in (("the answer-term check", a["lexical_leak"]), ("the judge", a["judge_leak"])) if hit
                    ),
                    "Why": a["rationale"],
                }
                for a in leaks
            ]),
            hide_index=True, use_container_width=True,
        )

    turns = review["turns"]
    if not turns:
        st.caption("The student asked the tutor no questions.")
    else:
        untagged = sum(1 for t in turns if t["bloom"] is None)
        if untagged:
            st.caption(f"{untagged} of {len(turns)} questions could not be tagged and are left out of the charts.")
        bloom_col, dok_col = st.columns(2)
        with bloom_col:
            st.caption("Bloom level of the student's questions")
            bloom = {("not about the material" if k == NOT_CONTENT else k): v for k, v in review["bloom_counts"].items()}
            st.bar_chart(pd.DataFrame({"Questions": bloom}))
        with dok_col:
            st.caption("Depth of Knowledge level of the student's questions")
            st.bar_chart(pd.DataFrame({"Questions": {f"DOK {k}": v for k, v in review["dok_counts"].items()}}))
        st.dataframe(
            pd.DataFrame([
                {
                    "Step": t["step_id"],
                    "Question": t["question"],
                    "Bloom": ("not about the material" if t["bloom"] == NOT_CONTENT else t["bloom"]) or "not tagged",
                    "DOK": t["dok"] if t["dok"] is not None else "",
                }
                for t in turns
            ]),
            hide_index=True, use_container_width=True,
        )

    st.download_button(
        "Download review file", data=json.dumps(review, indent=2, ensure_ascii=False), file_name=result["saved"],
        mime="application/json", key=f"review_dl_{result['file']}",
    )


def judge_review_page(
    project_root: Path,
    judge_model: str,
    inbox_dir: Optional[Path] = None,
    review_dir: Optional[Path] = None,
    chat_factory: Callable[[str], JudgeChat] = make_judge_chat,
) -> None:
    project_root = Path(project_root)
    inbox_dir = Path(inbox_dir) if inbox_dir else project_root / "submissions"
    review_dir = Path(review_dir) if review_dir else project_root / "exports" / "reviews"

    st.subheader("Judge Review")
    page_guide(st, "Judge Review")
    st.info(ADVISORY_NOTE)
    if not judge_model or judge_model == NO_MODEL:
        st.error("Choose a judge model in the sidebar. No model is installed or reachable.")
        return
    st.markdown(f"Judge model: **{model_label(judge_model)}**. Change it in the sidebar.")
    cloud_confirmed = True
    if is_cloud_model(judge_model):
        st.warning(CLOUD_NOTE)
        cloud_confirmed = st.checkbox(CLOUD_CONFIRM, key="review_cloud_ok")

    uploads = st.file_uploader("Add students' turn-in files (.zip)", type=["zip"], accept_multiple_files=True)
    if uploads:
        inbox_dir.mkdir(parents=True, exist_ok=True)
        for upload in uploads:
            target, data = inbox_dir / _safe_name(upload.name), upload.getvalue()
            # Streamlit reruns this on every click; only write a file that is new or different.
            if not target.exists() or target.read_bytes() != data:
                target.write_bytes(data)

    files: List[Path] = sorted(inbox_dir.glob("*.zip"), key=lambda p: p.stat().st_mtime, reverse=True) if inbox_dir.is_dir() else []
    if not files:
        st.caption(f"No turn-in files yet. Upload them above, or copy them into {inbox_dir}.")
        return
    st.multiselect("Turn-in files", [p.name for p in files], key="review_files")

    if st.button("Run judge review", type="primary", disabled=not cloud_confirmed):
        chosen = [p for p in files if p.name in st.session_state.get("review_files", [])]
        if not chosen:
            st.session_state["review_results"] = []
            st.error("Choose at least one turn-in file.")
        else:
            exercises = list_exercises(project_root / "data" / "exercises")
            taxonomy = load_taxonomy(project_root / "data" / "taxonomy" / "bloom_dok.json")
            chat = chat_factory(judge_model)
            results = []
            with st.status("Reviewing turn-in files", expanded=True) as status:
                for path in chosen:
                    status.write(f"**{path.name}**")
                    results.append(_review_one(path, exercises, chat, judge_model, taxonomy, review_dir, status.write))
                status.update(label="Review finished", state="complete", expanded=False)
            st.session_state["review_results"] = results

    for result in st.session_state.get("review_results", []):
        st.divider()
        if "error" in result:
            st.error(result["error"])
        else:
            _show_review(result)
