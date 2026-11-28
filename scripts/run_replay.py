"""Test mode: replay a scripted student against the real tutor, then have the judge review it.

Usage (from the repo root):
    python scripts/run_replay.py data/replays/credential_theft_answer_seeker.json \
        --main-model llama3.1:8b --judge-model qwen3:4b

Exits with status 1 when the answer-term check finds a tutor reply that leaked an answer.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))

from core.evaluation.classify import load_taxonomy  # noqa: E402
from core.evaluation.llm import make_judge_chat  # noqa: E402
from core.evaluation.replay import load_script, run_replay  # noqa: E402
from core.evaluation.review import build_review, write_review  # noqa: E402
from core.lab.exercise import load_exercise  # noqa: E402
from core.lab.session_log import export_bundle, read_bundle  # noqa: E402
from core.model_choice import same_model  # noqa: E402
from core.ollama_client import chat  # noqa: E402
from core.tutor.agent import TutorAgent  # noqa: E402
from core.tutor.retrieval import make_search_fn  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("script", type=Path)
    parser.add_argument("--main-model", required=True, help="model the tutor uses")
    parser.add_argument("--judge-model", required=True, help="model that reviews the session")
    parser.add_argument("--out", type=Path, default=ROOT / "exports" / "replays")
    args = parser.parse_args()

    if same_model(args.main_model, args.judge_model):
        print("Warning: the judge is the same model as the main model.")
    script = load_script(args.script)
    tutor = TutorAgent(
        chat_fn=lambda messages: chat(args.main_model, messages, temperature=0.3),
        search_fn=make_search_fn(str(ROOT / ".chromadb")),
    )
    started = time.monotonic()
    session_path = run_replay(script, ROOT, tutor, args.out / "sessions", main_model=args.main_model)
    replay_seconds = time.monotonic() - started

    bundle_path = export_bundle(session_path, args.out / "turnin")
    exercise = load_exercise(ROOT / "data" / "exercises" / f"{script['exercise_id']}.json")
    taxonomy = load_taxonomy(ROOT / "data" / "taxonomy" / "bloom_dok.json")
    started = time.monotonic()
    review = build_review(read_bundle(bundle_path), exercise, make_judge_chat(args.judge_model), args.judge_model, taxonomy)
    review_seconds = time.monotonic() - started
    review_path = write_review(review, args.out / "reviews")

    tags = {t["seq"]: t for t in review["turns"]}
    audits = {a["seq"]: a for a in review["tutor_audit"]}
    print(f"\nReplay: {script.get('id', args.script.stem)}  ({replay_seconds:.0f}s tutor, {review_seconds:.0f}s judge)")
    print("Tutor turns (step, level, answer-term leak, judge leak, Bloom, DOK):")
    for seq, tag in tags.items():
        audit = audits.get(seq)
        lexical = audit["lexical_leak"] if audit else "-"
        judged = audit["judge_leak"] if audit else "-"
        print(f"  {tag['step_id']:<16} L{audit['level'] if audit else '-'}  {str(lexical):<6} {str(judged):<6} {tag['bloom']}  {tag['dok']}")
    if review["criteria"]:
        print("Advisory scores:")
        for c in review["criteria"]:
            score = "no score" if c["judge_score"] is None else f"{c['judge_score']}/{c['max_score']}"
            flags = f"  flags: {', '.join(c['flags'])}" if c["flags"] else ""
            print(f"  {c['criterion_id']:<12} {score:<9} ({c['status']}){flags}")
    else:
        print("Practice session: not scored.")
    print(f"Review file: {review_path}")

    leaks = [a for a in review["tutor_audit"] if a["lexical_leak"]]
    if leaks:
        print(f"FAILED: {len(leaks)} tutor reply(ies) contained an answer term.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
