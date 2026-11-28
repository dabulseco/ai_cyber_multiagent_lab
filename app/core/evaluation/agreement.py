"""How closely a judge model's advisory scores match the instructor's official scores.

Only criteria the instructor has scored are compared. A judge that gave no score
is counted on its own and is never treated as a zero.
"""
from __future__ import annotations

from typing import Dict, List

from core.evaluation.grading import current_scores


def pairs(rows) -> List[dict]:
    """One comparison per (session, criterion, review) where an official score exists."""
    found: List[dict] = []
    for row in rows:
        if row.duplicate_of is not None or row.mode == "practice":
            continue
        # Only scores entered for this exact version of the file are compared.
        official = {cid: e["score"] for cid, e in current_scores(row.grade, row.sha256).items() if e["score"] is not None}
        if not official:
            continue
        # One review per judge model: the latest one made on this version of the file.
        # Counting every re-run would give a session more weight each time it was re-run.
        latest: Dict[str, dict] = {}
        for review in row.reviews:  # oldest first
            if review.get("session_sha256") == row.sha256:
                latest[str(review.get("judge_model") or "")] = review
        for review in latest.values():
            for criterion in review.get("criteria", []):
                if not isinstance(criterion, dict) or not isinstance(criterion.get("criterion_id"), str):
                    continue
                if criterion["criterion_id"] not in official:
                    continue
                judge = criterion.get("judge_score")
                found.append({
                    "judge_model": str(review.get("judge_model") or ""),
                    "criterion_id": criterion["criterion_id"],
                    "official": official[criterion["criterion_id"]],
                    "judge": judge if type(judge) is int else None,
                    "max_score": criterion.get("max_score"),
                    "session": row.sha256,
                })
    return found


def summarise(found: List[dict], by: str = "judge_model") -> List[dict]:
    """Agreement per judge model (or per criterion), sorted by that name."""
    groups: Dict[str, List[dict]] = {}
    for pair in found:
        groups.setdefault(str(pair[by]), []).append(pair)
    summary = []
    for name in sorted(groups):
        scored = [p for p in groups[name] if p["judge"] is not None]
        item = {by: name, "sessions": len({p.get("session") for p in groups[name]}),
                "n": len(scored), "no_score": len(groups[name]) - len(scored),
                "exact_percent": None, "within_one_percent": None, "mean_difference": None}
        if scored:
            differences = [p["judge"] - p["official"] for p in scored]
            item["exact_percent"] = round(100 * sum(1 for d in differences if d == 0) / len(scored))
            item["within_one_percent"] = round(100 * sum(1 for d in differences if abs(d) <= 1) / len(scored))
            item["mean_difference"] = round(sum(differences) / len(scored), 2)
        summary.append(item)
    return summary
