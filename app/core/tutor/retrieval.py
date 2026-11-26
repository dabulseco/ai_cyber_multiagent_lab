"""Knowledge-base-first retrieval for the tutor.

The instructor's material is consulted first. Only when nothing in it is close
enough does the tutor fall back to the model's own knowledge.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional

DEFAULT_MAX_DISTANCE = 0.45  # cosine distance; smaller is closer


@dataclass
class KBResult:
    sufficient: bool
    hits: List[dict] = field(default_factory=list)
    best_distance: Optional[float] = None


def kb_first(
    query: str,
    search_fn: Callable[[str], List[dict]],
    max_distance: float = DEFAULT_MAX_DISTANCE,
) -> KBResult:
    """Search the instructor knowledge base and decide whether it answers the question."""
    try:
        raw = search_fn(query) or []
    except Exception:
        return KBResult(False, [], None)
    # Content flagged as a possible prompt injection is never given to the tutor.
    close = [h for h in raw if not h.get("flagged") and h.get("distance", 1e9) <= max_distance]
    close.sort(key=lambda h: h["distance"])
    if not close:
        return KBResult(False, [], None)
    return KBResult(True, close, close[0]["distance"])


def make_search_fn(db_dir: str, top_k: int = 4) -> Callable[[str], List[dict]]:
    """Bind scored retrieval to the instructor collection."""
    from core.rag import INSTRUCTOR_COLLECTION, retrieve_scored

    return lambda query: retrieve_scored(query, db_dir, INSTRUCTOR_COLLECTION, top_k)
