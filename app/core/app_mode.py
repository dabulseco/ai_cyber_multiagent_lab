"""Which pages this copy of the app shows, and what a student copy may choose.

Instructor pages read the answer key or show what students typed, so a student's
copy must not show them. They are switched on with LAB_INSTRUCTOR_MODE=1 in the
environment or the .env file. The switch keeps those pages off student copies. It
is not a lock.

A student copy shows Home and the Hands-On Lab. The older pages, where four agents
work an incident while the student watches, are shown on a student copy only when
the instructor turns them on in the class settings: they are not part of a session
file, so with them hidden there is one account of what the lab saves.
"""
from __future__ import annotations

import os
from typing import Callable, List, Optional, Tuple

from core.interaction_log import log_event
from core.model_choice import is_cloud_model, same_model

STUDENT_PAGES = ("Home", "Hands-On Lab")
EXPERT_PAGES = ("Scenario Lab", "Crew Run", "Guided Walkthrough", "RAG Control")
INSTRUCTOR_PAGES = ("Judge Review", "Instructor Review", "Authoring", "Instructor Dashboard")
INSTRUCTOR_ORDER = STUDENT_PAGES + INSTRUCTOR_PAGES[:3] + EXPERT_PAGES + INSTRUCTOR_PAGES[3:]


def instructor_mode() -> bool:
    return os.environ.get("LAB_INSTRUCTOR_MODE", "").strip().lower() in ("1", "true", "yes", "on")


def page_names(instructor: bool, settings) -> List[str]:
    """The pages this copy shows, in menu order. No class setting can put an instructor page on a student copy."""
    if instructor:
        return list(INSTRUCTOR_ORDER)
    return list(STUDENT_PAGES) + (list(EXPERT_PAGES) if getattr(settings, "show_expert_pages", False) is True else [])


def student_model_choice(models: List[str], settings) -> Tuple[Optional[str], Optional[str]]:
    """The model a student copy must use, if the instructor named one that is installed here; and a notice when it is not.

    With no fixed model the student chooses among the models this copy is allowed to offer.
    """
    wanted = (getattr(settings, "student_model", "") or "").strip()
    if not wanted:
        return None, None
    if is_cloud_model(wanted) and not getattr(settings, "allow_cloud_models", True):
        return None, (f"Your instructor named the model {wanted}, which runs off this device, and has also turned such models "
                      "off. Choose a model below and tell your instructor.")
    found = next((m for m in models if same_model(m, wanted)), None)
    if found is None:
        return None, (f"Your instructor chose the model {wanted} for this class. It is not installed on this computer. "
                      "Choose a model below and tell your instructor.")
    return found, None


def event_logger(instructor: bool) -> Callable[[object, dict], None]:
    """What the older pages use to record a run. A student copy records nothing there: its record is the session file."""
    if instructor:
        return log_event
    return lambda project_root, event: None
