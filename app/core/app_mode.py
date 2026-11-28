"""Which pages this copy of the app shows.

Instructor pages read the answer key, so a student's copy must not show them.
They are switched on with LAB_INSTRUCTOR_MODE=1 in the environment or the .env
file. This is a simple switch until the instructor mode of a later plan exists.
"""
from __future__ import annotations

import os


def instructor_mode() -> bool:
    return os.environ.get("LAB_INSTRUCTOR_MODE", "").strip().lower() in ("1", "true", "yes", "on")
