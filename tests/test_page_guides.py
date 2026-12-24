"""Every page in the menu opens with a box saying what the page is for and what to do next."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core.app_mode import INSTRUCTOR_ORDER
from core.page_guides import GUIDES

ROOT = Path(__file__).resolve().parents[1]
PURPOSE, NEXT = "What this page is for:", "Next step:"


def _has_guide(at, page):
    purpose, next_step = GUIDES[page]
    text = [m.value for m in at.markdown]
    return f"**{PURPOSE}** {purpose}" in text and f"**{NEXT}** {next_step}" in text


def test_every_page_in_the_menu_has_a_guide():
    assert set(INSTRUCTOR_ORDER) <= set(GUIDES)
    assert all(purpose.strip() and next_step.strip() for purpose, next_step in GUIDES.values())


@pytest.mark.parametrize("page", ["Scenario Lab", "Crew Run", "Guided Walkthrough", "RAG Control", "Instructor Dashboard"])
def test_the_older_pages_draw_their_guide(page):
    # These pages are lambdas inside main.py, which the test runner cannot open one by one.
    assert f'page_guide(st, "{page}")' in (ROOT / "app" / "main.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("instructor, page", [(False, "Home"), (True, "Home (older pages)")])
def test_home_shows_the_guide_for_its_copy(monkeypatch, instructor, page):
    # Set, not deleted: the app loads .env when it starts, which would put back a deleted variable.
    monkeypatch.setenv("LAB_INSTRUCTOR_MODE", "1" if instructor else "0")
    at = AppTest.from_file(str(ROOT / "app" / "main.py")).run(timeout=120)
    assert not at.exception and _has_guide(at, page)


def _page_app(call: str) -> str:
    return f"""
from pathlib import Path
import sys
sys.path.insert(0, r'{ROOT / "app"}')
ROOT = Path(r'{ROOT}')
{call}
"""


@pytest.mark.parametrize("page, call", [
    ("Hands-On Lab", "from lab_page import hands_on_lab_page\n"
                     "hands_on_lab_page(ROOT, str(Path(r'{tmp}') / 'chroma'), 'llama3.1:8b', log_dir=Path(r'{tmp}'), "
                     "export_dir=Path(r'{tmp}') / 'turnin')"),
    ("Judge Review", "from review_page import judge_review_page\n"
                     "judge_review_page(ROOT, 'No model found', inbox_dir=Path(r'{tmp}') / 'inbox', review_dir=Path(r'{tmp}') / 'reviews')"),
    ("Instructor Review", "from instructor_review_page import instructor_review_page\n"
                          "instructor_review_page(ROOT, inbox_dir=Path(r'{tmp}') / 'inbox', review_dir=Path(r'{tmp}') / 'reviews', "
                          "grade_dir=Path(r'{tmp}') / 'grades')"),
    ("Authoring", "from authoring_page import authoring_page\n"
                  "authoring_page(ROOT, str(Path(r'{tmp}') / 'chroma'), export_dir=Path(r'{tmp}') / 'packages')"),
])
def test_each_page_opens_with_its_guide(tmp_path, page, call):
    at = AppTest.from_string(_page_app(call.format(tmp=tmp_path))).run(timeout=60)
    assert not at.exception and _has_guide(at, page)
