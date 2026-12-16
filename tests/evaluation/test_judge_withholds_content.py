"""What an agent read is shown to the instructor but never sent to the judge model."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))  # the lab tests' made-up worlds are reused here

from test_agent_console import HOSTILE_TEXT  # noqa: E402
from test_tool_sections_7a import BOTH, _exercise, project, start  # noqa: F401

from core.evaluation.evidence import step_evidence
from core.evaluation.judge import WITHHELD, build_judge_messages, withheld_from_judge
from core.lab.session_log import read_session

CRITERION = {"id": "c", "description": "Did they investigate?", "levels": [{"score": 0, "descriptor": "no"}, {"score": 1, "descriptor": "yes"}]}


def test_the_rule_matches_show_content_in_any_case_and_spacing():
    for text in ("show content c-hostile", "SHOW   Content c-hostile", "  show\tcontent"):
        assert withheld_from_judge({"tool": "agent", "command": text})
    assert not withheld_from_judge({"tool": "agent", "command": "show call k7"})
    assert not withheld_from_judge({"tool": "agent", "command": "show contents x"})
    assert not withheld_from_judge({"tool": "tickets", "command": "show content c-hostile"})
    assert not withheld_from_judge({"tool": "agent"})


def test_the_judge_never_sees_the_content_and_instructor_review_does(project):  # noqa: F811
    s = start(project, _exercise(BOTH))
    assert HOSTILE_TEXT in s.run_tool("agent", "show content c-hostile").text
    s.run_tool("agent", "show call k7")
    s.submit("yes")
    steps = step_evidence(read_session(s.log.path), s.exercise)
    shown = [c for c in steps["s1"].commands if c["command"] == "show content c-hostile"]
    assert HOSTILE_TEXT[:40] in shown[0]["output"]  # Instructor Review prints this
    user = build_judge_messages(CRITERION, list(steps.values()))[1]["content"]
    assert HOSTILE_TEXT[:40] not in user and "show content c-hostile" in user and WITHHELD in user
    assert WITHHELD == "[content the agent read: withheld from the judge]"
    assert user.count(WITHHELD) == 1  # only the one command was withheld; "show call" prints are not judged either way
