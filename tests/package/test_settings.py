import copy
from pathlib import Path

import pytest

from core.lab.exercise import list_exercises, load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.package.settings import (
    LabSettings, from_dict, ladder_for, load_settings, save_settings, to_dict, visible_exercises,
)
from core.tutor.agent import TutorAgent
from core.tutor.ladder import PRESETS, LadderConfig

ROOT = Path(__file__).resolve().parents[2]
EXERCISES = list_exercises(ROOT / "data/exercises")
GRADED = "credential_theft_vpn_siem"


def test_default_settings_round_trip_and_change_nothing():
    settings = from_dict(to_dict(LabSettings()))
    assert settings == LabSettings() and settings.ladders == PRESETS
    assert (settings.track, settings.audience, settings.allow_cloud_models, settings.require_practice) == (
        "both", "student_chooses", True, False)
    assert [ex.id for ex in visible_exercises(EXERCISES, settings)] == [ex.id for ex in EXERCISES]


def _with(**changes):
    data = to_dict(LabSettings())
    data.update(changes)
    return data


def _ladder(unlocks, style="concise"):
    return {"ladders": {"college": {"unlocks": unlocks, "hint_style": style}}}


GOOD = [[1, 60], [2, 180], [3, 300], [4, 480], [5, 600]]


@pytest.mark.parametrize("data, field", [
    (_with(track="networking"), "track"),
    (_with(audience="kindergarten"), "audience"),
    (_with(allow_cloud_models="yes"), "allow_cloud_models"),
    (_with(require_practice=1), "require_practice"),
    (_with(exercise_ids="all"), "exercise_ids"),
    (_with(exercise_ids=[1, 2]), "exercise_ids"),
    (_with(title=5), "title"),
    (_with(ladders={"grad_school": {}}), "ladders"),
    (_with(**_ladder(GOOD[:4])), "ladders.college"),
    (_with(**_ladder([[1, 60], [2, 180], [3, 120], [4, 480], [5, 600]])), "level 3"),
    (_with(**_ladder([[2, 60], [1, 180], [3, 300], [4, 480], [5, 600]])), "level 2"),
    (_with(**_ladder([[1, -5], [2, 180], [3, 300], [4, 480], [5, 600]])), "level 1"),
    (_with(**_ladder([[1, "60"], [2, 180], [3, 300], [4, 480], [5, 600]])), "level 1"),
    (_with(**_ladder([[1, 60.5], [2, 180], [3, 300], [4, 480], [5, 600]])), "level 1"),
    (_with(**_ladder(GOOD, style="shouty")), "hint_style"),
    ("not a dict", "settings"),
])
def test_bad_settings_are_refused_naming_the_field(data, field):
    with pytest.raises(ValueError, match=field):
        from_dict(data)


def test_saved_settings_load_back(tmp_path):
    fast = LadderConfig("high_school", ((1, 10), (1, 20), (2, 30), (2, 40), (3, 50)), "elaborate")
    settings = LabSettings(title="Period 3", track="cyber", audience="high_school", allow_cloud_models=False,
                           require_practice=True, exercise_ids=[GRADED], package_hash="abc",
                           ladders={**PRESETS, "high_school": fast})
    save_settings(tmp_path, settings)
    loaded, warning = load_settings(tmp_path)
    assert warning is None and loaded == settings and ladder_for(loaded, "high_school") == fast
    assert not list(tmp_path.glob("*.tmp"))


def test_a_missing_file_means_defaults_and_no_warning(tmp_path):
    assert load_settings(tmp_path) == (LabSettings(), None)


@pytest.mark.parametrize("content", ["{ not json", '{"track": "networking"}', "[]", ""])
def test_a_damaged_file_means_defaults_and_a_warning(tmp_path, content):
    (tmp_path / "lab_settings.json").write_text(content, encoding="utf-8")
    settings, warning = load_settings(tmp_path)
    assert settings == LabSettings(allow_cloud_models=False, require_privacy_ack=True) and "standard settings are in use" in warning


def test_invalid_settings_are_never_written(tmp_path):
    bad = LabSettings(track="networking")
    with pytest.raises(ValueError):
        save_settings(tmp_path, bad)
    assert not list(tmp_path.iterdir())


def test_track_and_exercise_choice_decide_what_is_offered():
    it = visible_exercises(EXERCISES, LabSettings(track="it"))
    cyber = visible_exercises(EXERCISES, LabSettings(track="cyber"))
    assert it and {ex.track for ex in it} == {"it"} and {ex.track for ex in cyber} == {"cyber"}
    assert len(it) + len(cyber) == len(EXERCISES) == len(visible_exercises(EXERCISES, LabSettings(track="both")))
    assert visible_exercises(EXERCISES, LabSettings(track="it", exercise_ids=[GRADED])) == []  # a Cyber exercise on the IT track
    chosen = visible_exercises(EXERCISES, LabSettings(exercise_ids=[GRADED]))
    assert {ex.id for ex in chosen} == {GRADED, "siem_basics_practice"}          # its practice comes with it
    assert [ex.id for ex in visible_exercises(EXERCISES, LabSettings(exercise_ids=["siem_basics_practice"]))] == ["siem_basics_practice"]
    assert visible_exercises(EXERCISES, LabSettings(exercise_ids=["not_installed"])) == []


def _session(tmp_path, audience, **kwargs):
    ex = load_exercise(ROOT / f"data/exercises/{GRADED}.json")
    now = [0.0]
    s = LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "Hm?", lambda q: []),
                         SessionLog.create(tmp_path, "s-1"), "s-1", audience, "m", clock=lambda: now[0], **kwargs)
    return s, now


def test_a_custom_ladder_and_the_package_hash_reach_the_session(tmp_path):
    fast = LadderConfig("college", ((1, 5), (1, 5), (1, 5), (1, 5), (9, 9)), "concise")
    s, now = _session(tmp_path, "college", ladder=fast, package_hash="pkg-123")
    s.submit("web only")
    now[0] = 10.0
    assert s.ask_tutor("help").level == 4
    start = read_session(s.log.path)[0]
    assert start["package_hash"] == "pkg-123" and start["audience"] == "college"
    preset, now2 = _session(tmp_path / "b", "college")
    preset.submit("web only")
    now2[0] = 10.0
    assert preset.ask_tutor("help").level == 0 and read_session(preset.log.path)[0]["package_hash"] is None


def test_the_audience_changes_hints_only_never_the_simulator_or_the_checks(tmp_path):
    college, _ = _session(tmp_path / "c", "college")
    school, _ = _session(tmp_path / "h", "high_school")
    query = "search index=vpn user=jlee | stats count by src_ip"
    assert college.run_query(query).rows == school.run_query(query).rows
    for answer in ("web only", "web vpn auth fileshare", "nope", "185.199.111.42"):
        a, b = college.submit(answer), school.submit(answer)
        assert (a.accepted, a.message) == (b.accepted, b.message)
    assert college.exercise is not school.exercise and copy.deepcopy(college.exercise) == school.exercise
    assert college.step.id == school.step.id
