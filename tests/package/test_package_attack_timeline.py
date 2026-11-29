"""Content packages that carry a mapping board or a timeline builder exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

ATTACK, ATTACK_PRACTICE, ATTACK_WORLD = "leaked_key_attack_mapping", "attack_basics_practice", "worlds/leaked_key_attack/world.json"
TIME, TIME_PRACTICE, TIME_WORLD = "insider_sabotage_timeline", "timeline_basics_practice", "worlds/sabotage_timeline/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


@pytest.mark.parametrize("graded, practice, world, section", [
    (ATTACK, ATTACK_PRACTICE, ATTACK_WORLD, "attack"), (TIME, TIME_PRACTICE, TIME_WORLD, "timeline")])
def test_an_exercise_travels_with_its_world_and_its_practice(instructor, tmp_path, graded, practice, world, section):
    info = read_package(build(instructor, ids=(graded,)))
    assert sorted(info.exercise_ids) == sorted([practice, graded]) and world in info.files
    student = tmp_path / "student"
    install_package(build(instructor, ids=(graded,)), student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{graded}.json")
    assert getattr(World.load(student / "data" / "worlds" / exercise.world), section) is not None


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _board(change):
    return lambda f, m: _json(f, ATTACK_WORLD, lambda s: change(s["attack"]))


def _timeline(change):
    return lambda f, m: _json(f, TIME_WORLD, lambda s: change(s["timeline"]))


def _key(exercise, step, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


BAD = {
    "the board world has no attack section": (ATTACK, lambda f, m: _json(f, ATTACK_WORLD, lambda s: s.pop("attack"))),
    "a technique is listed under a tactic that is not there": (ATTACK, _board(lambda a: a["techniques"][0].update(tactics=["flying"]))),
    "a technique has a malformed id": (ATTACK, _board(lambda a: a["techniques"][0].update(id="1595"))),
    "too many observations": (ATTACK, _board(lambda a: a.update(
        observations=[dict(a["observations"][0], id=f"X-{n}") for n in range(61)]))),
    "a follow-up names an observation that is not there": (ATTACK, _board(lambda a: a["followups"][0].update(
        when={"met": {"observations_not_attack": ["O-99"]}}))),
    "a check names a technique that is not in the catalogue": (ATTACK, _key(ATTACK, "s5_map", lambda c: c.update(
        observations_mapped=[["O-05", ["T9999"]]]))),
    "a check is not a list": (ATTACK, _key(ATTACK, "s5_map", lambda c: c.update(observations_not_attack="O-01"))),
    "a timeline check in a board exercise": (ATTACK, _key(ATTACK, "s5_map", lambda c: c.update(timeline_includes=["V-028"]))),
    "the timeline world has no timeline section": (TIME, lambda f, m: _json(f, TIME_WORLD, lambda s: s.pop("timeline"))),
    "a record has a time that is not a time": (TIME, _timeline(lambda t: t["records"][0].update(time="yesterday"))),
    "a record names a source that is not there": (TIME, _timeline(lambda t: t["records"][0].update(source="nowhere"))),
    "too many records": (TIME, _timeline(lambda t: t.update(records=[dict(t["records"][0], id=f"X-{n}") for n in range(5001)]))),
    "a check names a record that is not there": (TIME, _key(TIME, "s5_build", lambda c: c.update(timeline_includes=["Z-1"]))),
    "a clock check without a number": (TIME, _key(TIME, "s5_build", lambda c: c.update(clocks_corrected=[["dc", "UTC-10"]]))),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_package_with_a_broken_exercise_installs_nothing(instructor, tmp_path, case):
    graded, change = BAD[case]
    package = rewrite(build(instructor, ids=(graded,)), change, fix_manifest=True)
    student = tmp_path / "student"
    shutil.copytree(ROOT / "data" / "exercises", student / "data" / "exercises")
    before = snapshot(student)
    with pytest.raises(ValueError):
        install_package(package, student)
    assert snapshot(student) == before


def test_the_refusal_says_what_is_wrong(instructor):
    package = rewrite(build(instructor, ids=(TIME,)), BAD["a record has a time that is not a time"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="the time must look like"):
        read_package(package)
