"""Content packages that carry a directory console or a ticket queue exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

ACCESS, ACCESS_PRACTICE, ACCESS_WORLD = "access_requests_directory", "directory_basics_practice", "worlds/access_requests_freight/world.json"
TRIAGE, TRIAGE_PRACTICE, TRIAGE_WORLD = "queue_triage_no_fix", "tickets_basics_practice", "worlds/queue_triage_college/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


@pytest.mark.parametrize("graded, practice, world, sections", [
    (ACCESS, ACCESS_PRACTICE, ACCESS_WORLD, ("directory", "tickets")), (TRIAGE, TRIAGE_PRACTICE, TRIAGE_WORLD, ("tickets",))])
def test_an_exercise_travels_with_its_world_and_its_practice(instructor, tmp_path, graded, practice, world, sections):
    info = read_package(build(instructor, ids=(graded,)))
    assert sorted(info.exercise_ids) == sorted([practice, graded]) and world in info.files
    student = tmp_path / "student"
    install_package(build(instructor, ids=(graded,)), student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{graded}.json")
    loaded = World.load(student / "data" / "worlds" / exercise.world)
    assert exercise.track == "it" and all(getattr(loaded, section) is not None for section in sections)


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _directory(change):
    return lambda f, m: _json(f, ACCESS_WORLD, lambda s: change(s["directory"]))


def _tickets(world, change):
    return lambda f, m: _json(f, world, lambda s: change(s["tickets"]))


def _key(exercise, step, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


def _step(exercise, index, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["steps"][index]))


BAD = {
    "the access world has no directory section": (ACCESS, lambda f, m: _json(f, ACCESS_WORLD, lambda s: s.pop("directory"))),
    "the triage world has no tickets section": (TRIAGE, lambda f, m: _json(f, TRIAGE_WORLD, lambda s: s.pop("tickets"))),
    "a group lists a member that is not there": (ACCESS, _directory(lambda d: d["groups"][0]["members"].append("nobody"))),
    "a user has an end date that is not a date": (ACCESS, _directory(lambda d: d["users"][0].update(expires="next week"))),
    "an event has a time that is not a time": (ACCESS, _directory(lambda d: d["events"][0].update(time="yesterday"))),
    "too many users": (ACCESS, _directory(lambda d: d.update(users=[dict(d["users"][1], sam=f"u{n}") for n in range(501)]))),
    "a directory follow-up locks something that is not a user": (ACCESS, _directory(lambda d: d["followups"][0].update(lock="LT-0147"))),
    "a ticket has a priority that does not exist": (TRIAGE, _tickets(TRIAGE_WORLD, lambda t: t["tickets"][0].update(priority="p0"))),
    "a ticket follow-up names a ticket that is not there": (TRIAGE, _tickets(TRIAGE_WORLD, lambda t: t["followups"][0].update(ticket="Q-999"))),
    "a ticket follow-up depends on a tool the world does not have": (TRIAGE, _tickets(TRIAGE_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"dir_unlocked": ["r.alvarez"]}}))),
    "a ticket follow-up depends on an account that is not there": (ACCESS, _tickets(ACCESS_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"dir_unlocked": ["nobody"]}}))),
    "a check names an account that is not there": (ACCESS, _key(ACCESS, "s5_fix", lambda c: c.update(dir_unlocked=["nobody"]))),
    "a check names a group that is not there": (ACCESS, _key(ACCESS, "s5_fix", lambda c: c.update(dir_members=[["No-Such-Group", "p.nair"]]))),
    "a check names a ticket that is not there": (TRIAGE, _key(TRIAGE, "s5_triage", lambda c: c.update(tickets_not_resolved=["Q-999"]))),
    "a directory check in an exercise with no directory console": (TRIAGE, _key(TRIAGE, "s5_triage", lambda c: c.update(dir_unlocked=["x"]))),
    "a step in a phase the IT track does not have": (TRIAGE, _step(TRIAGE, 1, lambda s: s.update(phase="investigate"))),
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
    package = rewrite(build(instructor, ids=(TRIAGE,)), BAD["a ticket follow-up depends on a tool the world does not have"][1],
                      fix_manifest=True)
    with pytest.raises(ValueError, match="dir_unlocked"):
        read_package(package)
