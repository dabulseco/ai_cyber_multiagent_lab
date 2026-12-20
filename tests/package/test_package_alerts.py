"""Content packages that carry the alert queue exercises."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

GRADED, PRACTICE = "alert_queue_morning", "alerts_basics_practice"
GRADED_WORLD, PRACTICE_WORLD = "worlds/alert_queue_vets/world.json", "worlds/alerts_practice_museum/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


def test_the_graded_lab_travels_with_its_world_its_events_and_its_practice(instructor, tmp_path):
    info = read_package(build(instructor, ids=(GRADED,)))
    assert sorted(info.exercise_ids) == sorted([PRACTICE, GRADED])
    assert {GRADED_WORLD, PRACTICE_WORLD, "worlds/alert_queue_vets/events.csv", "worlds/alerts_practice_museum/events.csv"} <= set(info.files)
    student = tmp_path / "student"
    install_package(build(instructor, ids=(GRADED,)), student, now=at(1))
    for name in (GRADED, PRACTICE):
        exercise = load_exercise(student / "data" / "exercises" / f"{name}.json")
        loaded = World.load(student / "data" / "worlds" / exercise.world)
        assert exercise.track == "cyber" and loaded.alerts is not None and exercise_fits_world(exercise, loaded) is None
    assert len(World.load(student / "data" / "worlds" / "alert_queue_vets").alerts.alerts) == 18


def test_the_practice_travels_alone(instructor, tmp_path):
    info = read_package(build(instructor, ids=(PRACTICE,)))
    assert info.exercise_ids == [PRACTICE] and PRACTICE_WORLD in info.files and GRADED_WORLD not in info.files


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _alerts(change, world=GRADED_WORLD, exercise=GRADED):
    return exercise, lambda f, m: _json(f, world, lambda s: change(s["alerts"]))


def _key(step, change, exercise=GRADED):
    return exercise, lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


def _followup(when):
    return _alerts(lambda a: a["followups"][0].update(when=when))


BAD = {
    "the graded world has no alerts section": (GRADED, lambda f, m: _json(f, GRADED_WORLD, lambda s: s.pop("alerts"))),
    "the practice world has no alerts section": (PRACTICE, lambda f, m: _json(f, PRACTICE_WORLD, lambda s: s.pop("alerts"))),
    "an alert names a rule that is not there": _alerts(lambda a: a["alerts"][3].update(rule="Nothing")),
    "an alert has a severity the queue does not know": _alerts(lambda a: a["alerts"][0].update(severity="urgent")),
    "an alert's time cannot be read": _alerts(lambda a: a["alerts"][0].update(time="Tuesday morning")),
    "two alerts share an id": _alerts(lambda a: a["alerts"][1].update(id=a["alerts"][0]["id"])),
    "two rules share a name": _alerts(lambda a: a["rules"][1].update(name=a["rules"][0]["name"].upper())),
    "a rule says nothing about what it counts": _alerts(lambda a: a["rules"][0].update(counts="")),
    "too many alerts": _alerts(lambda a: a.update(alerts=a["alerts"] + [dict(a["alerts"][0], id=f"X-{i}") for i in range(200)])),
    "too many follow-ups": _alerts(lambda a: a.update(followups=a["followups"] * 2)),
    "a follow-up quotes an alert that is not there": _alerts(lambda a: a["followups"][0].update(quote="A-999")),
    "a follow-up depends on an alert that is not there": _followup({"not_met": {"alerts_not_closed": ["A-999"]}}),
    "a follow-up depends on a tool the world does not have": _followup({"met": {"dir_disabled": ["m.osei"]}}),
    "a follow-up has no event text": _alerts(lambda a: a["followups"][0]["event"].update(text="")),
    "a queue check names an alert that is not there": _key("s3_decide", lambda c: c.update(alerts_not_closed=["A-999"])),
    "a decision check names a decision the queue does not have": _key("s3_decide", lambda c: c.update(
        alerts_decided=[["A-106", ["ignored"]]])),
    "a case of one alert": _key("s5_case", lambda c: c.update(alerts_grouped=["A-106"])),
    "a practice check names an alert of the graded world": _key("p16_link", lambda c: c.update(alerts_grouped=["A-106", "A-107"]),
                                                                 exercise=PRACTICE),
    "a graded exercise that drops the queue from its tools": (GRADED, lambda f, m: _json(
        f, f"exercises/{GRADED}.json", lambda d: d.update(tools=["siem", "response"]))),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_package_with_a_broken_alert_exercise_installs_nothing(instructor, tmp_path, case):
    exercise, change = BAD[case]
    package = rewrite(build(instructor, ids=(exercise,)), change, fix_manifest=True)
    student = tmp_path / "student"
    shutil.copytree(ROOT / "data" / "exercises", student / "data" / "exercises")
    before = snapshot(student)
    with pytest.raises(ValueError):
        install_package(package, student)
    assert snapshot(student) == before


def test_the_refusal_says_what_is_wrong(instructor):
    package = rewrite(build(instructor, ids=(GRADED,)), BAD["a follow-up depends on a tool the world does not have"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="dir_disabled"):
        read_package(package)
