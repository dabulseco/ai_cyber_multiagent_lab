"""Content packages that carry a connected apps exercise, on a small made-up world."""
import copy
import json
import sys
from pathlib import Path

import pytest
from test_bundle import at, build, rewrite, snapshot

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
from test_apps_console import MAILBOXES, SUPPLIER_RANGE  # noqa: E402
from test_apps_console import spec as apps_spec  # noqa: E402

from core.lab.exercise import exercise_fits_world, load_exercise  # noqa: E402
from core.lab.world import World  # noqa: E402
from core.package.bundle import install_package, read_package  # noqa: E402

EXERCISE, WORLD = "apps_small", "worlds/apps_small_world/world.json"
APPS = apps_spec()
APPS["followups"].pop()  # the last one reads the firewall, and this world has no network
CHECK = {"app_keys_removed": [["LoadPlan", ["k2"]]], "app_permissions_removed": [["LoadPlan", [MAILBOXES]]],
         "apps_restricted": [["LoadPlan", SUPPLIER_RANGE]], "app_work_done": ["LoadPlan"]}


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    (root / "data" / "exercises").mkdir(parents=True)
    world = root / "data" / "worlds" / "apps_small_world"
    world.mkdir(parents=True)
    (world / "events.csv").write_text("timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    (world / "world.json").write_text(json.dumps({"id": "apps_small_world", "events_file": "events.csv", "apps": APPS}), encoding="utf-8")
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    steps = [("s1", "detect", "fact"), ("s2", "defend", "action"), ("s3", "verify", "fact")]
    exercise = {
        "id": EXERCISE, "title": "Apps On A Small World", "track": "cyber", "tool": "apps", "scenario_id": "x",
        "world": "apps_small_world", "mode": "graded", "tools": ["apps"],
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []}, "answer_key": {sid: dict(key) for sid, _, _ in steps},
    }
    exercise["answer_key"]["s2"]["state_check"] = copy.deepcopy(CHECK)
    (root / "data" / "exercises" / f"{EXERCISE}.json").write_text(json.dumps(exercise), encoding="utf-8")
    return root


def test_an_apps_exercise_travels_with_its_world_and_comes_out_the_same(instructor, tmp_path):
    package = build(instructor, ids=(EXERCISE,))
    info = read_package(package)
    assert info.exercise_ids == [EXERCISE] and {WORLD, "worlds/apps_small_world/events.csv"} <= set(info.files)
    student = tmp_path / "student"
    install_package(package, student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{EXERCISE}.json")
    world = World.load(student / "data" / "worlds" / exercise.world)
    assert exercise.tools == ["apps"] and world.apps is not None and exercise_fits_world(exercise, world) is None
    sent = World.load(instructor / "data" / "worlds" / "apps_small_world")
    assert world.snapshot() == sent.snapshot() and world.apps.items() == sent.apps.items()
    assert [s.id for s in world.apps.signins] == ["S-101", "S-102", "S-201", "S-103", "S-104"]
    assert json.loads((student / "data" / "worlds" / "apps_small_world" / "world.json").read_text(encoding="utf-8"))["apps"] == APPS


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _apps(change):
    return lambda f, m: _json(f, WORLD, lambda s: change(s["apps"]))


def _key(change):
    return lambda f, m: _json(f, f"exercises/{EXERCISE}.json", lambda d: change(d["answer_key"]["s2"]["state_check"]))


BAD_SECTION = {
    "the section is not a set of parts": lambda f, m: _json(f, WORLD, lambda s: s.update(apps=["LoadPlan"])),
    "an app holds a permission the service does not have": _apps(lambda a: a["apps"][1]["permissions"].append("launch the vans")),
    "a sign-in uses a key its app does not have": _apps(lambda a: a["signins"][1].update(key="main")),
    "a sign-in comes from no address": _apps(lambda a: a["signins"][1].update(address="the depot")),
    "an activity line follows a sign-in that is not there": _apps(lambda a: a["activity"][1].update(signin="S-999")),
    "the days kept are missing": _apps(lambda a: a.pop("keeps_days")),
    "verify has no time": _apps(lambda a: a["verify"].pop("time")),
    "an attempt names a key nobody has made by then": _apps(lambda a: a["verify"]["attempts"][0].update(key="stolen:k3")),
    "an attempt names its key without saying whose copy": _apps(lambda a: a["verify"]["attempts"][0].update(key="k1")),
    "a restriction that is no range": _apps(lambda a: a["apps"][0].update(restricted_to="10.0.0.0/33")),
    "a follow-up reads a check of this console that names nothing": _apps(lambda a: a["followups"][0].update(
        when={"met": {"apps_on": ["Ghost"]}})),
    "a follow-up reads the firewall on a world with no network": _apps(lambda a: a["followups"][0].update(
        when={"met": {"exposure_closed": [["tcp", "10.0.0.5", "203.0.113.9", 443]]}})),
    "too many sign-ins": _apps(lambda a: a.update(signins=[dict(a["signins"][1], id=f"X-{n}") for n in range(601)])),
    "too many apps": _apps(lambda a: a["apps"].extend(dict(a["apps"][2], name=f"extra{n}") for n in range(18))),
    "too many attempts": _apps(lambda a: a["verify"]["attempts"].extend(dict(a["verify"]["attempts"][0], id=f"X-{n}") for n in range(26))),
    "a text longer than a text may be": _apps(lambda a: a["apps"][0].update(purpose="p" * 401)),
}
BAD_FIT = {
    "the world has no apps section": lambda f, m: _json(f, WORLD, lambda s: s.pop("apps")),
    "a key check names a key that is not there": _key(lambda c: c.update(app_keys_removed=[["LoadPlan", ["k9"]]])),
    "a permission check names a permission the app never asked for": _key(
        lambda c: c.update(app_permissions_removed=[["LoadPlan", ["send mail"]]])),
    "a restriction check names every address": _key(lambda c: c.update(apps_restricted=[["LoadPlan", "0.0.0.0/0"]])),
    "the work check names an app with no work": _key(lambda c: c.update(app_work_done=["OldPoll"])),
    "a mark check names a sign-in older than the console keeps": _key(lambda c: c.update(signins_marked_outside=["S-090"])),
    "an attempt check names a piece of work": _key(lambda c: c.update(app_attempts_stopped=["W-1"])),
    "the exercise drops the apps console from its tools": lambda f, m: _json(
        f, f"exercises/{EXERCISE}.json", lambda d: d.update(tools=["siem"])),
}


@pytest.mark.parametrize("case", sorted(BAD_SECTION))
def test_a_malformed_or_oversized_apps_section_installs_nothing_and_says_why(instructor, tmp_path, case):
    package = rewrite(build(instructor, ids=(EXERCISE,)), BAD_SECTION[case], fix_manifest=True)
    student = tmp_path / "student"
    student.mkdir()
    before = snapshot(student)
    with pytest.raises(ValueError, match=r"cannot be loaded: apps: "):
        install_package(package, student)
    assert snapshot(student) == before
    with pytest.raises(ValueError, match=r"cannot be loaded: apps: "):
        read_package(package)


@pytest.mark.parametrize("case", sorted(BAD_FIT))
def test_an_exercise_that_needs_what_its_world_lacks_installs_nothing(instructor, tmp_path, case):
    package = rewrite(build(instructor, ids=(EXERCISE,)), BAD_FIT[case], fix_manifest=True)
    student = tmp_path / "student"
    student.mkdir()
    before = snapshot(student)
    with pytest.raises(ValueError, match="apps|app_|signins_"):
        install_package(package, student)
    assert snapshot(student) == before
