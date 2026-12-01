"""Content packages that carry a patch, a device management or a change request exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

PATCH, PATCH_PRACTICE, PATCH_WORLD = "patch_rollout_three_tickets", "patch_basics_practice", "worlds/patch_rollout_surveyors/world.json"
MDM, MDM_PRACTICE, MDM_WORLD = "device_requests_mdm", "mdm_basics_practice", "worlds/device_requests_homecare/world.json"
CHANGE, CHANGE_WORLD = "change_request_no_fix", "worlds/change_request_printworks/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


@pytest.mark.parametrize("graded, practice, world, sections", [
    (PATCH, PATCH_PRACTICE, PATCH_WORLD, ("patch", "tickets")), (MDM, MDM_PRACTICE, MDM_WORLD, ("mdm", "tickets")),
    (CHANGE, PATCH_PRACTICE, CHANGE_WORLD, ("patch", "tickets"))])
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


def _patch(change, world=PATCH_WORLD):
    return lambda f, m: _json(f, world, lambda s: change(s["patch"]))


def _mdm(change):
    return lambda f, m: _json(f, MDM_WORLD, lambda s: change(s["mdm"]))


def _tickets(world, change):
    return lambda f, m: _json(f, world, lambda s: change(s["tickets"]))


def _key(exercise, step, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


BAD = {
    "the patch world has no patch section": (PATCH, lambda f, m: _json(f, PATCH_WORLD, lambda s: s.pop("patch"))),
    "the device world has no mdm section": (MDM, lambda f, m: _json(f, MDM_WORLD, lambda s: s.pop("mdm"))),
    "the change request world has no patch section": (CHANGE, lambda f, m: _json(f, CHANGE_WORLD, lambda s: s.pop("patch"))),
    "a machine is in a ring that is not there": (PATCH, _patch(lambda p: p["machines"][3].update(ring="Basement"))),
    "a machine has a patch the section does not list": (PATCH, _patch(lambda p: p["machines"][0]["installed"].append("KB9999999"))),
    "a patch requires itself": (PATCH, _patch(lambda p: p["patches"][2].update(requires=[p["patches"][2]["id"]]))),
    "a ring with a window has no window": (PATCH, _patch(lambda p: p["rings"][3].pop("window"))),
    "the Verify time is before now": (PATCH, _patch(lambda p: p.update(after="2026-11-12 09:00:00"))),
    "too many machines": (PATCH, _patch(lambda p: p.update(machines=p["machines"] + [dict(p["machines"][0], name=f"X{i}") for i in range(200)]))),
    "a ticket follow-up depends on a machine that is not there": (PATCH, _tickets(PATCH_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"patch_apps_working": ["NOBODY"]}}))),
    "a ticket follow-up depends on a tool the world does not have": (PATCH, _tickets(PATCH_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"mdm_wiped": ["H-0054"]}}))),
    "a patch check names a machine that is not there": (PATCH, _key(PATCH, "s5_fix", lambda c: c.update(patch_unchanged=["NOBODY"]))),
    "a patch check names a ring that is not there": (PATCH, _key(PATCH, "s5_fix", lambda c: c.update(patch_ring=[["FS-01", ["Basement"]]]))),
    "a device check in an exercise with no device console": (PATCH, _key(PATCH, "s5_fix", lambda c: c.update(mdm_wiped=["H-0054"]))),
    "a patch check in the change request, whose world has no such machine": (CHANGE, _key(CHANGE, "s5_triage", lambda c: c.update(
        patch_unchanged=["FS-01"]))),
    "a device belongs to a user who is not there": (MDM, _mdm(lambda d: d["devices"][0].update(user="nobody@brightwellcare.example"))),
    "two devices share a serial number": (MDM, _mdm(lambda d: d["devices"][1].update(serial=d["devices"][0]["serial"]))),
    "a device has a profile for another platform": (MDM, _mdm(lambda d: d["devices"][0].update(profiles=["Field-Android"]))),
    "a device last checked in after now": (MDM, _mdm(lambda d: d["devices"][0].update(last_checkin="2026-11-25 12:00:00"))),
    "an exemption is from a policy that is not there": (MDM, _mdm(lambda d: d["exemptions"][0].update(policy="Nothing"))),
    "a device check names a device that is not there": (MDM, _key(MDM, "s5_fix", lambda c: c.update(mdm_wiped=["H-9999"]))),
    "a device check names a name two devices share": (MDM, _key(MDM, "s5_fix", lambda c: c.update(mdm_wiped=["Nia-Phone"]))),
    "a device check names a profile that is not there": (MDM, _key(MDM, "s5_fix", lambda c: c.update(mdm_profiles=[["H-0077", ["Nothing"]]]))),
    "a ticket follow-up depends on a device that is not there": (MDM, _tickets(MDM_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"mdm_wiped": ["H-9999"]}}))),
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
    package = rewrite(build(instructor, ids=(PATCH,)), BAD["a ticket follow-up depends on a tool the world does not have"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="mdm_wiped"):
        read_package(package)
