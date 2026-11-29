"""Content packages that carry a scanner and firewall exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

GRADED, PRACTICE = "ot_exposure_scan_firewall", "network_basics_practice"
WORLD = "worlds/ot_ics_exposure/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


def test_a_network_exercise_travels_with_its_world_and_its_practice(instructor, tmp_path):
    info = read_package(build(instructor, ids=(GRADED,)))
    assert info.exercise_ids == [PRACTICE, GRADED]
    assert WORLD in info.files and "worlds/network_practice_clinic/world.json" in info.files
    student = tmp_path / "student"
    install_package(build(instructor, ids=(GRADED,)), student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{GRADED}.json")
    assert exercise.tools == ["scan", "firewall"]
    assert len(World.load(student / "data" / "worlds" / exercise.world).network.rules) == 7


def _world(files, change):
    spec = json.loads(files[WORLD])
    change(spec)
    files[WORLD] = json.dumps(spec).encode()


def _exercise(files, change):
    name = f"exercises/{GRADED}.json"
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


BAD = {
    "the world has no network": lambda f, m: _world(f, lambda s: s.pop("network")),
    "the network is not a network": lambda f, m: _world(f, lambda s: s.update(network=["x"])),
    "a rule has an unknown action": lambda f, m: _world(f, lambda s: s["network"]["rules"][0].update(action="permit")),
    "a host has a bad address": lambda f, m: _world(f, lambda s: s["network"]["hosts"][0].update(ip="10.40.2.500")),
    "too many rules": lambda f, m: _world(f, lambda s: s["network"].update(
        rules=[dict(s["network"]["rules"][0], id=i) for i in range(1, 60)])),
    "an unknown tool": lambda f, m: _exercise(f, lambda d: d.update(tools=["scan", "shell"])),
    "tools is not a list": lambda f, m: _exercise(f, lambda d: d.update(tools="scan")),
    "a containment check names a host instead of an address": lambda f, m: _exercise(
        f, lambda d: d["answer_key"]["s5_contain"]["state_check"].update(exposure_closed=[["tcp", "x", "10.40.2.5", 5450]])),
    "a containment check is not a list": lambda f, m: _exercise(
        f, lambda d: d["answer_key"]["s5_contain"]["state_check"].update(needed_connections_kept="all")),
    "a containment check is empty": lambda f, m: _exercise(
        f, lambda d: d["answer_key"]["s5_contain"]["state_check"].update(exposure_closed=[])),
    "the state check is not a set of checks": lambda f, m: _exercise(
        f, lambda d: d["answer_key"]["s5_contain"].update(state_check=["exposure_closed"])),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_package_with_a_broken_network_exercise_installs_nothing(instructor, tmp_path, case):
    package = rewrite(build(instructor, ids=(GRADED,)), BAD[case], fix_manifest=True)
    student = tmp_path / "student"
    shutil.copytree(ROOT / "data" / "exercises", student / "data" / "exercises")
    before = snapshot(student)
    with pytest.raises(ValueError):
        install_package(package, student)
    assert snapshot(student) == before
