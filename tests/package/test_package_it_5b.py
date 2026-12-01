"""Content packages that carry a network configuration or a backup exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

NET, NET_PRACTICE, NET_WORLD = "office_network_three_tickets", "netconfig_basics_practice", "worlds/office_network_accounting/world.json"
BACK, BACK_PRACTICE, BACK_WORLD = "restore_requests_backup", "backup_basics_practice", "worlds/restore_requests_architects/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


@pytest.mark.parametrize("graded, practice, world, sections", [
    (NET, NET_PRACTICE, NET_WORLD, ("netconfig", "tickets")), (BACK, BACK_PRACTICE, BACK_WORLD, ("backup", "tickets"))])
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


def _net(change):
    return lambda f, m: _json(f, NET_WORLD, lambda s: change(s["netconfig"]))


def _backup(change):
    return lambda f, m: _json(f, BACK_WORLD, lambda s: change(s["backup"]))


def _tickets(world, change):
    return lambda f, m: _json(f, world, lambda s: change(s["tickets"]))


def _key(exercise, step, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


BAD = {
    "the network world has no netconfig section": (NET, lambda f, m: _json(f, NET_WORLD, lambda s: s.pop("netconfig"))),
    "the restore world has no backup section": (BACK, lambda f, m: _json(f, BACK_WORLD, lambda s: s.pop("backup"))),
    "a host is on a network that is not there": (NET, _net(lambda n: n["hosts"][3].update(segment="Basement"))),
    "a host has an address that is not an address": (NET, _net(lambda n: n["hosts"][1].update(address="10.40.20"))),
    "a DHCP machine holds an address with no lease": (NET, _net(lambda n: n["dhcp"]["scopes"][0]["leases"].pop(0))),
    "a scope range runs backwards": (NET, _net(lambda n: n["dhcp"]["scopes"][0].update(first="10.40.10.200"))),
    "a DNS record of a kind the console does not have": (NET, _net(lambda n: n["dns"]["zones"][0]["records"][0].update(type="MX"))),
    "too many hosts": (NET, _net(lambda n: n.update(hosts=n["hosts"] + [dict(n["hosts"][3], name=f"X{i}", mac=f"02-00-00-00-{i // 256:02X}-{i % 256:02X}")
                                                                      for i in range(200)]))),
    "a network follow-up uses a check on a host that is not there": (NET, _net(lambda n: n["followups"][0].update(
        when={"met": {"net_addressed": ["NOBODY"]}}))),
    "a ticket follow-up depends on a host that is not there": (NET, _tickets(NET_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"net_addressed": ["NOBODY"]}}))),
    "a ticket follow-up depends on a tool the world does not have": (NET, _tickets(NET_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"backup_verified": ["P-0325"]}}))),
    "a network check names a host that is not there": (NET, _key(NET, "s5_fix", lambda c: c.update(net_unchanged=["NOBODY"]))),
    "a network check names a network that is not there": (NET, _key(NET, "s5_fix", lambda c: c.update(net_no_conflicts=["Basement"]))),
    "a backup check in an exercise with no backup console": (NET, _key(NET, "s5_fix", lambda c: c.update(backup_verified=["P-0325"]))),
    "a restore point lists a file with a path that is not a path": (BACK, _backup(lambda b: b["points"][0]["files"][0].update(path="fee.xlsx"))),
    "a restore point says a file is damaged that it does not hold": (BACK, _backup(lambda b: b["points"][1].update(damaged=["\\\\QA-FS01\\Bids\\x"]))),
    "a job stores its copies somewhere that is not there": (BACK, _backup(lambda b: b["jobs"][0].update(repository="Nowhere"))),
    "a run belongs to a job that is not there": (BACK, _backup(lambda b: b["runs"][0].update(job="Nobody"))),
    "the restore area is not a path": (BACK, _backup(lambda b: b.update(restore_to=["C:\\Restore"]))),
    "a backup check names a restore point that is not there": (BACK, _key(BACK, "s5_fix", lambda c: c.update(backup_verified=["P-9999"]))),
    "a backup check asks for a file the restore point does not hold": (BACK, _key(BACK, "s5_fix", lambda c: c.update(
        backup_restored=[["\\\\QA-FS01\\Bids\\bid-register.xlsx", ["P-0325"]]]))),
    "a ticket follow-up depends on a restore point that is not there": (BACK, _tickets(BACK_WORLD, lambda t: t["followups"][0].update(
        when={"met": {"backup_verified": ["P-9999"]}}))),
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
    package = rewrite(build(instructor, ids=(NET,)), BAD["a ticket follow-up depends on a tool the world does not have"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="backup_verified"):
        read_package(package)
