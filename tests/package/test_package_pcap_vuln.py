"""Content packages that carry a packet viewer or a vulnerability report exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

PCAP, PCAP_PRACTICE, PCAP_WORLD = "insider_exfil_packets", "pcap_basics_practice", "worlds/insider_exfil_capture/world.json"
VULN, VULN_PRACTICE, VULN_WORLD = "supply_chain_vuln_triage", "vuln_basics_practice", "worlds/supply_chain_vulns/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


@pytest.mark.parametrize("graded, practice, world, section", [
    (PCAP, PCAP_PRACTICE, PCAP_WORLD, "capture"), (VULN, VULN_PRACTICE, VULN_WORLD, "vulns")])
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


def _capture(change):
    return lambda f, m: _json(f, PCAP_WORLD, lambda s: change(s["capture"]))


def _vulns(change):
    return lambda f, m: _json(f, VULN_WORLD, lambda s: change(s["vulns"]))


def _key(exercise, step, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


BAD = {
    "the capture world has no capture": (PCAP, lambda f, m: _json(f, PCAP_WORLD, lambda s: s.pop("capture"))),
    "the capture world has no network": (PCAP, lambda f, m: _json(f, PCAP_WORLD, lambda s: s.pop("network"))),
    "a packet has a bad address": (PCAP, _capture(lambda c: c["packets"][0].update(src="10.5.20.999"))),
    "a packet has an unknown protocol": (PCAP, _capture(lambda c: c["packets"][0].update(proto="smoke"))),
    "too many packets": (PCAP, _capture(lambda c: c.update(packets=c["packets"][:1] * 5001))),
    "the report world has no vulns section": (VULN, lambda f, m: _json(f, VULN_WORLD, lambda s: s.pop("vulns"))),
    "a finding has an impossible score": (VULN, _vulns(lambda v: v["findings"][0].update(cvss=42))),
    "a finding has a malformed vector": (VULN, _vulns(lambda v: v["findings"][0].update(vector="AV:N"))),
    "a finding names a machine that is not there": (VULN, _vulns(lambda v: v["findings"][0].update(asset="nosuch"))),
    "a check names a finding that is not there": (VULN, _key(VULN, "s5_triage", lambda c: c.update(findings_first=["VS-1"]))),
    "a check is not a list": (VULN, _key(VULN, "s5_triage", lambda c: c.update(findings_dismissed="VS-7005"))),
    "a firewall check in a report exercise": (VULN, _key(VULN, "s5_triage", lambda c: c.update(
        exposure_closed=[["tcp", "10.60.8.12", "198.51.100.5", 443]]))),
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
    package = rewrite(build(instructor, ids=(VULN,)), BAD["a finding has an impossible score"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="cvss must be a number"):
        read_package(package)
