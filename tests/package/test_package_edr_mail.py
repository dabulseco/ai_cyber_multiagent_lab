"""Content packages that carry an EDR or a mail exercise."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

EDR, EDR_PRACTICE, EDR_WORLD = "ransomware_edr_contain", "edr_basics_practice", "worlds/ransomware_edr/world.json"
MAIL, MAIL_PRACTICE, MAIL_WORLD = "invoice_fraud_mail_headers", "mail_basics_practice", "worlds/bec_invoice_mail/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


@pytest.mark.parametrize("graded, practice, world, section", [
    (EDR, EDR_PRACTICE, EDR_WORLD, "edr"), (MAIL, MAIL_PRACTICE, MAIL_WORLD, "mail")])
def test_an_exercise_travels_with_its_world_and_its_practice(instructor, tmp_path, graded, practice, world, section):
    info = read_package(build(instructor, ids=(graded,)))
    assert sorted(info.exercise_ids) == sorted([practice, graded]) and world in info.files
    student = tmp_path / "student"
    install_package(build(instructor, ids=(graded,)), student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{graded}.json")
    assert exercise.tools == [section]
    assert getattr(World.load(student / "data" / "worlds" / exercise.world), section) is not None


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _edr(change):
    return lambda f, m: _json(f, EDR_WORLD, lambda s: change(s["edr"]))


def _mail(change):
    return lambda f, m: _json(f, MAIL_WORLD, lambda s: change(s["mail"]))


def _key(exercise, change):
    return lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"]["s5_contain"]["state_check"]))


BAD = {
    "the edr world has no edr section": (EDR, lambda f, m: _json(f, EDR_WORLD, lambda s: s.pop("edr"))),
    "the edr section is not a section": (EDR, lambda f, m: _json(f, EDR_WORLD, lambda s: s.update(edr=["x"]))),
    "a machine has a bad address": (EDR, _edr(lambda e: e["hosts"][0].update(ip="10.5.10.999"))),
    "an alert names a machine that is not there": (EDR, _edr(lambda e: e["alerts"][0].update(host="nosuch"))),
    "too many machines": (EDR, _edr(lambda e: e.update(hosts=[dict(e["hosts"][0], name=f"h{i}") for i in range(101)]))),
    "a check names a machine that is not there": (EDR, _key(EDR, lambda c: c.update(hosts_isolated=["nosuch"]))),
    "a check names a program that is not there": (EDR, _key(EDR, lambda c: c.update(processes_stopped=[["bkp01", "C:/nothing.exe"]]))),
    "a mail check in an edr exercise": (EDR, _key(EDR, lambda c: c.update(senders_blocked=["example.org"]))),
    "the mail world has no mail section": (MAIL, lambda f, m: _json(f, MAIL_WORLD, lambda s: s.pop("mail"))),
    "a message has no valid sender": (MAIL, _mail(lambda s: s["messages"][0].update({"from": "nobody"}))),
    "a message has an unknown check result": (MAIL, _mail(lambda s: s["messages"][0]["auth"].update(dkim="maybe"))),
    "too many messages": (MAIL, _mail(lambda s: s.update(messages=[dict(s["messages"][0], id=f"X-{i}") for i in range(301)]))),
    "a check names a message that is not there": (MAIL, _key(MAIL, lambda c: c.update(messages_quarantined=["M-1"]))),
    "a check names something that is not a domain": (MAIL, _key(MAIL, lambda c: c.update(senders_blocked=["David Reyes"]))),
    "a check is not a list": (MAIL, _key(MAIL, lambda c: c.update(senders_not_blocked="northfield-partners.example"))),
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
    package = rewrite(build(instructor, ids=(EDR,)), BAD["a machine has a bad address"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="needs a valid address"):
        read_package(package)
    package = rewrite(build(instructor, ids=(MAIL,)), BAD["a check names a message that is not there"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="messages_quarantined"):
        read_package(package)
