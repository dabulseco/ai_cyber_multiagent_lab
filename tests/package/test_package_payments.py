"""Content packages that carry a payments console exercise, on a small made-up world."""
import copy
import json
import sys
from pathlib import Path

import pytest
from test_bundle import at, build, rewrite, snapshot

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
from test_payments_console import BASE, EMAIL, PHONE  # noqa: E402

from core.lab.exercise import exercise_fits_world, load_exercise  # noqa: E402
from core.lab.world import World  # noqa: E402
from core.package.bundle import install_package, read_package  # noqa: E402

EXERCISE, WORLD = "payments_small", "worlds/payments_small_world/world.json"
PAYMENTS = copy.deepcopy(BASE)
PAYMENTS["followups"].pop()  # the last one reads the alert queue, and this world has none
CHECK = {"changes_grouped": ["C-1", "C-3"], "payments_safe": ["P-1", "P-3"], "payments_paid": ["P-2", "P-4"],
         "payees_restored": ["R-1", "R-3"], "payees_not_restored": ["R-2"], "payees_locked": ["R-1", "R-3"],
         "payees_contacted": [["R-1", [PHONE, EMAIL]]]}


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    (root / "data" / "exercises").mkdir(parents=True)
    world = root / "data" / "worlds" / "payments_small_world"
    world.mkdir(parents=True)
    (world / "events.csv").write_text("timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    (world / "world.json").write_text(
        json.dumps({"id": "payments_small_world", "events_file": "events.csv", "payments": PAYMENTS}), encoding="utf-8")
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    steps = [("s1", "detect", "fact"), ("s2", "defend", "action"), ("s3", "verify", "fact")]
    exercise = {
        "id": EXERCISE, "title": "Payments On A Small World", "track": "cyber", "tool": "payments", "scenario_id": "x",
        "world": "payments_small_world", "mode": "graded", "tools": ["payments"],
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []}, "answer_key": {sid: dict(key) for sid, _, _ in steps},
    }
    exercise["answer_key"]["s2"]["state_check"] = copy.deepcopy(CHECK)
    (root / "data" / "exercises" / f"{EXERCISE}.json").write_text(json.dumps(exercise), encoding="utf-8")
    return root


def test_a_payments_exercise_travels_with_its_world_and_comes_out_the_same(instructor, tmp_path):
    package = build(instructor, ids=(EXERCISE,))
    info = read_package(package)
    assert info.exercise_ids == [EXERCISE] and {WORLD, "worlds/payments_small_world/events.csv"} <= set(info.files)
    student = tmp_path / "student"
    install_package(package, student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{EXERCISE}.json")
    world = World.load(student / "data" / "worlds" / exercise.world)
    assert exercise.tools == ["payments"] and world.payments is not None and exercise_fits_world(exercise, world) is None
    sent = World.load(instructor / "data" / "worlds" / "payments_small_world")
    assert world.snapshot() == sent.snapshot() and world.payments.read() == sent.payments.read()
    assert [c.id for c in world.payments.changes] == ["C-1", "C-2", "C-3"]
    assert [(p.id, p.details) for p in world.payments.payees] == [("R-1", "D-9"), ("R-2", "D-3"), ("R-3", "D-9"), ("R-4", "D-5")]
    stored = json.loads((student / "data" / "worlds" / "payments_small_world" / "world.json").read_text(encoding="utf-8"))
    assert stored["payments"] == PAYMENTS


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _payments(change):
    return lambda f, m: _json(f, WORLD, lambda s: change(s["payments"]))


def _key(change):
    return lambda f, m: _json(f, f"exercises/{EXERCISE}.json", lambda d: change(d["answer_key"]["s2"]["state_check"]))


BAD_SECTION = {
    "the section is not a set of parts": lambda f, m: _json(f, WORLD, lambda s: s.update(payments=["R-1"])),
    "a payee is paid to bank details that are not listed": _payments(lambda p: p["payees"][3].update(details="D-77")),
    "a bank detail holds more than the last four digits": _payments(lambda p: p["details"][0].update(last4="12344471")),
    "a bank detail carries a whole account number": _payments(lambda p: p["details"][0].update(account="0012344471")),
    "a change is for a payee who is not there": _payments(lambda p: p["changes"][1].update(payee="R-99")),
    "a change comes from no address": _payments(lambda p: p["changes"][0].update(address="the depot")),
    "a change by a channel the console does not know": _payments(lambda p: p["changes"][0].update(channel="fax")),
    "the run is missing": _payments(lambda p: p.pop("run")),
    "the time now is missing": _payments(lambda p: p.pop("now")),
    "a payment in a state only the student can make": _payments(lambda p: p["payments"][1].update(state="held")),
    "an attempt names bank details that are not listed": _payments(lambda p: p["verify"]["attempts"][0].update(to="D-77")),
    "a follow-up reads a check of this console that names nothing": _payments(lambda p: p["followups"][0].update(
        when={"met": {"payees_locked": ["R-99"]}})),
    "a follow-up reads the firewall on a world with no network": _payments(lambda p: p["followups"][0].update(
        when={"met": {"exposure_closed": [["tcp", "10.0.0.5", "203.0.113.9", 443]]}})),
    "too many changes": _payments(lambda p: p.update(changes=[dict(p["changes"][0], id=f"X-{n}") for n in range(301)])),
    "too many attempts": _payments(lambda p: p["verify"]["attempts"].extend(
        dict(p["verify"]["attempts"][0], id=f"X-{n}") for n in range(29))),
    "too many controls": _payments(lambda p: p.update(controls=["A rule."] * 21)),
    "a text longer than a text may be": _payments(lambda p: p["controls"].append("p" * 401)),
}
BAD_FIT = {
    "the world has no payments section": lambda f, m: _json(f, WORLD, lambda s: s.pop("payments")),
    "a group check names a change that is not there": _key(lambda c: c.update(changes_grouped=["C-1", "C-9"])),
    "a group check names one change": _key(lambda c: c.update(changes_grouped=["C-1"])),
    "a payment check names a payment that is not there": _key(lambda c: c.update(payments_safe=["P-9"])),
    "a restore check names a payee with no change": _key(lambda c: c.update(payees_restored=["R-4"])),
    "a lock check names a later attempt": _key(lambda c: c.update(payees_locked=["A-1"])),
    "a contact check accepts a channel that is not one": _key(lambda c: c.update(payees_contacted=[["R-1", ["carrier pigeon"]]])),
    "a contact check accepts a number the change never gave": _key(
        lambda c: c.update(payees_contacted=[["R-1", ["number in the change"]]])),
    "the exercise drops the payments console from its tools": lambda f, m: _json(
        f, f"exercises/{EXERCISE}.json", lambda d: d.update(tools=["siem"])),
}


@pytest.mark.parametrize("case", sorted(BAD_SECTION))
def test_a_malformed_or_oversized_payments_section_installs_nothing_and_says_why(instructor, tmp_path, case):
    package = rewrite(build(instructor, ids=(EXERCISE,)), BAD_SECTION[case], fix_manifest=True)
    student = tmp_path / "student"
    student.mkdir()
    before = snapshot(student)
    with pytest.raises(ValueError, match=r"cannot be loaded: payments: "):
        install_package(package, student)
    assert snapshot(student) == before
    with pytest.raises(ValueError, match=r"cannot be loaded: payments: "):
        read_package(package)


@pytest.mark.parametrize("case", sorted(BAD_FIT))
def test_an_exercise_that_needs_what_its_world_lacks_installs_nothing(instructor, tmp_path, case):
    package = rewrite(build(instructor, ids=(EXERCISE,)), BAD_FIT[case], fix_manifest=True)
    student = tmp_path / "student"
    student.mkdir()
    before = snapshot(student)
    with pytest.raises(ValueError, match="payments|payees_|changes_grouped"):
        install_package(package, student)
    assert snapshot(student) == before


def test_a_key_that_refuses_terms_travels_and_a_malformed_one_installs_nothing(instructor, tmp_path):
    path = instructor / "data" / "exercises" / f"{EXERCISE}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["answer_key"]["s1"]["reject_terms"] = ["yesterday"]
    data["answer_key"]["s2"]["state_check"].update(payees_not_locked=["R-2"], payees_reached=[["R-2", [PHONE, EMAIL]]])
    path.write_text(json.dumps(data), encoding="utf-8")
    package = build(instructor, ids=(EXERCISE,))
    student = tmp_path / "student"
    install_package(package, student, now=at(1))
    exercise = load_exercise(student / "data" / "exercises" / f"{EXERCISE}.json")
    assert exercise.answer_key["s1"].reject_terms == ["yesterday"] and exercise.answer_key["s3"].reject_terms == []
    assert exercise_fits_world(exercise, World.load(student / "data" / "worlds" / exercise.world)) is None
    bad = rewrite(build(instructor, ids=(EXERCISE,)), lambda f, m: _json(f, f"exercises/{EXERCISE}.json",
                                              lambda d: d["answer_key"]["s1"].update(reject_terms="yesterday")), fix_manifest=True)
    other = tmp_path / "other"
    other.mkdir()
    before = snapshot(other)
    with pytest.raises(ValueError, match="cannot be loaded: .*reject_terms"):
        install_package(bad, other)
    assert snapshot(other) == before
    for check in ({"payees_not_locked": ["R-9"]}, {"payees_reached": [["R-1", ["number in the change"]]]}):
        bad = rewrite(build(instructor, ids=(EXERCISE,)), _key(lambda c: c.update(check)), fix_manifest=True)
        with pytest.raises(ValueError, match=f"the check '{next(iter(check))}'"):
            install_package(bad, other)
        assert snapshot(other) == before
