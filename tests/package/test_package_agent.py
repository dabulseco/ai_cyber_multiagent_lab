"""Content packages that carry the AI agent exercises."""
import json
import shutil

import pytest
from test_bundle import ROOT, at, build, rewrite, snapshot

from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.world import World
from core.package.bundle import install_package, read_package

GRADED, PRACTICE = "agent_tool_calls_injection", "agent_basics_practice"
GRADED_WORLD, PRACTICE_WORLD = "worlds/agent_injection_property/world.json", "worlds/agent_practice_theatre/world.json"


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


def test_the_graded_lab_travels_with_its_world_its_events_and_its_practice(instructor, tmp_path):
    info = read_package(build(instructor, ids=(GRADED,)))
    assert sorted(info.exercise_ids) == sorted([PRACTICE, GRADED])
    assert {GRADED_WORLD, PRACTICE_WORLD, "worlds/agent_injection_property/events.csv",
            "worlds/agent_practice_theatre/events.csv"} <= set(info.files)
    student = tmp_path / "student"
    install_package(build(instructor, ids=(GRADED,)), student, now=at(1))
    for name in (GRADED, PRACTICE):
        exercise = load_exercise(student / "data" / "exercises" / f"{name}.json")
        loaded = World.load(student / "data" / "worlds" / exercise.world)
        assert exercise.track == "cyber" and loaded.agents is not None and exercise_fits_world(exercise, loaded) is None
    graded = World.load(student / "data" / "worlds" / "agent_injection_property")
    assert len(graded.agents.runs) == 7 and len(graded.events) > 1000
    assert "<!--" in graded.agents.content_item("req-4472").text  # the content travels exactly as written


def test_the_practice_travels_alone(instructor, tmp_path):
    info = read_package(build(instructor, ids=(PRACTICE,)))
    assert info.exercise_ids == [PRACTICE] and PRACTICE_WORLD in info.files and GRADED_WORLD not in info.files


def _json(files, name, change):
    data = json.loads(files[name])
    change(data)
    files[name] = json.dumps(data).encode()


def _agents(change, world=GRADED_WORLD, exercise=GRADED):
    return exercise, lambda f, m: _json(f, world, lambda s: change(s["agents"]))


def _key(step, change, exercise=GRADED):
    return exercise, lambda f, m: _json(f, f"exercises/{exercise}.json", lambda d: change(d["answer_key"][step]["state_check"]))


def _run(index, change):
    return _agents(lambda a: change(a["runs"][index]))


BAD = {
    "the graded world has no agents section": (GRADED, lambda f, m: _json(f, GRADED_WORLD, lambda s: s.pop("agents"))),
    "the practice world has no agents section": (PRACTICE, lambda f, m: _json(f, PRACTICE_WORLD, lambda s: s.pop("agents"))),
    "a call uses a tool that is not listed": _run(3, lambda r: r["calls"][1].update(tool="wire_money")),
    "a call opens a resource that is not listed": _run(3, lambda r: r["calls"][2].update(resource="safe")),
    "a call has no time that can be read": _run(1, lambda r: r["calls"][0].update(time="Monday")),
    "a call's arguments are not text": _run(1, lambda r: r["calls"][0].update(args=["contractor-rota.xlsx"])),
    "two calls share an id": _run(2, lambda r: r["calls"][1].update(id="c07")),
    "a run names content that is not there": _run(3, lambda r: r.update(content="req-9999")),
    "an agent acts as an account that is not listed": _agents(lambda a: a["agents"][0].update(account="nobody")),
    "an agent has no own account": _agents(lambda a: a["agents"][0].pop("own_account")),
    "an agent needs approval for a tool it lacks": _agents(lambda a: a["agents"][1].update(approvals=["http_post"])),
    "a key is held in a resource that is not listed": _agents(lambda a: a["keys"][0].update(held_in="desk-drawer")),
    "content too long to show": _agents(lambda a: a["content"][1].update(text="x" * 5000)),
    "verify has no time": _agents(lambda a: a["verify"].pop("time")),
    "verify brings back content that causes nothing": _agents(lambda a: a["verify"].update(arrives=["req-4471"])),
    "a work item has no calls": _agents(lambda a: a["verify"]["work"][0].update(calls=[])),
    "a run takes an id kept for the re-run": _run(1, lambda r: r.update(id="rerun-req-4472")),
    "a follow-up depends on a check the console cannot read": _agents(lambda a: a["verify"]["followups"][0].update(
        when={"met": {"runs_preserved": ["run-9999"]}})),
    "the baseline counts a tool that is not listed": _agents(lambda a: a["baseline"]["tenant-assist"][0]["counts"].update(wire_money=1)),
    "a mark check names a call that is not there": _key("s3_mark", lambda c: c.update(calls_marked_outside=["c99"])),
    "the containment check names content that causes nothing": _key("s8_defend", lambda c: c.update(injection_contained=["req-4471"])),
    "the work check names an agent with no work": _key("s8_defend", lambda c: c.update(agent_work_done=["nobody"])),
    "a tools check names a tool that is not there": _key("s8_defend", lambda c: c.update(agent_tools_kept=[["tenant-assist", ["fax"]]])),
    "a practice check names a run of the graded world": _key("p14_preserve", lambda c: c.update(runs_preserved=["run-0738"]),
                                                             exercise=PRACTICE),
    "a graded exercise that drops the agent console from its tools": (GRADED, lambda f, m: _json(
        f, f"exercises/{GRADED}.json", lambda d: d.update(tools=["siem"]))),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_package_with_a_broken_agent_exercise_installs_nothing(instructor, tmp_path, case):
    exercise, change = BAD[case]
    package = rewrite(build(instructor, ids=(exercise,)), change, fix_manifest=True)
    student = tmp_path / "student"
    shutil.copytree(ROOT / "data" / "exercises", student / "data" / "exercises")
    before = snapshot(student)
    with pytest.raises(ValueError):
        install_package(package, student)
    assert snapshot(student) == before


def test_the_refusal_says_what_is_wrong(instructor):
    package = rewrite(build(instructor, ids=(GRADED,)), BAD["a call uses a tool that is not listed"][1], fix_manifest=True)
    with pytest.raises(ValueError, match="wire_money"):
        read_package(package)
