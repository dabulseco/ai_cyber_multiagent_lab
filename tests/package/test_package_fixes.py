"""Tests added after the independent review of Plan 3b."""
import json
import shutil

import pytest
from test_bundle import GRADED, PRACTICE, ROOT, at, build, rewrite, snapshot

import core.package.bundle as bundle
from core.lab.exercise import load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.model_choice import allowed_models
from core.package.bundle import build_package, built_packages, install_package, read_package
from core.package.kb import load_package_bytes, reindex, save_kb_upload
from core.package.rubric_edit import save_rubric, validate_rubric
from core.package.settings import LabSettings, load_settings
from core.tutor.agent import TutorAgent

pytest_plugins = ()


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    (root / "kb_instructor").mkdir()
    (root / "kb_instructor" / "siem_notes.md").write_text("A SIEM gathers logs from many systems.", encoding="utf-8")
    return root


def _world(files, **changes):
    spec = json.loads(files["worlds/credential_theft_vpn/world.json"])
    spec.update(changes)
    files["worlds/credential_theft_vpn/world.json"] = json.dumps(spec).encode()


def _exercise(files, **changes):
    data = json.loads(files[f"exercises/{GRADED}.json"])
    data.update(changes)
    files[f"exercises/{GRADED}.json"] = json.dumps(data).encode()


def _add(name, data=b"x"):
    return lambda f, m: f.update({name: data})


MORE_HOSTILE = {
    "events file outside the package (absolute)": lambda f, m: _world(f, events_file="C:/Windows/win.ini"),
    "events file outside the package (parent)": lambda f, m: _world(f, events_file="../siem_practice_portal/events.csv"),
    "events file on a network share": lambda f, m: _world(f, events_file="\\\\127.0.0.1\\share\\e.csv"),
    "events file not in the package": lambda f, m: _world(f, events_file="other.csv"),
    "events file is not text": lambda f, m: _world(f, events_file=["events.csv"]),
    "exercise title is not text": lambda f, m: _exercise(f, title={"a": 1}),
    "exercise prerequisite is not text": lambda f, m: _exercise(f, prerequisite=["x"]),
    "exercise world is not text": lambda f, m: _exercise(f, world=["x"]),
    "an executable in the knowledge base": _add("kb/payload.exe"),
    "a script in the knowledge base": _add("kb/run.bat"),
    "a library in a world": _add("worlds/credential_theft_vpn/evil.dll"),
    "a world no exercise uses": lambda f, m: f.update({"worlds/unreferenced/world.json": b"{}"}),
    "a reserved device name": _add("kb/CON.txt"),
    "another reserved device name": _add("kb/nul.md"),
    "a very long name": _add("kb/" + "a" * 300 + ".md"),
    "a name ending in a dot": _add("kb/notes.md."),
    "a track that hides every exercise": lambda f, m: f.update(
        {"settings.json": json.dumps({"track": "it", "exercise_ids": [PRACTICE, GRADED]}).encode()}),
    "a manifest title that is not text": lambda f, m: m.update(title={"a": 1}),
}


@pytest.mark.parametrize("case", sorted(MORE_HOSTILE))
def test_more_hostile_packages_install_nothing(instructor, tmp_path, case):
    package = rewrite(build(instructor), MORE_HOSTILE[case], fix_manifest=True)
    student = tmp_path / "student"
    shutil.copytree(ROOT / "data" / "exercises", student / "data" / "exercises")
    before = snapshot(student)
    with pytest.raises(ValueError):
        install_package(package, student)
    assert snapshot(student) == before


def test_a_package_that_would_offer_no_exercise_cannot_be_built(instructor):
    with pytest.raises(ValueError, match="track"):
        build(instructor, track="it")


# ---- install is all or nothing ---------------------------------------------------------

def test_a_failure_part_way_through_puts_everything_back(instructor, tmp_path, monkeypatch):
    student = tmp_path / "student"
    install_package(build(instructor, title="A"), student, now=at(1))
    (instructor / "kb_instructor" / "week2.md").write_text("Containment removes every way back in.", encoding="utf-8")
    path = instructor / "data" / "exercises" / f"{PRACTICE}.json"
    path.write_text(path.read_text(encoding="utf-8").replace("It is not graded.", "It is never graded."), encoding="utf-8")
    newer = build(instructor, title="B", minute=30)
    before = snapshot(student)

    real, calls = bundle.os.replace, []

    def flaky(src, dst):
        calls.append(str(dst))
        if str(dst).endswith("kb_instructor") and ".staging" in str(src) and "failed" not in calls:
            calls.append("failed")
            raise PermissionError("locked by another program")
        return real(src, dst)

    monkeypatch.setattr(bundle.os, "replace", flaky)
    with pytest.raises(OSError):
        install_package(newer, student, now=at(31))
    monkeypatch.undo()
    assert snapshot(student) == before                       # nothing half-installed, nothing left behind
    assert load_settings(student / "data")[0].title == "A"
    exercise = load_exercise(student / "data" / "exercises" / f"{GRADED}.json")
    assert World.load(student / "data" / "worlds" / exercise.world).events


def test_documents_and_data_replaced_by_a_package_are_kept(instructor, tmp_path):
    student = tmp_path / "student"
    install_package(build(instructor, title="A"), student, now=at(1))
    (student / "kb_instructor" / "my_own_notes.md").write_text("Written on this computer.", encoding="utf-8")
    (instructor / "kb_instructor" / "siem_notes.md").write_text("A newer version.", encoding="utf-8")
    install_package(build(instructor, title="B", minute=30), student, now=at(31))
    assert sorted(p.name for p in (student / "kb_instructor").iterdir()) == ["siem_notes.md"]
    kept = list((student / "data" / "_package_history").rglob("my_own_notes.md"))
    assert len(kept) == 1 and kept[0].read_text(encoding="utf-8") == "Written on this computer."


# ---- knowledge base index ----------------------------------------------------------------

def test_a_package_without_documents_still_rebuilds_the_tutor_index(instructor, tmp_path):
    (instructor / "kb_instructor" / "siem_notes.md").unlink()
    package = build(instructor)
    calls = []
    outcome = load_package_bytes(package.read_bytes(), tmp_path / "student", "db",
                                 indexer=lambda root, db: calls.append(root) or (True, "cleared"))
    assert outcome.ok and len(calls) == 1


def test_an_index_failure_is_a_warning_and_says_what_to_do(instructor, tmp_path):
    outcome = load_package_bytes(build(instructor).read_bytes(), tmp_path / "student", "db",
                                 indexer=lambda root, db: (False, "The knowledge base could not be indexed."))
    assert outcome.ok and outcome.lines[-1][0] == "warn"
    assert all(kind == "ok" for kind, _ in outcome.lines[:-1])


def test_the_old_index_is_kept_when_the_embedding_model_cannot_be_reached(instructor, monkeypatch):
    import core.rag as rag
    deleted = []

    class Client:
        def delete_collection(self, name):
            deleted.append(name)

    monkeypatch.setattr(rag, "get_client", lambda db_dir: Client())
    monkeypatch.setattr(rag, "embed_texts", lambda texts: (_ for _ in ()).throw(ConnectionError("down")))
    ok, message = reindex(instructor, "db")
    assert ok is False and deleted == [] and "load the package again" in message.lower()


def test_a_package_that_breaks_while_being_read_gives_a_plain_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(bundle, "_check_contents", lambda *a, **k: (_ for _ in ()).throw(TypeError("unhashable")))
    shutil.copytree(ROOT / "data" / "exercises", tmp_path / "i" / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", tmp_path / "i" / "data" / "worlds")
    package = build_package(tmp_path / "i", [GRADED], LabSettings(), tmp_path / "out", "T")
    outcome = load_package_bytes(package.read_bytes(), tmp_path / "student", "db", indexer=lambda r, d: (True, ""))
    assert outcome.ok is False and outcome.lines[0][0] == "error" and "Nothing was changed" in outcome.lines[0][1]


def test_two_uploads_that_map_to_the_same_name_do_not_overwrite_each_other(instructor):
    save_kb_upload(instructor, "week 1.md", b"first")
    with pytest.raises(ValueError, match="already"):
        save_kb_upload(instructor, "week_1.md", b"second")
    save_kb_upload(instructor, "week 1.md", b"first")                     # the same file again is fine
    assert (instructor / "kb_instructor" / "week_1.md").read_bytes() == b"first"


# ---- settings fail towards the safe side ----------------------------------------------------

@pytest.mark.parametrize("content", ["{ not json", '{"allow_cloud_models": false, "track": "Cyber"}'])
def test_a_damaged_settings_file_never_turns_cloud_models_back_on(tmp_path, content):
    (tmp_path / "lab_settings.json").write_text(content, encoding="utf-8")
    settings, warning = load_settings(tmp_path)
    assert settings.allow_cloud_models is False and "run off this device are turned off" in warning


def test_cloud_models_are_left_out_of_the_model_list_when_forbidden():
    models = ["llama3.1:8b", "gpt-oss:120b-cloud", "gemma4:e2b"]
    assert allowed_models(models, allow_cloud=False) == ["llama3.1:8b", "gemma4:e2b"]
    assert allowed_models(models, allow_cloud=True) == models
    assert allowed_models(["a-cloud"], allow_cloud=False) == []


# ---- what the instructor can see afterwards ---------------------------------------------------

def test_the_hint_timing_in_force_is_recorded_in_the_session(tmp_path):
    ex = load_exercise(ROOT / f"data/exercises/{GRADED}.json")
    s = LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "Hm?", lambda q: []),
                         SessionLog.create(tmp_path, "s-1"), "s-1", "high_school", "m", clock=lambda: 0.0)
    start = read_session(s.log.path)[0]
    assert start["ladder"] == {"unlocks": [[1, 30], [2, 90], [3, 150], [4, 240], [5, 300]], "hint_style": "elaborate"}


def test_packages_built_on_this_computer_are_remembered(instructor):
    assert built_packages(instructor) == []
    info = read_package(build(instructor, title="Period 3"))
    build(instructor, title="Period 3", minute=30)                          # same content again
    known = built_packages(instructor)
    assert [(p["package_hash"], p["title"]) for p in known] == [(info.package_hash, "Period 3")]


# ---- rubric weights ---------------------------------------------------------------------------

def test_whole_number_weights_stay_whole_and_odd_weights_are_refused(tmp_path):
    folder = tmp_path / "exercises"
    shutil.copytree(ROOT / "data" / "exercises", folder)
    path = folder / f"{GRADED}.json"
    ex = load_exercise(path)
    rubric = json.loads(json.dumps(ex.rubric))
    steps = {s.id: s.criterion_id for s in ex.steps}
    for criterion in rubric["criteria"]:
        criterion["weight"] = float(criterion["weight"])
    rubric["criteria"][0]["weight"] = 2.0
    save_rubric(path, rubric, steps)
    saved = json.loads(path.read_text(encoding="utf-8"))["rubric"]["criteria"]
    assert [c["weight"] for c in saved] == [2, 1, 1, 1] and all(type(c["weight"]) is int for c in saved)
    for bad in (float("nan"), float("inf")):
        rubric["criteria"][0]["weight"] = bad
        assert any("weight" in p for p in validate_rubric(rubric, steps, ex))
