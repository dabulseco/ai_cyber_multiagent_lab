import hashlib
import json
import shutil
import zipfile
from datetime import datetime
from pathlib import Path

import pytest

from core.lab.exercise import list_exercises, load_exercise
from core.lab.world import World
from core.package.bundle import (
    build_package, install_package, installed_package, package_hash_of, read_package,
)
from core.package.settings import LabSettings, load_settings, visible_exercises

ROOT = Path(__file__).resolve().parents[2]
GRADED, PRACTICE = "credential_theft_vpn_siem", "siem_basics_practice"


def at(minute):
    return lambda: datetime(2026, 11, 28, 10, minute, 0)


@pytest.fixture
def instructor(tmp_path):
    root = tmp_path / "instructor"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    (root / "kb_instructor").mkdir()
    (root / "kb_instructor" / "siem_notes.md").write_text("A SIEM gathers logs from many systems.", encoding="utf-8")
    return root


def build(instructor, ids=(GRADED,), title="Period 3", minute=0, **settings):
    return build_package(instructor, list(ids), LabSettings(**settings), instructor / "out", title, now=at(minute))


def snapshot(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file()}


def rewrite(package, change, fix_manifest=False):
    """Rebuild a package zip after changing its entries. `change(files, manifest)` edits them in place."""
    with zipfile.ZipFile(package) as zf:
        files = {name: zf.read(name) for name in zf.namelist()}
    manifest = json.loads(files.pop("manifest.json"))
    change(files, manifest)
    if fix_manifest:
        manifest["files"] = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
        manifest["package_hash"] = package_hash_of(manifest["files"])
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        for name, data in files.items():
            zf.writestr(name, data)
    return package


def test_a_built_package_reads_back_with_its_practice_prerequisite(instructor):
    package = build(instructor, audience="high_school", allow_cloud_models=False)
    assert package.name == "Period_3_20261128-1000.labpkg.zip"
    info = read_package(package)
    assert info.title == "Period 3" and info.exercise_ids == [PRACTICE, GRADED] and info.kb_files == ["siem_notes.md"]
    assert info.settings.audience == "high_school" and info.settings.allow_cloud_models is False
    assert info.settings.exercise_ids == [PRACTICE, GRADED] and info.settings.package_hash is None
    assert "worlds/credential_theft_vpn/events.csv" in info.files and "worlds/siem_practice_portal/world.json" in info.files


def test_the_fingerprint_depends_on_content_and_not_on_when_it_was_built(instructor):
    first, later = read_package(build(instructor, minute=0)), read_package(build(instructor, minute=30))
    assert first.package_hash == later.package_hash and first.created != later.created
    path = instructor / "data" / "exercises" / f"{GRADED}.json"
    path.write_text(path.read_text(encoding="utf-8").replace("Before hunting", "Before you hunt"), encoding="utf-8")
    assert read_package(build(instructor, minute=45)).package_hash != first.package_hash


@pytest.mark.parametrize("ids, word", [([], "at least one"), (["nope"], "nope"), (["../secrets"], "secrets")])
def test_a_package_cannot_be_built_from_exercises_that_are_not_installed(instructor, ids, word):
    with pytest.raises(ValueError, match=word):
        build(instructor, ids=ids)


def test_a_knowledge_base_file_with_an_unsafe_name_stops_the_build(instructor):
    (instructor / "kb_instructor" / "week 1 notes.md").write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="week 1 notes.md"):
        build(instructor)


def test_installing_on_a_fresh_computer_gives_a_working_class(instructor, tmp_path):
    student = tmp_path / "student"
    result = install_package(build(instructor, audience="college", require_practice=True), student, now=at(5))
    assert result.exercise_ids == [PRACTICE, GRADED] and result.replaced == [] and result.kb_files == ["siem_notes.md"]
    exercise = load_exercise(student / "data" / "exercises" / f"{GRADED}.json")
    assert World.load(student / "data" / "worlds" / exercise.world).events
    settings, warning = load_settings(student / "data")
    assert warning is None and settings.package_hash == result.package_hash and settings.require_practice is True
    assert settings.title == "Period 3" and (student / "kb_instructor" / "siem_notes.md").is_file()
    assert installed_package(student) == {"title": "Period 3", "package_hash": result.package_hash,
                                          "exercise_ids": [PRACTICE, GRADED]}
    assert installed_package(tmp_path / "nowhere") is None
    assert not list((student / "data").glob(".staging_*"))


def _evil_name(name):
    def change(files, manifest):
        files[name] = b"x"
        manifest["files"][name] = hashlib.sha256(b"x").hexdigest()
    return change


HOSTILE = {
    "path traversal": (_evil_name("../../evil.txt"), False),
    "traversal inside a folder": (_evil_name("kb/../../evil.txt"), False),
    "absolute path": (_evil_name("/etc/evil"), False),
    "windows path": (_evil_name("kb\\..\\evil.txt"), False),
    "unexpected folder": (_evil_name("scripts/run.py"), False),
    "hidden file": (_evil_name("kb/.env"), False),
    "file not in the manifest": (lambda f, m: f.update({"kb/extra.md": b"x"}), False),
    "manifest lists a missing file": (lambda f, m: m["files"].update({"kb/ghost.md": "0" * 64}), False),
    "a changed exercise": (lambda f, m: f.update({f"exercises/{GRADED}.json": f[f"exercises/{GRADED}.json"] + b" "}), False),
    "a wrong fingerprint": (lambda f, m: m.update(package_hash="0" * 64), False),
    "another format": (lambda f, m: m.update(format=2), False),
    "an exercise that does not load": (lambda f, m: f.update({f"exercises/{GRADED}.json": b'{"id": "x"}'}), True),
    "an exercise under another name": (
        lambda f, m: (f.update({"exercises/other.json": f.pop(f"exercises/{GRADED}.json")}),
                      m.update(exercise_ids=[PRACTICE, "other"])), True),
    "a missing world": (lambda f, m: [f.pop(n) for n in list(f) if n.startswith("worlds/credential_theft_vpn/")], True),
    "a world that does not load": (lambda f, m: f.update({"worlds/credential_theft_vpn/world.json": b"{"}), True),
    "a missing prerequisite": (
        lambda f, m: (f.pop(f"exercises/{PRACTICE}.json"), m.update(exercise_ids=[GRADED])), True),
    "bad settings": (lambda f, m: f.update({"settings.json": b'{"track": "networking"}'}), True),
    "no settings": (lambda f, m: f.pop("settings.json"), True),
    "settings that name other exercises": (
        lambda f, m: f.update({"settings.json": json.dumps({"exercise_ids": [GRADED]}).encode()}), True),
    "no exercises": (lambda f, m: m.update(exercise_ids=[]), True),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_a_hostile_or_broken_package_installs_nothing(instructor, tmp_path, case):
    change, fix = HOSTILE[case]
    package = rewrite(build(instructor), change, fix_manifest=fix)
    student = tmp_path / "student"
    shutil.copytree(ROOT / "data" / "exercises", student / "data" / "exercises")
    before = snapshot(tmp_path / "student")
    with pytest.raises(ValueError):
        install_package(package, student)
    assert snapshot(tmp_path / "student") == before and not (tmp_path / "evil.txt").exists()


def test_files_that_are_not_packages_are_refused(tmp_path):
    for name, content in (("notes.zip", b"hello"), ("empty.zip", b"")):
        (tmp_path / name).write_bytes(content)
        with pytest.raises(ValueError, match="not a class package"):
            read_package(tmp_path / name)
    with zipfile.ZipFile(tmp_path / "plain.zip", "w") as zf:
        zf.writestr("readme.txt", "x")
    with pytest.raises(ValueError, match="not a class package"):
        read_package(tmp_path / "plain.zip")


def test_an_oversized_entry_is_refused_before_it_is_unpacked(instructor, monkeypatch):
    import core.package.bundle as bundle
    package = build(instructor)
    monkeypatch.setattr(bundle, "MAX_FILE_BYTES", 1000)
    with pytest.raises(ValueError, match="too large"):
        read_package(package)


def test_a_second_package_replaces_the_first_and_keeps_what_it_replaced(instructor, tmp_path):
    student = tmp_path / "student"
    install_package(build(instructor, title="A"), student, now=at(1))
    path = instructor / "data" / "exercises" / f"{PRACTICE}.json"
    path.write_text(path.read_text(encoding="utf-8").replace("It is not graded.", "It is never graded."), encoding="utf-8")
    (instructor / "kb_instructor" / "siem_notes.md").unlink()
    (instructor / "kb_instructor" / "week2.md").write_text("Containment removes every way back in.", encoding="utf-8")
    result = install_package(build(instructor, ids=[PRACTICE], title="B", minute=30), student, now=at(31))
    assert result.replaced == [PRACTICE] and result.exercise_ids == [PRACTICE]
    assert sorted(p.name for p in (student / "kb_instructor").iterdir()) == ["week2.md"]
    settings, _ = load_settings(student / "data")
    offered = visible_exercises(list_exercises(student / "data" / "exercises"), settings)
    assert [ex.id for ex in offered] == [PRACTICE] and settings.title == "B"
    history = list((student / "data" / "exercises" / "_history").glob(f"{PRACTICE}.*.json"))
    assert len(history) == 1 and "It is not graded." in history[0].read_text(encoding="utf-8")
    assert (student / "data" / "exercises" / f"{GRADED}.json").is_file()          # not deleted, only no longer offered


def test_installing_the_same_package_twice_changes_nothing(instructor, tmp_path):
    student, package = tmp_path / "student", build(instructor)
    install_package(package, student, now=at(1))
    before = snapshot(student)
    assert install_package(package, student, now=at(2)).replaced == []
    assert snapshot(student) == before
