from datetime import datetime
import json, zipfile
import pytest
from core.lab.session_log import SessionLog, read_session, export_bundle, verify_bundle, safe_student_id

FIXED = lambda: datetime(2026, 11, 26, 9, 0, 0)

def test_append_assigns_sequence_and_persists_each_event(tmp_path):
    log = SessionLog.create(tmp_path, "s-101", clock=FIXED)
    log.append("session_start", student_id="s-101", track="cyber")
    rec = log.append("tool_command", command="search index=vpn")
    assert rec["seq"] == 2 and rec["ts"] == "2026-11-26T09:00:00" and rec["session_id"] == log.session_id
    assert [e["type"] for e in read_session(log.path)] == ["session_start", "tool_command"]

def test_unknown_event_type_rejected(tmp_path):
    with pytest.raises(ValueError):
        SessionLog.create(tmp_path, "s", clock=FIXED).append("made_up")

def test_student_id_cannot_escape_log_dir(tmp_path):
    assert safe_student_id("../../etc/passwd") == "______etc_passwd"
    assert safe_student_id("") == "student"
    assert SessionLog.create(tmp_path, "..\\..\\x", clock=FIXED).path.parent == tmp_path

def test_truncated_last_line_is_skipped(tmp_path):
    log = SessionLog.create(tmp_path, "s", clock=FIXED)
    log.append("session_start")
    with log.path.open("a", encoding="utf-8") as f:
        f.write('{"seq": 2, "type": "tool_c')
    assert len(read_session(log.path)) == 1

def test_bundle_of_partial_session_verifies_and_detects_tampering(tmp_path):
    log = SessionLog.create(tmp_path, "s-101", clock=FIXED)
    log.append("session_start", student_id="s-101")
    bundle = export_bundle(log.path, tmp_path / "out")
    assert verify_bundle(bundle) is True
    manifest = json.loads(zipfile.ZipFile(bundle).read("manifest.json"))
    assert manifest["event_count"] == 1 and manifest["student_id"] == "s-101"
    tampered = tmp_path / "t.zip"
    with zipfile.ZipFile(bundle) as src, zipfile.ZipFile(tampered, "w") as dst:
        dst.writestr("manifest.json", src.read("manifest.json"))
        dst.writestr("session.jsonl", src.read("session.jsonl") + b'{"seq":99}\n')
    assert verify_bundle(tampered) is False


def test_find_sessions_lists_only_that_students_files_newest_first(tmp_path):
    import os
    from core.lab.session_log import find_sessions
    a = SessionLog.create(tmp_path, "s-101", clock=FIXED)
    b = SessionLog.create(tmp_path, "s-101", clock=FIXED)
    other = SessionLog.create(tmp_path, "s-1010", clock=FIXED)
    os.utime(a.path, (1000, 1000))
    os.utime(b.path, (2000, 2000))
    assert find_sessions(tmp_path, "s-101") == [b.path, a.path]
    assert other.path not in find_sessions(tmp_path, "s-101")
    assert find_sessions(tmp_path, "") == [] and find_sessions(tmp_path / "missing", "s-101") == []


# ---- which exercises has this student finished? -------------------------------

from core.lab.session_log import completed_exercise_ids


def _session(tmp_path, student, exercise_id, finish):
    log = SessionLog.create(tmp_path, student)
    log.append("session_start", student_id=student, exercise_id=exercise_id)
    if finish:
        log.append("session_end", steps_completed=1)
    return log


def test_only_finished_sessions_count_as_completed(tmp_path):
    _session(tmp_path, "S 101", "practice_a", finish=True)
    _session(tmp_path, "S 101", "practice_b", finish=False)
    _session(tmp_path, "other", "practice_c", finish=True)
    assert completed_exercise_ids(tmp_path, "S_101") == {"practice_a"}      # 'S 101' and 'S_101' are one student


def test_damaged_file_and_missing_folder_do_not_break_the_check(tmp_path):
    log = _session(tmp_path, "s1", "practice_a", finish=True)
    log.path.write_text(log.path.read_text(encoding="utf-8") + '{"seq": 9, "ty', encoding="utf-8")
    (tmp_path / "s1_0000abcd.jsonl").write_text("not json at all\n", encoding="utf-8")
    assert completed_exercise_ids(tmp_path, "s1") == {"practice_a"}
    assert completed_exercise_ids(tmp_path / "nope", "s1") == set() and completed_exercise_ids(tmp_path, "  ") == set()


def test_student_id_case_does_not_matter_when_finding_finished_work(tmp_path):
    _session(tmp_path, "Stu 1", "practice_a", finish=True)
    assert completed_exercise_ids(tmp_path, "stu 1") == {"practice_a"}


def _bundle(tmp_path):
    from core.lab.session_log import SessionLog, export_bundle
    log = SessionLog.create(tmp_path, "s-101")
    log.append("session_start", student_id="s-101", exercise_id="x")
    log.append("session_end", steps_completed=1)
    return log, export_bundle(log.path, tmp_path / "out")


def test_read_bundle_returns_the_events_and_verifies(tmp_path):
    from core.lab.session_log import read_bundle, read_session
    log, bundle = _bundle(tmp_path)
    contents = read_bundle(bundle)
    assert contents.verified and contents.events == read_session(log.path)
    assert contents.sha256 == contents.manifest["sha256"]


def test_read_bundle_reports_a_session_edited_after_export(tmp_path):
    import zipfile
    from core.lab.session_log import read_bundle
    _, bundle = _bundle(tmp_path)
    with zipfile.ZipFile(bundle) as zf:
        raw, manifest = zf.read("session.jsonl"), zf.read("manifest.json")
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("session.jsonl", raw.replace(b"s-101", b"s-999"))
        zf.writestr("manifest.json", manifest)
    assert read_bundle(bundle).verified is False


def test_read_bundle_refuses_a_file_that_is_not_a_turn_in(tmp_path):
    import zipfile
    import pytest
    from core.lab.session_log import read_bundle
    fake = tmp_path / "notes.zip"
    fake.write_text("hello")
    with pytest.raises(ValueError, match="not a turn-in file"):
        read_bundle(fake)
    empty = tmp_path / "empty.zip"
    with zipfile.ZipFile(empty, "w") as zf:
        zf.writestr("readme.txt", "x")
    with pytest.raises(ValueError, match="not a turn-in file"):
        read_bundle(empty)
