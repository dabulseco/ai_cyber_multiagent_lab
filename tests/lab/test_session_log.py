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
