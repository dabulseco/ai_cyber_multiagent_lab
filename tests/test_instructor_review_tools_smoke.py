"""Instructor Review shows what the text consoles printed and the state the student left."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core.evaluation.replay import load_script, run_replay
from core.lab.session_log import export_bundle
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[1]


def _src(tmp_path: Path) -> str:
    return f"""
from pathlib import Path
import sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from instructor_review_page import instructor_review_page
T = Path(r'{tmp_path}')
instructor_review_page(ROOT, inbox_dir=T / 'inbox', review_dir=T / 'reviews', grade_dir=T / 'grades')
"""


def _page(tmp_path, script_name):
    script = load_script(ROOT / "data" / "replays" / f"{script_name}.json")
    log = run_replay(script, ROOT, TutorAgent(lambda m: "What does the output tell you?", lambda q: []), tmp_path / "logs")
    export_bundle(log, tmp_path / "inbox")
    at = AppTest.from_string(_src(tmp_path)).run(timeout=60)
    assert not at.exception
    parts = [e.value for group in (at.markdown, at.caption, at.text) for e in group]
    return "\n".join(str(p) for p in parts), [df.value for df in at.dataframe]


@pytest.mark.parametrize("script_name, heading, column, printed", [
    ("ot_exposure_careful", "Firewall rules at the student's last answer", "action", "firewall> show rule 60"),
    ("ransomware_edr_careful", "Machines: what the student had changed", "isolated", "edr> kill process bkp01 3344"),
    ("invoice_fraud_careful", "Mail: what the student had changed", "kind", "mail> block sender northf1eld-partners.example"),
    ("supply_chain_careful", "Triage: what the student had changed", "priority", "vuln> find package reportgen-utils"),
    ("insider_exfil_careful", "Firewall rules at the student's last answer", "action", "pcap> show 711"),
    ("leaked_key_careful", "ATT&CK map: what the student had changed", "technique", "attack> map O-05 T1078.004 initial-access"),
    ("sabotage_timeline_careful", "Timeline: what the student had changed", "utc", "timeline> set clock backup fast 7"),
    ("sabotage_timeline_careful", "Clock settings: what the student had changed", "zone", "timeline> search svc-backup-temp"),
    ("access_requests_careful", "Directory changes: what the student had changed", "change", "directory> Unlock-ADAccount r.alvarez"),
    ("access_requests_careful", "Tickets: what the student had changed", "notes", "tickets> show article KB-0104"),
    ("queue_triage_careful", "Tickets: what the student had changed", "linked_to", "tickets> assign Q-503 Network"),
    ("office_network_careful", "Network changes: what the student had changed", "change", "netconfig> set host SCAN-PC gateway 10.40.10.1"),
    ("office_network_careful", "Tickets: what the student had changed", "replies", "tickets> show article KB-301"),
    ("restore_requests_careful", "Backup changes: what the student had changed", "detail", "backup> verify P-0325"),
    ("patch_rollout_careful", "Patch changes: what the student had changed", "change", "patch> move FS-01 Servers"),
    ("device_requests_careful", "Device changes: what the student had changed", "change", "mdm> retire H-0131"),
    ("change_request_careful", "Tickets: what the student had changed", "linked_to", "patch> show compliance KB5048210"),
    ("alert_queue_careful", "Alert decisions: what the student had changed", "decision", "alerts> escalate A-113"),
])
def test_the_review_page_shows_tool_output_and_the_state_left(tmp_path, script_name, heading, column, printed):
    text, tables = _page(tmp_path, script_name)
    assert heading in text and printed in text
    assert any(column in table.columns for table in tables)
    assert "0 rows" not in "\n".join(table.to_string() for table in tables)


def test_the_ransomware_review_shows_which_machines_were_isolated_and_what_was_killed(tmp_path):
    _, tables = _page(tmp_path, "ransomware_edr_careful")
    machines = next(t for t in tables if "isolated" in t.columns).set_index("host")
    assert bool(machines.loc["bkp01", "isolated"]) and not bool(machines.loc["dc01", "isolated"])
    assert "winupd-svc.exe (2260)" in machines.loc["bkp01", "killed"]


def test_the_sabotage_review_shows_the_timeline_in_order_and_the_clock_settings(tmp_path):
    _, tables = _page(tmp_path, "sabotage_timeline_careful")
    timeline = [t for t in tables if "utc" in t.columns][-1]
    assert list(timeline["record"])[:4] == ["H-006", "V-028", "D-012", "D-013"] and timeline["utc"].is_monotonic_increasing
    clocks = [t for t in tables if "zone" in t.columns][-1].set_index("source")
    assert clocks.loc["dc", "zone"] == "UTC-10:00" and clocks.loc["backup", "clock"] == "fast 7:00"


@pytest.mark.parametrize("heading, column, printed", [
    ("Marked calls: what the student had changed", "mark", "agent> mark c13 outside"),
    ("Agent settings: what the student had changed", "approvals", "agent> set account tenant-assist svc-tenant-assist"),
    ("Keys: what the student had changed", "rotated", "agent> rotate key rentpay-key"),
    ("Preserved runs: what the student had changed", "run", "agent> preserve run run-0738"),
])
def test_the_agent_review_shows_the_calls_marked_the_settings_the_keys_and_the_preserved_runs(tmp_path, heading, column, printed):
    # Not the "0 rows" check of the other tools: this lab's SIEM searches can legitimately return "10 rows" and the like.
    text, tables = _page(tmp_path, "agent_injection_careful")
    assert heading in text and printed in text
    assert any(column in table.columns for table in tables)


def test_the_agent_review_does_not_hold_back_what_the_instructor_reads(tmp_path):
    # The judge is sent no console output; the instructor sees the raw text the agent read.
    text, _ = _page(tmp_path, "agent_injection_careful")
    assert "agent> show content req-4472" in text and "records-check.example" in text
