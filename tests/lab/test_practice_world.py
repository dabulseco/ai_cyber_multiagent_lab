import csv
import importlib.util
from pathlib import Path

from core.lab.siem import run_query
from core.lab.world import World

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "data/worlds/siem_practice_portal"
ATTACKER = "198.18.44.7"


def q(text, world=None):
    r = run_query(text, (world or World.load(DIR)).events)
    assert r.error is None, r.error
    return r.rows


def test_world_has_90_events_in_three_indexes():
    w = World.load(DIR)
    assert len(w.events) == 90 and {e["index"] for e in w.events} == {"web", "auth", "fileshare"}


def test_attacker_has_the_most_failed_logins_by_a_clear_margin():
    rows = q("search index=auth status=failure | stats count by src_ip | sort -count")
    assert rows[0] == {"src_ip": ATTACKER, "count": 8} and rows[1]["count"] <= 3


def test_attacker_failed_against_four_different_users_and_nobody_else_against_more_than_one():
    rows = q("search index=auth status=failure | stats dc(user) by src_ip | sort -dc(user)")
    assert rows[0] == {"src_ip": ATTACKER, "dc(user)": 4} and rows[1]["dc(user)"] == 1


def test_attacker_succeeded_once_as_dpatel_and_read_one_file():
    rows = q(f"search src_ip={ATTACKER} status=success | table index,user,uri")
    assert rows == [{"index": "auth", "user": "dpatel", "uri": "/portal/login"},
                    {"index": "fileshare", "user": "dpatel", "uri": "/hr/staff_directory.xlsx"}]


def test_full_containment_stops_every_follow_up():
    w = World.load(DIR)
    for cmd in (f"block ip {ATTACKER}", "disable user dpatel", "kill sessions dpatel"):
        assert w.run_action(cmd).ok
    assert w.reveal_followups() == 3
    assert [e["status"] for e in w.events[-3:]] == ["blocked", "blocked", "denied"]
    assert w.check_state({"blocked_ips_include": [ATTACKER], "accounts_disabled": ["dpatel"],
                          "sessions_killed": ["dpatel"]}) == {
        "blocked_ips_include": True, "accounts_disabled": True, "sessions_killed": True}


def test_practice_world_shares_no_answer_with_the_graded_world():
    text = (DIR / "events.csv").read_text(encoding="utf-8") + (DIR / "world.json").read_text(encoding="utf-8")
    for value in ("185.199.111.42", "45.83.64.19", "jlee", "export_q1", "payroll_2026", "campus-mail-reset"):
        assert value not in text


def test_committed_events_match_the_generator():
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts/gen_world_siem_practice.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    with (DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        committed = [tuple(r) for r in csv.reader(f)][1:]
    assert committed == [tuple(str(v) for v in row) for row in gen.build_rows()]
