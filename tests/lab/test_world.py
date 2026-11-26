from pathlib import Path
from core.lab.world import World, EVENT_COLUMNS

WORLD = Path(__file__).resolve().parents[2] / "data" / "worlds" / "credential_theft_vpn"


def test_world_loads_pinned_attack_rows():
    w = World.load(WORLD)
    assert len(w.events) == 248 and list(w.events[0].keys()) == EVENT_COLUMNS
    hits = [e for e in w.events if e["src_ip"] == "185.199.111.42"]
    assert [e["status"] for e in hits] == ["failure", "failure", "failure", "success", "success"]
    assert any(e["uri"] == "/finance/export_q1.csv" for e in hits)


def test_actions_change_state_and_report_errors():
    w = World.load(WORLD)
    r = w.run_action("BLOCK IP 185.199.111.42")
    assert r.ok and r.message == "Blocked 185.199.111.42 at the perimeter." and "185.199.111.42" in w.blocked_ips
    assert w.run_action("disable user nobody").message == "Error: no such user 'nobody'"
    assert w.run_action("block ip 999.1.1").message == "Error: '999.1.1' is not a valid IPv4 address"
    assert w.run_action("format c:").message == "Error: unknown command. Type 'help' for available commands."
    assert w.run_action("kill sessions jlee").message == "Terminated 1 active session(s) for jlee."


def test_followups_reflect_no_containment():
    w = World.load(WORLD)
    assert w.reveal_followups() == 3 and w.reveal_followups() == 0
    assert [e["status"] for e in w.events[-3:]] == ["success", "success", "success"]


def test_blocking_only_the_ip_does_not_hold():
    w = World.load(WORLD)
    w.run_action("block ip 185.199.111.42")
    w.reveal_followups()
    assert [e["status"] for e in w.events[-3:]] == ["blocked", "blocked", "success"]


def test_full_containment_holds():
    w = World.load(WORLD)
    for c in ("block ip 185.199.111.42", "disable user jlee", "kill sessions jlee"):
        w.run_action(c)
    w.reveal_followups()
    assert [e["status"] for e in w.events[-3:]] == ["blocked", "blocked", "denied"]
    assert w.check_state(
        {"blocked_ips_include": ["185.199.111.42"], "accounts_disabled": ["jlee"], "sessions_killed": ["jlee"]}
    ) == {"blocked_ips_include": True, "accounts_disabled": True, "sessions_killed": True}


def test_noise_keeps_the_exercise_answerable():
    """The generated noise must not blur the pinned attack evidence."""
    w = World.load(WORLD)
    jlee_vpn_ips = {e["src_ip"] for e in w.events if e["index"] == "vpn" and e["user"] == "jlee"}
    assert jlee_vpn_ips == {"10.5.33.8", "185.199.111.42"}
    assert sum(1 for e in w.events if "export_q1" in e["uri"]) == 1
    assert sum(1 for e in w.events if int(e["bytes"]) > 40_000_000) == 1
    assert not any(e["src_ip"] == "45.83.64.19" for e in w.events)
