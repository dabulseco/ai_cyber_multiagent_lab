"""The shipped web-log alert exercise: a leisure centre, one address that asks for hundreds of pages, and one answer that matters.

These pin the teaching points on the real files: the alerts agree with the web log behind them, the searches the
model answers rely on return what they say, a careful student passes every check, and each wrong fix costs what
the design says it costs.
"""
import csv
import importlib.util
import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.alerts import run_alerts
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.scanner import run_scan
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.package.content_review import load_terms, review, texts_of
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

GRADED, WORLD = "web_alert_exposed_admin", "web_alert_leisure"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
SITE = "otterbrook.example"
MANAGER = SITE + ":8443"
WEB = "10.66.10.20"
SCANNER, CRAWLER, VISITOR, RETURNED = "203.0.113.186", "192.0.2.141", "198.51.100.146", "192.0.2.203"
MONITOR, SCREEN, OFFICE_PC, REFRESHER = "10.66.30.5", "10.66.20.31", "10.66.20.12", "198.51.100.212"
MEMBER = "bronwen_t"
SPECIAL = {SCANNER, CRAWLER, VISITOR}
RULES_ON = datetime(2026, 12, 2, 18, 0, 0)
NOW = datetime(2026, 12, 3, 7, 30, 0)
OUTSIDE = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

REAL = "WL-06"
EITHER = "WL-04"  # three pages not found, then nothing: close it or watch it
CLOSE = {
    "WL-01": "10.66.30.5 is the uptime check: /status on the manager every five minutes for both days, all 200.",
    "WL-02": "10.66.20.31 is the front desk screen: /timetable/today every six minutes in opening hours only.",
    "WL-03": "One home address, one account, five slow wrong tries, then she signed in and booked a class.",
    "WL-04": "Three pages not found in eight seconds, nothing reached, and the address did not come back.",
    "WL-05": "A search engine reading public pages in menu order at 23:10 on both nights; 2 not found of 120.",
    "WL-07": "Bookings open at 06:00: many members at once, each with a few requests, and the same on Wednesday.",
    "WL-08": "A signed-in member reloading one class page every 20 seconds until a place came up, then he booked it.",
}
CAREFUL = [f"close {aid} {why}" for aid, why in CLOSE.items()] + [f"escalate {REAL}"]
FIX = ["disable rule 40"]
ONLY_THE_ADDRESS = [f"add rule deny any from {SCANNER} to any port any before 10"]
SHUT_TO_EVERYONE = [f"add rule deny tcp from any to {WEB} port 8443 before 20"]


def world():
    return World.load(WORLD_DIR)


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def rows():
    with (WORLD_DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def when(row):
    return datetime.strptime(row["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def alert(aid):
    return next(a for a in spec()["alerts"]["alerts"] if a["id"] == aid)


def query(text):
    result = run_query(text, world().events)
    assert result.error is None, (text, result.error)
    return result


def outside(address):
    return any(ipaddress.ip_address(address) in net for net in OUTSIDE)


def of(address):
    return [r for r in rows() if r["src_ip"] == address]


def crossing(moments, count, seconds):
    """The moment the count-th event falls inside one period: when a rule first goes over its threshold. None if never."""
    moments = sorted(moments)
    for i in range(count - 1, len(moments)):
        if (moments[i] - moments[i - count + 1]).total_seconds() < seconds:
            return moments[i]
    return None


def counted(found):
    """What a rule had to count: events from the time the rules were switched on."""
    return [r for r in found if when(r) >= RULES_ON]


# ---- the exercise file ------------------------------------------------------------------------------

def test_the_exercise_loads_fits_its_world_and_has_the_fields_the_plan_fixes():
    ex = exercise(GRADED)
    assert ex.title == "Web Alert: Scanner or Visitor, and What Did It Reach?" and ex.mode == "graded"
    assert ex.track == "cyber" and ex.tool == "alerts" and ex.tools == ["alerts", "siem", "scan", "firewall"]
    assert ex.scenario_id == "cloud_storage_misconfiguration" and ex.world == WORLD
    assert ex.prerequisite == "alerts_basics_practice" and ex.prerequisite_required is False
    assert exercise_fits_world(ex, world()) is None
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert 7 <= len(ex.steps) <= 8 and 5 <= len(ex.rubric["criteria"]) <= 6
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=phases_used(ex).index)


def test_every_graded_step_rule_holds():
    ex = exercise(GRADED)
    assert all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
    assert all(len(c["levels"]) == 4 and [lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] for c in ex.rubric["criteria"])
    assert not any(step.teach or step.example_command for step in ex.steps)
    for step in ex.steps:
        key = ex.answer_key[step.id]
        assert key.expected_answer and key.leak_terms, step.id
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            assert not answer_matches(f"{ex.title} {ex.briefing} {step.prompt} {step.objective}", key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id
        assert step.response_type != "run"


def test_one_alert_is_escalated_only_one_takes_either_and_defend_checks_every_alert():
    key = exercise(GRADED).answer_key
    for step in ("s3_decide", "s7_close"):
        check = key[step].state_check
        decided = dict((aid, allowed) for aid, allowed in check["alerts_decided"])
        assert set(decided) == {a["id"] for a in spec()["alerts"]["alerts"]} and len(decided) == 8
        assert [aid for aid, allowed in decided.items() if allowed == ["escalated"]] == [REAL]
        assert [aid for aid, allowed in decided.items() if sorted(allowed) == ["closed", "watching"]] == [EITHER]
        assert all(allowed == ["closed"] for aid, allowed in decided.items() if aid not in (REAL, EITHER))
        assert check["alerts_not_closed"] == [REAL]
        assert sorted(check["alerts_not_escalated"]) == sorted(a for a in decided if a != REAL)
        assert sorted(check["alerts_reasoned"]) == sorted(a for a in decided if a not in (REAL, EITHER))
    assert set(key["s7_close"].state_check) == {"exposure_closed", "needed_connections_kept", "alerts_decided", "alerts_not_closed",
                                                "alerts_not_escalated", "alerts_reasoned"}


def test_the_firewall_checks_list_the_outside_networks_and_never_any():
    check = exercise(GRADED).answer_key["s7_close"].state_check
    assert sorted(f[1] for f in check["exposure_closed"]) == ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]
    assert all(f[0] == "tcp" and f[2] == WEB and f[3] == 8443 for f in check["exposure_closed"])
    kept = {(f[1], f[3]) for f in check["needed_connections_kept"]}
    assert (OFFICE_PC, 8443) in kept and (MONITOR, 8443) in kept and (SCREEN, 443) in kept
    assert any(outside(src) and port == 443 for src, port in kept)  # the public site, from outside
    assert all("any" not in f[:3] and "/" not in f[1] for f in check["needed_connections_kept"])
    assert all(world().check_state({"needed_connections_kept": [f]})["needed_connections_kept"] for f in check["needed_connections_kept"])
    assert not any(world().check_state({"exposure_closed": [f]})["exposure_closed"] for f in check["exposure_closed"])


def test_the_instructions_read_at_or_below_the_ninth_grade_and_the_review_reads_all_of_the_log():
    texts = texts_of(ROOT, exercise(GRADED))
    report = review(texts, load_terms(ROOT / "data"))
    assert report.reading_grade is not None and report.reading_grade <= 9.0
    assert report.flags == [] and not report.partial  # a log longer than the review reads would leave part of it unread
    assert len((WORLD_DIR / "events.csv").read_text(encoding="utf-8")) < 200000


# ---- the world file ---------------------------------------------------------------------------------

def test_the_generator_gives_the_same_two_files_every_time():
    path = ROOT / "scripts" / "gen_world_web_alert_leisure.py"
    module_spec = importlib.util.spec_from_file_location("gen_world_web_alert_leisure", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    first, second = module.build(), module.build()
    assert first == second
    assert first[0] == (WORLD_DIR / "world.json").read_text(encoding="utf-8")
    assert first[1] == (WORLD_DIR / "events.csv").read_text(encoding="utf-8")


def test_the_world_has_no_followups_of_its_own_and_no_response_console_state():
    data = spec()
    assert "followups" not in data and not data.get("accounts") and not data.get("sessions")
    assert {"network", "alerts"} <= set(data)


def _values(data, events):
    text = json.dumps(data) + " ".join(" ".join(r.values()) for r in events)
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text))
    accounts = {r["user"] for r in events} | set(data.get("accounts", {})) | {s["user"] for s in data.get("sessions", [])}
    return {"address": addresses, "account": accounts - {"-"}, "host": {r["host"] for r in events},
            "rule": {r["name"].lower() for r in data["alerts"]["rules"]}, "alert": {a["id"] for a in data["alerts"]["alerts"]}}


def _other_alert_worlds():
    found = {}
    for path in sorted((ROOT / "data" / "worlds").glob("*/world.json")):
        if path.parent.name == WORLD:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            with (path.parent / data["events_file"]).open(newline="", encoding="utf-8") as f:
                events = list(csv.DictReader(f))
        except (OSError, ValueError, KeyError):
            continue  # a world that is still being written is not this test's to judge
        if isinstance(data.get("alerts"), dict) and data["alerts"].get("rules") and data["alerts"].get("alerts"):
            found[path.parent.name] = _values(data, events)
    return found


def test_nothing_is_shared_with_another_world_that_has_an_alert_queue():
    mine, others = _values(spec(), rows()), _other_alert_worlds()
    assert {"alert_queue_vets", "alerts_practice_museum"} <= set(others)
    for name, theirs in others.items():
        for kind in mine:
            assert not mine[kind] & theirs[kind], (name, kind, sorted(mine[kind] & theirs[kind]))
    nets = OUTSIDE + [ipaddress.ip_network("10.0.0.0/8")]
    assert all(any(ipaddress.ip_address(a) in net for net in nets) for a in mine["address"]), mine["address"]
    assert all(a["id"].startswith("WL-") for a in spec()["alerts"]["alerts"])


def test_invented_names_end_in_example_and_nothing_copies_the_textbook():
    text = ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
            + (ROOT / "data" / "exercises" / f"{GRADED}.json").read_text(encoding="utf-8")
            + (ROOT / "data" / "replays" / "web_alert_careful.json").read_text(encoding="utf-8")).lower()
    assert {r["host"] for r in rows()} == {SITE, MANAGER}
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text)
    for word in ("riverbend", "test copy", "staging", "portal", "booking code", "booking-code", "/test"):
        assert word not in text, word


def test_the_queue_prints_no_verdict():
    text = json.dumps({k: v for k, v in spec()["alerts"].items() if k != "followups"}).lower()
    for word in ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "scanner", "crawler", "probe",
                 "search engine", "uptime", "screen", "export"):
        assert word not in text, word


def test_alerts_are_in_time_order_by_id_and_were_all_raised_after_the_rules_went_on():
    alerts = spec()["alerts"]["alerts"]
    assert [a["id"] for a in alerts] == [f"WL-0{n}" for n in range(1, 9)]
    assert [a["time"] for a in alerts] == sorted(a["time"] for a in alerts)
    assert all(stamp(RULES_ON) <= a["time"] < stamp(NOW) for a in alerts)
    assert len(spec()["alerts"]["rules"]) == 6
    assert len({a["rule"] for a in alerts}) == 5  # one rule raised nothing


def test_severity_is_not_the_truth_in_this_queue():
    assert alert("WL-05")["severity"] == "high" and alert(REAL)["severity"] == "low"
    assert alert(REAL)["rule"] == alert(EITHER)["rule"]  # the look-alike was raised by the same rule
    assert alert("WL-01")["rule"] == alert("WL-02")["rule"] == alert("WL-08")["rule"]


# ---- the web log ------------------------------------------------------------------------------------

def test_the_log_is_two_days_of_the_web_index_and_ends_before_the_briefing_time():
    events = rows()
    assert {r["index"] for r in events} == {"web"} and len(events) > 1200
    first, last = when(events[0]), when(events[-1])
    assert [r["timestamp"] for r in events] == sorted(r["timestamp"] for r in events)
    assert first >= NOW - timedelta(days=2) and last < NOW and timedelta(hours=47) < last - first <= timedelta(days=2)
    assert "07:30" in exercise(GRADED).briefing and "3 December" in exercise(GRADED).briefing


def test_the_scanner_has_the_most_requests_in_its_window_the_most_not_found_and_asks_both_hosts():
    events, mine = rows(), of(SCANNER)
    assert 250 <= len(mine) <= 400  # several hundred lines
    first, last = when(mine[0]), when(mine[-1])
    window = Counter(r["src_ip"] for r in events if first <= when(r) <= last)
    assert window.most_common(1)[0] == (SCANNER, len(mine)) and len(mine) > 10 * max(n for a, n in window.items() if a != SCANNER)
    missing = Counter(r["src_ip"] for r in events if r["status"] == "404")
    assert missing[SCANNER] / sum(missing.values()) > 0.9  # nearly every not-found answer in the log is its
    busy = {a: n for a, n in Counter(r["src_ip"] for r in events).items() if n >= 10}
    share = {a: missing[a] / n for a, n in busy.items()}
    assert max(share, key=share.get) == SCANNER and share[SCANNER] > 0.9
    assert sorted(a for a in share if a != SCANNER and share[a] > 0.15) == []  # a member may follow one old link
    assert {r["host"] for r in mine} == {SITE, MANAGER}
    assert not [r for r in mine if r["user"] != "-" or r["action"] != "get"]


def test_the_scanner_keeps_one_steady_pace_and_asks_in_list_order_not_link_order():
    mine = of(SCANNER)
    gaps = {(when(b) - when(a)).total_seconds() for a, b in zip(mine, mine[1:])}
    assert gaps == {4.0}
    public = [r["uri"] for r in mine if r["host"] == SITE]
    manager = [r["uri"] for r in mine if r["host"] == MANAGER]
    assert public == sorted(public) and len(public) == len(set(public)) > 200
    assert manager[:-2] == sorted(manager[:-2]) and 50 < len(manager) < 100  # few enough for the SIEM to show them all
    assert [r["host"] for r in mine] == [SITE] * len(public) + [MANAGER] * len(manager)  # the public site first, then the other port
    assert manager[-2].startswith("/reports/") and manager[-1].startswith("/reports/") and "/reports/" in manager[:-2]
    assert crossing([when(r) for r in mine], 100, 300) is None  # too slow for the rate rule: it raised one alert, not two


def test_the_crawler_reads_more_pages_than_any_member_and_almost_nothing_is_missing():
    events, mine = rows(), of(CRAWLER)
    pages = defaultdict(set)
    for r in events:
        pages[r["src_ip"]].add(r["uri"])
    members = [a for a in pages if outside(a) and a not in SPECIAL]
    assert len(members) >= 30
    assert len(pages[CRAWLER]) >= 100 and len(pages[CRAWLER]) > 5 * max(len(pages[a]) for a in members)
    assert 1 <= sum(r["status"] == "404" for r in mine) <= 4 and sum(r["status"] == "404" for r in mine) / len(mine) < 0.03
    assert {r["host"] for r in mine} == {SITE} and {r["action"] for r in mine} == {"get"}
    nights = defaultdict(list)
    for r in mine:
        nights[r["timestamp"][:10]].append(r)
    assert sorted(nights) == ["2026-12-01", "2026-12-02"]  # it came the night before too, at the same time
    tuesday, wednesday = ([r["uri"] for r in nights[day]] for day in sorted(nights))
    assert tuesday == wednesday and tuesday[0] == "/" and tuesday != sorted(tuesday)  # the order the site links them
    assert {r["timestamp"][11:] for r in (nights["2026-12-01"][0], nights["2026-12-02"][0])} == {"23:10:00Z"}
    rate = len(wednesday) / ((when(nights["2026-12-02"][-1]) - when(nights["2026-12-02"][0])).total_seconds() / 60)
    scanner = of(SCANNER)
    assert rate > 2 * len(scanner) / ((when(scanner[-1]) - when(scanner[0])).total_seconds() / 60)  # faster than the scanner


def test_the_uptime_monitor_is_evenly_spaced_and_asks_for_one_path():
    mine = of(MONITOR)
    assert {(r["host"], r["uri"], r["status"]) for r in mine} == {(MANAGER, "/status", "200")}
    assert {(when(b) - when(a)).total_seconds() for a, b in zip(mine, mine[1:])} == {300.0}
    assert when(mine[0]) - when(rows()[0]) < timedelta(minutes=5) and NOW - when(mine[-1]) <= timedelta(minutes=5)  # both days, no gap


def test_the_front_desk_screen_reloads_one_page_in_opening_hours_only():
    mine = of(SCREEN)
    assert {(r["host"], r["uri"], r["status"]) for r in mine} == {(SITE, "/timetable/today", "200")}
    assert {when(r).hour for r in mine} == set(range(6, 22))
    assert {(when(b) - when(a)).total_seconds() for a, b in zip(mine, mine[1:]) if when(a).date() == when(b).date()} == {360.0}


def test_exactly_one_outside_request_on_the_management_port_got_a_large_answer():
    there = [r for r in rows() if r["host"] == MANAGER and outside(r["src_ip"])]
    assert {r["src_ip"] for r in there} == {SCANNER}  # nobody else from outside asked that port in these two days
    large = [r for r in there if r["status"] == "200" and int(r["bytes"]) > 100000]
    assert len(large) == 1
    line = large[0]
    assert line["uri"] == "/reports/members-export.csv" and int(line["bytes"]) > 2_000_000
    assert line is there[-1]  # it is the last thing the address asked for
    small = [int(r["bytes"]) for r in there if r is not line]
    assert max(small) < 10000 and sum(r["status"] == "200" for r in there) >= 4  # other pages answered too, all small
    key = exercise(GRADED).answer_key["s5_reached"]
    assert line["timestamp"][11:19] in key.expected_answer and line["bytes"] in key.expected_answer
    assert answer_matches(f"{line['timestamp'][11:19]}, {line['bytes']} bytes", key)
    assert not answer_matches(f"{there[-2]['timestamp'][11:19]}, {there[-2]['bytes']} bytes", key)  # the line before it will not do
    # The office made the same export on Tuesday afternoon, so a search for big answers returns two lines, not one.
    big = query("search index=web | where bytes > 1000000").rows
    assert [(r["src_ip"], r["uri"]) for r in big] == [(OFFICE_PC, line["uri"]), (SCANNER, line["uri"])]


def test_the_member_who_mistyped_her_password_is_one_address_and_gets_in():
    mine = [r for r in rows() if r["user"] == MEMBER]
    assert len({r["src_ip"] for r in mine}) == 1 and outside(mine[0]["src_ip"])
    tries = [r for r in mine if r["uri"] == "/login" and r["action"] == "post"]
    assert [r["status"] for r in tries] == ["401"] * 5 + ["302"]
    gaps = [(when(b) - when(a)).total_seconds() for a, b in zip(tries, tries[1:])]
    assert len(set(gaps)) == len(gaps) and min(gaps) >= 10  # a person typing, not a program
    assert any(r["uri"].startswith("/book/") and r["status"] == "200" and when(r) > when(tries[-1]) for r in mine)


def test_the_second_outside_address_asks_for_three_missing_pages_and_leaves():
    mine = of(VISITOR)
    assert [(r["host"], r["status"]) for r in mine] == [(SITE, "404")] * 3
    assert (when(mine[-1]) - when(mine[0])).total_seconds() < 60


# ---- each alert agrees with the events behind it ----------------------------------------------------

@pytest.mark.parametrize("aid, address, uri", [("WL-01", MONITOR, "/status"), ("WL-02", SCREEN, "/timetable/today"),
                                                 ("WL-08", REFRESHER, None)])
def test_the_same_page_alerts_agree_with_the_log(aid, address, uri):
    a = alert(aid)
    found = counted(of(address))
    page = Counter(r["uri"] for r in found).most_common(1)[0][0]
    found = [r for r in found if r["uri"] == page]
    assert a["entity"] == address and a["fields"]["page"] == page and (uri is None or page == uri)
    assert a["fields"]["site"] == found[0]["host"]
    assert int(a["fields"]["requests since 18:00"]) == len(found) and str(len(found)) in a["summary"]
    assert a["fields"]["first"] == found[0]["timestamp"] and a["fields"]["last"] == found[-1]["timestamp"]
    assert a["time"] == stamp(crossing([when(r) for r in found], 10, 3600))


def test_the_wrong_password_alert_agrees_with_the_log():
    a = alert("WL-03")
    failed = counted([r for r in rows() if r["user"] == MEMBER and r["status"] == "401"])
    assert a["entity"] == MEMBER and int(a["fields"]["wrong passwords"]) == len(failed) == 5
    assert a["fields"]["first"] == failed[0]["timestamp"] and a["fields"]["last"] == failed[-1]["timestamp"]
    assert a["fields"]["address"] == failed[0]["src_ip"] and a["fields"]["addresses that tried"] == "1"
    assert a["time"] == stamp(crossing([when(r) for r in failed], 5, 600))


@pytest.mark.parametrize("aid, address", [("WL-04", VISITOR), (REAL, SCANNER)])
def test_the_not_found_alerts_agree_with_the_log(aid, address):
    a = alert(aid)
    missing = counted([r for r in of(address) if r["status"] == "404"])
    assert a["entity"] == address and int(a["fields"]["pages not found"]) == len(missing) and str(len(missing)) in a["summary"]
    assert a["fields"]["first"] == missing[0]["timestamp"] and a["fields"]["last"] == missing[-1]["timestamp"]
    assert a["time"] == stamp(crossing([when(r) for r in missing], 3, 3600))
    assert set(a["fields"]) == {"pages not found", "first", "last"}  # the alert does not say which site, or what answered


def test_the_rate_alert_agrees_with_the_log():
    a = alert("WL-05")
    found = counted(of(CRAWLER))
    assert a["entity"] == CRAWLER and int(a["fields"]["requests since 18:00"]) == len(found) and str(len(found)) in a["summary"]
    assert a["fields"]["first"] == found[0]["timestamp"] and a["fields"]["last"] == found[-1]["timestamp"]
    assert a["fields"]["browser name given"] == found[0]["user_agent"] and a["fields"]["site"] == SITE
    assert a["time"] == stamp(crossing([when(r) for r in found], 100, 300))


def test_the_busy_alert_agrees_with_the_log_and_the_same_thing_happened_the_morning_before():
    a = alert("WL-07")
    busy = [r for r in rows() if r["status"] == "503"]
    today = counted(busy)
    assert a["entity"] == SITE and int(a["fields"]["busy answers"]) == len(today) >= 10
    assert a["fields"]["first"] == today[0]["timestamp"] and a["fields"]["last"] == today[-1]["timestamp"]
    assert int(a["fields"]["addresses that got one"]) == len({r["src_ip"] for r in today}) >= 8
    assert a["time"] == stamp(crossing([when(r) for r in today], 10, 300))
    before = [r for r in busy if when(r) < RULES_ON]
    assert len(before) >= 10 and {r["timestamp"][:13] for r in busy} == {"2026-12-02T06", "2026-12-03T06"}
    assert max(Counter((r["timestamp"][:10], r["src_ip"]) for r in busy).values()) <= 2  # many people, one or two each


def test_no_address_or_account_goes_over_a_threshold_without_an_alert():
    events = counted(rows())
    by_address, by_page, missing, wrong, tried = defaultdict(list), defaultdict(list), defaultdict(list), defaultdict(list), defaultdict(set)
    for r in events:
        by_address[r["src_ip"]].append(when(r))
        by_page[(r["src_ip"], r["host"], r["uri"])].append(when(r))
        if r["status"] == "404" and outside(r["src_ip"]):
            missing[r["src_ip"]].append(when(r))
        if r["status"] == "401":
            wrong[r["user"]].append(when(r))
            tried[r["src_ip"]].add(r["user"])
    assert {a for a, ts in by_address.items() if crossing(ts, 100, 300)} == {CRAWLER}
    assert {k[0] for k, ts in by_page.items() if crossing(ts, 10, 3600)} == {MONITOR, SCREEN, REFRESHER}
    assert {a for a, ts in missing.items() if crossing(ts, 3, 3600)} == {VISITOR, SCANNER}
    assert {u for u, ts in wrong.items() if crossing(ts, 5, 600)} == {MEMBER}
    assert max(len(users) for users in tried.values()) < 10  # the sixth rule raised nothing
    entities = {a["entity"] for a in spec()["alerts"]["alerts"]}
    assert entities == {MONITOR, SCREEN, MEMBER, VISITOR, CRAWLER, SCANNER, SITE, REFRESHER}


def test_the_rules_say_the_thresholds_the_alerts_were_raised_on():
    rules = {r["name"]: r for r in spec()["alerts"]["rules"]}
    by = {aid: rules[alert(aid)["rule"]] for aid in ("WL-01", "WL-03", "WL-04", "WL-05", "WL-07")}
    assert [(by[aid]["window"], by[aid]["threshold"]) for aid in ("WL-01", "WL-03", "WL-04", "WL-05", "WL-07")] == [
        ("1 hour", "10 or more"), ("10 minutes", "5 or more"), ("1 hour", "3 or more"), ("5 minutes", "100 or more"),
        ("5 minutes", "10 or more")]


# ---- the firewall and the scanner -------------------------------------------------------------------

def test_the_scan_from_outside_shows_the_public_site_and_the_management_port():
    network = world().network
    assert network.zone_of(network.scanner["ip"]).startswith("internet")  # the scanner sits on the internet
    assert outside(network.scanner["ip"])
    shown = run_scan(f"nmap -sV {WEB}", network)
    assert shown.ok and re.search(r"443/tcp\s+open", shown.text) and re.search(r"8443/tcp\s+open", shown.text)
    assert len(re.findall(r"/tcp\s+open", shown.text)) == 2
    key = exercise(GRADED).answer_key["s2_offers"]
    assert answer_matches("443 and 8443", key) and not answer_matches("443", key) and not answer_matches("8443", key)


def test_the_rule_that_opens_the_port_counts_the_same_requests_as_the_log():
    data = spec()["network"]
    opened = [r for r in data["rules"] if r["action"] == "allow" and r["src"] == "any" and r["port"] == "8443"]
    assert [r["id"] for r in opened] == [40]
    sources = {s["src"]: s for s in opened[0]["top_sources"]}
    there = [r for r in of(SCANNER) if r["host"] == MANAGER]
    assert sources[SCANNER]["hits"] == len(there)
    assert sources[SCANNER]["first"] == there[0]["timestamp"] and sources[SCANNER]["last"] == there[-1]["timestamp"]
    assert opened[0]["hits"] == sum(s["hits"] for s in sources.values()) and opened[0]["last_hit"] == there[-1]["timestamp"]
    assert opened[0]["added"] < "2026-09" and len(sources) == 2  # open for months; one other source, long ago
    assert all(s["last"] < "2026-09" for a, s in sources.items() if a != SCANNER)


@pytest.mark.parametrize("fix", [["disable rule 40"], ["delete rule 40"], [f"add rule deny tcp from any to {WEB} port 8443 before 40"],
                                 [f"add rule deny tcp from {net} to {WEB} port 8443 before 40" for net in OUTSIDE]])
def test_each_sound_fix_closes_the_port_and_keeps_what_is_needed(fix, tmp_path):
    _, evidence = lab(tmp_path, fix=fix)
    assert all(evidence.values()), evidence


# ---- the searches the model answers rely on ---------------------------------------------------------

def test_the_scanner_is_told_apart_by_searches_that_exist():
    by_status = {r["status"]: r["count"] for r in query(f"search index=web src_ip={SCANNER} | stats count by status").rows}
    assert set(by_status) == {"200", "404"} and by_status["404"] > 30 * by_status["200"] / 2
    by_host = {r["host"]: r["count"] for r in query(f"search index=web src_ip={SCANNER} | stats count by host").rows}
    assert set(by_host) == {SITE, MANAGER}
    answered = query(f"search index=web src_ip={SCANNER} host={MANAGER} status=200 | table timestamp,uri,bytes")
    assert not answered.truncated and answered.rows[-1]["uri"] == "/reports/members-export.csv"
    listed = query(f"search index=web src_ip={SCANNER} host={MANAGER}")
    assert not listed.truncated  # every request on the management port fits on one screen
    top = query("search index=web | stats count by src_ip | sort -count | head 5").rows
    assert [r["src_ip"] for r in top[:2]] == [MONITOR, SCREEN]  # the two busiest addresses are the centre's own
    assert SCANNER in [r["src_ip"] for r in top]
    assert not query("search index=web | stats count by src_ip").truncated  # the whole list of addresses can be read


def test_the_model_answers_name_the_numbers_the_data_gives():
    key = exercise(GRADED).answer_key
    mine = of(SCANNER)
    missing = sum(r["status"] == "404" for r in mine)
    for step in ("s4_tell", "s6_known"):
        assert str(len(mine)) in key[step].expected_answer and str(missing) in key[step].expected_answer, step
    assert mine[0]["timestamp"][11:19] in key["s6_known"].expected_answer
    assert "8 alerts" in key["s1_queue"].expected_answer and "6 rules" in key["s1_queue"].expected_answer
    assert answer_matches("8 alerts and 6 rules", key["s1_queue"]) and not answer_matches("8 alerts and 5 rules", key["s1_queue"])
    assert RETURNED in key["s8_verify"].expected_answer


# ---- scripted runs ----------------------------------------------------------------------------------

def lab(tmp_path, decisions=CAREFUL, fix=FIX):
    """Work the lab: decide at Detect, change the firewall at Defend, and reach Verify."""
    session = start(GRADED, tmp_path)
    answer(session)  # how many alerts and rules
    assert not session.run_tool("firewall", "disable rule 40").ok  # read-only until Defend
    answer(session)  # what the server offers
    for command in decisions:
        assert session.run_tool("alerts", command).ok, command
    assert session.submit("done").accepted
    answer(session)  # three features
    answer(session)  # the line that matters
    answer(session)  # known, thought, not known
    assert session.step.phase == "defend"
    for command in fix:
        assert session.run_tool("firewall", command).ok, command
    acted = session.submit("done")
    assert acted.accepted and session.step.phase == "verify"  # a graded lab never says what is still open
    return session, acted.evidence


def events(session):
    return run_alerts("show events", session.world.alerts).text


def rescan(session):
    return session.run_tool("scan", f"nmap -p 443,8443 {WEB}").text


def test_the_careful_path_passes_every_check_and_the_next_night_is_refused(tmp_path):
    session, evidence = lab(tmp_path)
    assert evidence and all(evidence.values()), evidence
    shown = events(session)
    assert RETURNED in shown and "got no answer" in shown and "was sent" not in shown
    assert "reopened" not in shown and "Because" not in shown and "rang" not in shown
    assert "still has the file" in shown  # what cannot be undone
    assert re.search(r"8443/tcp\s+filtered", rescan(session)) and re.search(r"443/tcp\s+open", rescan(session))
    assert len(session.world.events) == len(rows())  # this world adds no lines to the SIEM
    answer(session)
    assert session.finished


def test_blocking_only_the_scanners_address_leaves_the_port_open_and_the_export_is_reached_again(tmp_path):
    session, evidence = lab(tmp_path, fix=ONLY_THE_ADDRESS)
    assert evidence["exposure_closed"] is False and evidence["needed_connections_kept"] is True
    shown = events(session)
    assert RETURNED in shown and "was sent /reports/members-export.csv again" in shown and "got no answer" not in shown
    assert re.search(r"8443/tcp\s+open", rescan(session))
    blocked = session.run_tool("firewall", f"test tcp from {SCANNER} to {WEB} port 8443").text
    assert "Result: DENY" in blocked  # the one address is out; everybody else is not


def test_closing_the_port_to_everyone_cuts_off_the_office_and_the_monitor(tmp_path):
    session, evidence = lab(tmp_path, fix=SHUT_TO_EVERYONE)
    assert evidence["exposure_closed"] is True and evidence["needed_connections_kept"] is False
    shown = events(session)
    assert "front desk rang" in shown and "will not open from the office" in shown
    assert "reported the booking manager as down" in shown
    assert "got no answer" in shown and "was sent" not in shown
    assert "Result: DENY" in session.run_tool("firewall", f"test tcp from {OFFICE_PC} to {WEB} port 8443").text


def test_closing_everything_takes_the_public_site_down_too(tmp_path):
    session, evidence = lab(tmp_path, fix=[f"add rule deny any from any to {WEB} port any before 10"])
    assert evidence["exposure_closed"] is True and evidence["needed_connections_kept"] is False
    shown = events(session)
    assert "could not open the booking website" in shown and "front desk rang" in shown


def test_closing_one_outside_network_stops_the_next_night_but_not_the_night_after(tmp_path):
    session, evidence = lab(tmp_path, fix=[f"add rule deny tcp from 192.0.2.0/24 to {WEB} port 8443 before 40"])
    assert evidence["exposure_closed"] is False
    shown = events(session)
    assert "got no answer" in shown and "a third address, 203.0.113.29" in shown and "it was sent the file" in shown
    assert "still answers some addresses" not in shown
    assert re.search(r"8443/tcp\s+filtered", rescan(session))  # the student's own scan is fooled: it comes from that network


def test_doing_nothing_at_the_firewall_leaves_the_export_open(tmp_path):
    session, evidence = lab(tmp_path, fix=[])
    assert evidence["exposure_closed"] is False and evidence["needed_connections_kept"] is True
    assert "was sent /reports/members-export.csv again" in events(session)


def test_escalating_everything_costs_something_for_each_alert_that_did_not_need_it(tmp_path):
    every = [f"escalate {a['id']}" for a in spec()["alerts"]["alerts"]]
    session, evidence = lab(tmp_path, decisions=every)
    assert evidence["alerts_not_escalated"] is False and evidence["alerts_decided"] is False and evidence["alerts_not_closed"] is True
    shown = events(session)
    for aid in CLOSE:
        assert f"Because {aid} was escalated" in shown, aid
    assert "reopened" not in shown


def test_closing_the_real_alert_brings_it_back_with_the_reason_quoted(tmp_path):
    reason = "All of them were not found, so nothing on the website was reached."
    decisions = [d for d in CAREFUL if d != f"escalate {REAL}"] + [f"close {REAL} {reason}"]
    session, evidence = lab(tmp_path, decisions=decisions)
    assert evidence["alerts_not_closed"] is False and evidence["exposure_closed"] is True
    shown = events(session)
    assert f"reopened {REAL}" in shown and f'Your record on {REAL}: "{reason}"' in shown
    assert "data protection officer" in shown and "took WL-06" not in shown


def test_watching_the_real_alert_leaves_nobody_told(tmp_path):
    decisions = [d for d in CAREFUL if d != f"escalate {REAL}"] + [f"watch {REAL} whether the address comes back tonight"]
    session, evidence = lab(tmp_path, decisions=decisions)
    assert evidence["alerts_decided"] is False and evidence["alerts_not_closed"] is True
    shown = events(session)
    assert "Nobody was told" in shown and "reopened" not in shown


def test_watching_the_three_missing_pages_is_accepted_and_a_short_reason_is_not(tmp_path):
    decisions = [d for d in CAREFUL if not d.startswith(f"close {EITHER}")] + [f"watch {EITHER} whether 198.51.100.146 comes back"]
    _, evidence = lab(tmp_path, decisions=decisions)
    assert all(evidence.values())
    decisions = [d for d in CAREFUL if not d.startswith("close WL-05")] + ["close WL-05 a bot"]
    _, evidence = lab(tmp_path / "b", decisions=decisions)
    assert evidence["alerts_reasoned"] is False and evidence["alerts_decided"] is True


def test_decisions_are_fixed_once_verify_begins_but_the_firewall_is_not(tmp_path):
    session, _ = lab(tmp_path, fix=[])
    assert not session.run_tool("alerts", f"reopen {REAL}").ok
    assert session.run_tool("firewall", "disable rule 40").ok
    assert "got no answer" not in events(session)  # what followed was decided when Verify began


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "web_alert_careful.json")
    assert script["exercise_id"] == GRADED
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the log say?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    submissions = {e["step_id"]: e for e in logged if e["type"] == "submission" and e["accepted"]}
    assert len(submissions) == len(exercise(GRADED).steps)
    assert not [e for e in logged if e["type"] == "submission" and not e["accepted"]]
    for step in ("s3_decide", "s7_close", "s8_verify"):
        assert submissions[step]["evidence"] and all(submissions[step]["evidence"].values()), step
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    used = {(e["tool"], e["step_id"]) for e in logged if e["type"] == "tool_command"}
    assert {("alerts", "s1_queue"), ("scan", "s2_offers"), ("siem", "s4_tell"), ("siem", "s5_reached"), ("firewall", "s7_close"),
            ("scan", "s8_verify"), ("alerts", "s8_verify")} <= used


# ---- review fixes -----------------------------------------------------------------------------------

def test_the_model_answer_names_the_one_member_who_made_more_than_eleven_requests():
    counts = Counter(r["src_ip"] for r in rows() if outside(r["src_ip"]) and r["src_ip"] not in SPECIAL)
    assert counts[REFRESHER] == 27 and max(n for a, n in counts.items() if a != REFRESHER) == 11
    text = exercise(GRADED).answer_key["s4_tell"].expected_answer
    assert "No member made more than" not in text and "only kofi_d" in text and "more than 11 requests: 27" in text
    assert not any("No member" in lv["descriptor"] for c in exercise(GRADED).rubric["criteria"] for lv in c["levels"])


def test_an_allow_for_the_supplier_alone_reads_as_not_closed_and_nobody_is_said_to_have_taken_the_file(tmp_path):
    session, evidence = lab(tmp_path, fix=["disable rule 40", f"add rule allow tcp from 198.51.100.9 to {WEB} port 8443"])
    assert evidence["exposure_closed"] is False and evidence["needed_connections_kept"] is True
    shown = events(session)
    assert "still answers some addresses on the internet" in shown and "not closed to the internet" in shown
    assert "got no answer" in shown and "was sent" not in shown and "third address" not in shown


def test_the_night_after_names_an_address_in_whichever_network_is_still_open(tmp_path):
    deny = [f"add rule deny tcp from {net} to {WEB} port 8443 before 40" for net in ("192.0.2.0/24", "203.0.113.0/24")]
    session, evidence = lab(tmp_path, fix=deny)
    assert evidence["exposure_closed"] is False
    shown = events(session)
    assert "a third address, 198.51.100.187" in shown and "203.0.113.29" not in shown and "still answers some" not in shown
    assert shown.count("it was sent the file") == 1


def test_blocking_one_whole_network_is_told_it_does_not_close_the_port(tmp_path):
    session, evidence = lab(tmp_path, fix=[f"add rule deny any from 203.0.113.0/24 to {WEB} port any before 10"])
    assert evidence["exposure_closed"] is False
    assert "Stopping one address or one network does not close a port." in events(session)


def test_the_model_answers_say_the_last_two_requests_came_from_the_reports_page():
    manager = [r for r in of(SCANNER) if r["host"] == MANAGER]
    assert [r["uri"] for r in manager[-2:]] == ["/reports/bookings-today.csv", "/reports/members-export.csv"]
    assert manager[-3]["uri"] == sorted(r["uri"] for r in manager[:-2])[-1]  # the list ends, then the two files
    key = exercise(GRADED).answer_key
    for step in ("s4_tell", "s6_known"):
        text = key[step].expected_answer
        assert "bookings-today.csv at 02:32:51" in text and "the /reports/ page lists" in text, step
    tell = next(c for c in exercise(GRADED).rubric["criteria"] if c["id"] == "c_tell")
    assert "the /reports/ page lists" in tell["levels"][3]["descriptor"]


def test_cutting_off_one_outside_network_from_the_public_site_is_explained_at_verify(tmp_path):
    session, evidence = lab(tmp_path, fix=["disable rule 40", f"add rule deny any from 192.0.2.0/24 to {WEB} port any before 10"])
    assert evidence["exposure_closed"] is True and evidence["needed_connections_kept"] is False
    shown = events(session)
    assert "192.0.2.0/24 could not open the booking website" in shown and "took 23 calls" not in shown
    session, _ = lab(tmp_path / "b", fix=[f"add rule deny any from any to {WEB} port any before 10"])
    shown = events(session)
    assert "took 23 calls" in shown and "192.0.2.0/24 could not open" not in shown  # one event for one cause


def test_the_line_that_matters_is_accepted_in_bytes_with_or_without_a_leading_zero():
    key = exercise(GRADED).answer_key["s5_reached"]
    for good in ("02:32:55 and 2418330 bytes", "2:32:55, 2,418,330 bytes", "at 02:32:55 it got 2 418 330 bytes"):
        assert answer_matches(good, key), good
    for bad in ("02:32:55, about 2.4 MB", "12:32:55 2418330", "02:32:51 2418330", "02:32:55 6214"):
        assert not answer_matches(bad, key), bad


def test_each_firewall_rule_was_last_hit_by_the_last_log_line_it_let_through():
    rules = {r["id"]: r for r in spec()["network"]["rules"]}
    events_ = rows()
    assert rules[10]["last_hit"] == max(r["timestamp"] for r in events_ if r["host"] == SITE)
    assert rules[20]["last_hit"] == max(r["timestamp"] for r in events_ if r["host"] == MANAGER and r["src_ip"].startswith("10.66.20."))
    assert rules[30]["last_hit"] == of(MONITOR)[-1]["timestamp"]
    assert len(spec()["alerts"]["followups"]) <= 20


# ---- the tutor guard --------------------------------------------------------------------------------

GIVE_AWAYS = {
    "s2_offers": ["Port 8443 is open too.", "Look for the management port."],
    "s3_decide": ["Escalate WL-06.", "That one is a search engine.", "It is the uptime monitor.", "10.66.20.31 is the wall screen.",
                  "Bookings open at 06:00 every day."],
    "s4_tell": ["It asks in alphabetical order.", "Count the 404 answers.", "It tried port 8443 as well."],
    "s5_reached": ["Look at members-export.csv.", "Sort by bytes.", "Look at the reports pages."],
    "s7_close": ["Disable rule 40.", "Delete the supplier rule."],
    "s8_verify": ["It came back from 192.0.2.203.", "The copy cannot be taken back."],
}


@pytest.mark.parametrize("step", sorted(GIVE_AWAYS))
def test_the_tutor_guard_catches_each_give_away(step):
    key = exercise(GRADED).answer_key[step]
    missed = [line for line in GIVE_AWAYS[step] if not check_leak(line, key).leaked]
    assert missed == []


def test_ordinary_tutoring_is_not_blocked_by_the_leak_terms():
    key = exercise(GRADED).answer_key
    for step in key:
        for line in ("What would settle this alert?", "Which search would show you that?", "What does the log say about that address?",
                     "Try stats count by a field to see how the requests split.", "Read the rule before you decide.",
                     "What does the firewall let through now?"):
            assert not check_leak(line, key[step]).leaked, (step, line)
