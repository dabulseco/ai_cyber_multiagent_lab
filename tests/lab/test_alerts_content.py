"""The shipped alert queue exercises: the museum practice and the graded morning at the veterinary group.

These pin the teaching points on the real files: the alerts agree with the SIEM behind them, the searches the
model answers rely on return what they say, a careful student passes every check, and each wrong turn costs
what the design says it costs.
"""
import csv
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.alerts import run_alerts
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

PRACTICE, GRADED = "alerts_basics_practice", "alert_queue_morning"
PRACTICE_WORLD, GRADED_WORLD = "alerts_practice_museum", "alert_queue_vets"
DAY = "2026-11-10"
SPRAY, TRAVEL, LATER, MAILER = "203.0.113.77", "198.51.100.24", "198.51.100.201", "10.20.1.70"

STORY = ["A-106", "A-107", "A-109", "A-110", "A-113"]
INNOCENT = ["A-102", "A-105"]  # the reminder job (high) and the travelling vet (medium)
LOOK_ALIKE_MAIL = "A-112"
CLOSE = {
    "A-101": "Night vet signing in from Northgate, the hospital that is open 24 hours.",
    "A-102": "The jobs index shows the weekly vaccination reminder job reads about 120 records every Tuesday at 06:00.",
    "A-103": "Five typing mistakes at her own desk 10.20.3.31, then a success with MFA at 06:48.",
    "A-104": "Locked at the reception PC 10.20.2.14; s.okafor of the help desk unlocked it at 07:27 and she signed in.",
    "A-105": "At the congress (auto-reply set Monday); her own Mac browser, MFA approved, no failed tries.",
    "A-108": "The endpoint log shows the definitions updated at 07:26.",
    "A-111": "All 48 requests got 404, so nothing on the website was reached.",
    "A-114": "An imaging plate reader on the X-ray computer, used by the radiographer.",
    "A-115": "Upload from XRAY-01 to the referral partner, which is on the approved list.",
    "A-117": "A full reception mailbox is upkeep, not an attack on anyone.",
}
WATCH = {
    "A-112": "whether any of the six people opened the link or typed a password on the look-alike page",
    "A-116": "whether drive D on FILES-01 is cleared before it fills up",
    "A-118": "whether the records certificate is renewed before 22 November",
}
CAREFUL_DECISIONS = ([f"close {aid} {why}" for aid, why in CLOSE.items()] + [f"watch {aid} {fact}" for aid, fact in WATCH.items()]
                     + [f"escalate {aid}" for aid in STORY])
CONTAIN = [f"block ip {SPRAY}", "disable user m.osei", "kill sessions m.osei"]
PRACTICE_ACTIONS = {
    "p09_close": ["close MU-01 Her badge opened the staff door at 06:02 and she signed in from her own office PC."],
    "p14_escalate": ["escalate MU-05", "act MU-06"],
    "p15_rest": ["close MU-02 Every request got not found, so nothing on the site was reached.",
                 "close MU-03 A full mailbox is a job for the office, not a threat.",
                 "watch MU-04 whether the shared drive is cleared before it is full",
                 "watch MU-07 whether the shop's certificate is renewed before 2 November",
                 "close MU-08 A memory card reader on the visitor kiosk in the main hall."],
    "p16_link": ["link MU-05 MU-06"],
}


def world(name):
    return World.load(ROOT / "data" / "worlds" / name)


def rows(name):
    with (ROOT / "data" / "worlds" / name / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def spec(name):
    return json.loads((ROOT / "data" / "worlds" / name / "world.json").read_text(encoding="utf-8"))


def alert(name, aid):
    return next(a for a in spec(name)["alerts"]["alerts"] if a["id"] == aid)


def hms(timestamp):
    return timestamp[11:19]


def query(name, text):
    result = run_query(text, world(name).events)
    assert result.error is None, (text, result.error)
    return result


# ---- both exercises ---------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [PRACTICE, GRADED])
def test_the_exercise_loads_fits_its_world_and_is_on_the_cyber_track(name):
    ex = exercise(name)
    assert ex.track == "cyber" and ex.tool == "alerts"
    assert exercise_fits_world(ex, world(ex.world)) is None
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id
        if step.response_type == "run":
            assert step.example_command and step.teach, step.id


def test_the_two_exercises_are_named_and_tooled_as_the_brief_says():
    graded, practice = exercise(GRADED), exercise(PRACTICE)
    assert graded.title == "Alert Queue: Find the Intrusion in a Morning's Alerts" and graded.mode == "graded"
    assert graded.tools == ["alerts", "siem", "response"] and graded.scenario_id == "credential_theft_vpn"
    assert graded.prerequisite == PRACTICE and graded.prerequisite_required is False
    assert practice.title == "Practice: Alert Queue Basics" and practice.mode == "practice" and practice.tools == ["alerts", "siem"]
    assert phases_used(graded) == ("setup", "detect", "investigate", "defend", "verify")
    assert 15 <= len(practice.steps) <= 20


def test_graded_steps_all_count_toward_a_criterion_and_practice_steps_toward_none():
    ex = exercise(GRADED)
    assert all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
    assert all(len(c["levels"]) == 4 and [lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] for c in ex.rubric["criteria"])
    assert not any(step.criterion_id for step in exercise(PRACTICE).steps)
    assert not any(step.teach or step.example_command for step in ex.steps)


def test_the_defend_check_combines_the_response_checks_with_every_queue_check():
    check = exercise(GRADED).answer_key["s7_contain"].state_check
    assert {"blocked_ips_include", "accounts_disabled", "sessions_killed", "alerts_decided", "alerts_not_closed",
            "alerts_not_escalated", "alerts_grouped", "alerts_reasoned"} == set(check)
    assert check["alerts_grouped"] == STORY and check["alerts_not_escalated"] == INNOCENT
    decided = dict((aid, allowed) for aid, allowed in check["alerts_decided"])
    assert len(decided) == len(spec(GRADED_WORLD)["alerts"]["alerts"]) == 18  # every alert is decided
    assert all(decided[aid] == ["escalated"] for aid in STORY) and all(decided[aid] == ["closed"] for aid in INNOCENT)
    assert sorted(decided[LOOK_ALIKE_MAIL]) == ["escalated", "watching"]  # the one alert with two right answers


def _values(name):
    """Every address, account, host, rule name, alert id and alert entity a world holds."""
    data, events = spec(name), rows(name)
    text = json.dumps(data) + " ".join(" ".join(r.values()) for r in events)
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text))
    accounts = {r["user"] for r in events} | set(data.get("accounts", {})) | {s["user"] for s in data.get("sessions", [])}
    hosts = {r["host"] for r in events}
    alerts = data["alerts"]
    return {"address": addresses, "account": accounts - {"-"}, "host": hosts,
            "rule": {r["name"].lower() for r in alerts["rules"]}, "alert": {a["id"] for a in alerts["alerts"]},
            "entity": {a["entity"] for a in alerts["alerts"]}}


def test_no_address_account_host_rule_or_alert_is_shared_between_the_two_worlds():
    practice, graded = _values(PRACTICE_WORLD), _values(GRADED_WORLD)
    for kind in practice:
        assert not practice[kind] & graded[kind], (kind, practice[kind] & graded[kind])
    every = practice["address"] | graded["address"]
    docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    assert all(any(ipaddress.ip_address(a) in net for net in docs) for a in every), every


@pytest.mark.parametrize("name", [PRACTICE_WORLD, GRADED_WORLD])
def test_invented_domains_end_in_example_and_nothing_names_the_textbook_clinic(name):
    text = (ROOT / "data" / "worlds" / name / "world.json").read_text(encoding="utf-8") + \
        (ROOT / "data" / "worlds" / name / "events.csv").read_text(encoding="utf-8")
    hosts = {r["host"] for r in rows(name) if "." in r["host"]}
    mailed = {m.rstrip(".") for m in re.findall(r"@([a-z0-9.-]+)", text.lower())}
    assert all(h.endswith(".example") for h in hosts | mailed), sorted(h for h in hosts | mailed if not h.endswith(".example"))
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text.lower())
    assert "riverbend" not in text.lower()
    blob = (ROOT / "data" / "exercises" / f"{PRACTICE if name == PRACTICE_WORLD else GRADED}.json").read_text(encoding="utf-8")
    assert "riverbend" not in blob.lower()


@pytest.mark.parametrize("name", [PRACTICE_WORLD, GRADED_WORLD])
def test_the_world_prints_no_verdict(name):
    text = json.dumps({k: v for k, v in spec(name)["alerts"].items() if k != "followups"}).lower()
    for word in ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert"):
        assert word not in text, word


def test_alerts_are_in_time_order_by_id():
    for name in (PRACTICE_WORLD, GRADED_WORLD):
        alerts = spec(name)["alerts"]["alerts"]
        assert [a["time"] for a in alerts] == sorted(a["time"] for a in alerts)
        assert [a["id"] for a in alerts] == sorted(a["id"] for a in alerts)


# ---- the graded world agrees with its SIEM ------------------------------------------------------------

def test_severity_is_not_the_truth_in_the_graded_queue():
    assert alert(GRADED_WORLD, "A-102")["severity"] == "high"  # innocent and high
    assert alert(GRADED_WORLD, "A-106")["severity"] == "low" and alert(GRADED_WORLD, "A-109")["severity"] == "low"
    assert alert(GRADED_WORLD, "A-110")["severity"] == "info" and alert(GRADED_WORLD, "A-107")["severity"] == "medium"
    assert alert(GRADED_WORLD, "A-113")["severity"] == "high"
    # Each look-alike was raised by the same rule as a part of the story.
    assert alert(GRADED_WORLD, "A-102")["rule"] == alert(GRADED_WORLD, "A-113")["rule"]
    assert alert(GRADED_WORLD, "A-105")["rule"] == alert(GRADED_WORLD, "A-107")["rule"]


def _reads(user):
    return [r for r in rows(GRADED_WORLD) if r["index"] == "records" and r["user"] == user and r["action"] == "read"]


@pytest.mark.parametrize("aid, user, source", [("A-102", "d.adeyemi", "10.20.1.15"), ("A-113", "m.osei", SPRAY)])
def test_the_bulk_read_alerts_agree_with_the_records_index(aid, user, source):
    reads, fields = _reads(user), alert(GRADED_WORLD, aid)["fields"]
    assert len(reads) == int(fields["records read"])
    assert hms(reads[0]["timestamp"]) == fields["first read"] and hms(reads[-1]["timestamp"]) == fields["last read"]
    assert {r["src_ip"] for r in reads} == {source}
    assert reads[-1]["timestamp"] < alert(GRADED_WORLD, aid)["time"]


def test_nobody_else_reaches_the_bulk_read_threshold():
    by = {}
    for r in rows(GRADED_WORLD):
        if r["index"] == "records" and r["action"] in ("read", "update") and r["timestamp"].startswith(DAY):
            by.setdefault(r["user"], []).append(datetime.fromisoformat(r["timestamp"][:-1]))
    busiest = {u: max(sum(1 for y in ts if 0 <= (y - x).total_seconds() < 1800) for x in ts) for u, ts in by.items()}
    assert {u for u, n in busiest.items() if n >= 100} == {"d.adeyemi", "m.osei"}


def test_the_failed_sign_in_alerts_agree_with_the_auth_index():
    auth = [r for r in rows(GRADED_WORLD) if r["index"] == "auth" and r["action"] == "password"]
    spray = [r for r in auth if r["src_ip"] == SPRAY and r["status"] == "failure"]
    fields = alert(GRADED_WORLD, "A-106")["fields"]
    assert len(spray) == int(fields["failed sign-ins"]) and len({r["user"] for r in spray}) == int(fields["accounts tried"])
    assert hms(spray[0]["timestamp"]) == fields["first"] and hms(spray[-1]["timestamp"]) == fields["last"]
    assert max(Counter(r["user"] for r in spray).values()) <= 3  # a few tries on each, so nobody is locked out
    success = [r for r in auth if r["src_ip"] == SPRAY and r["status"] == "success"]
    assert [(r["user"], r["timestamp"]) for r in success] == [("m.osei", alert(GRADED_WORLD, "A-107")["time"])]
    # The only other bursts are one person's typing at her own desk.
    mwangi = [r for r in auth if r["user"] == "j.mwangi" and r["status"] == "failure"]
    assert len(mwangi) == 5 and {r["src_ip"] for r in mwangi} == {alert(GRADED_WORLD, "A-103")["fields"]["address"]}
    haldane = [r for r in auth if r["user"] == "r.haldane" and r["status"] == "failure"]
    assert len(haldane) == 6 and {r["src_ip"] for r in haldane} == {alert(GRADED_WORLD, "A-104")["fields"]["address"]}
    others = Counter(r["src_ip"] for r in auth if r["status"] == "failure" and not r["src_ip"].startswith("10."))
    assert others == Counter({SPRAY: 41})


def test_only_two_accounts_signed_in_from_outside_and_one_before_six():
    success = [r for r in rows(GRADED_WORLD) if r["index"] == "auth" and r["action"] == "password" and r["status"] == "success"]
    assert {(r["user"], r["src_ip"]) for r in success if not r["src_ip"].startswith("10.")} == {("t.varga", TRAVEL), ("m.osei", SPRAY)}
    early = [r for r in success if r["timestamp"].startswith(DAY) and r["timestamp"][11:16] < "06:00"]
    assert [(r["user"], r["timestamp"]) for r in early] == [("k.jansen", alert(GRADED_WORLD, "A-101")["time"])]


@pytest.mark.parametrize("aid, index, host, action", [
    ("A-108", "endpoint", "RECEP-02", "av_check"), ("A-109", "mail", "mail.kestrelvale.example", "new_rule"),
    ("A-110", "records", "records.kestrelvale.example", "signin"), ("A-114", "endpoint", "XRAY-02", "usb_connect"),
    ("A-115", "proxy", "referrals.harbourview-specialists.example", "upload"), ("A-116", "endpoint", "FILES-01", "disk_check"),
    ("A-117", "mail", "mail.kestrelvale.example", "quota"), ("A-118", "endpoint", "records.kestrelvale.example", "cert_check")])
def test_an_event_stands_behind_each_single_event_alert(aid, index, host, action):
    a = alert(GRADED_WORLD, aid)
    found = [r for r in rows(GRADED_WORLD) if r["timestamp"] == a["time"] and r["index"] == index and r["host"] == host
             and r["action"] == action]
    assert len(found) == 1, aid


def test_the_forwarding_rule_and_the_first_records_sign_in_match_their_alerts():
    rule = next(r for r in rows(GRADED_WORLD) if r["action"] == "new_rule")
    assert alert(GRADED_WORLD, "A-109")["fields"]["forwards to"] in rule["uri"] and "invoice" in rule["uri"]
    signins = [r for r in rows(GRADED_WORLD) if r["index"] == "records" and r["action"] == "signin" and r["user"] == "m.osei"]
    assert [r["timestamp"] for r in signins] == [alert(GRADED_WORLD, "A-110")["time"]]  # her first, ever, in what the SIEM holds


def test_the_missing_pages_and_the_look_alike_message_match_their_alerts():
    web = [r for r in rows(GRADED_WORLD) if r["src_ip"] == "192.0.2.150"]
    fields = alert(GRADED_WORLD, "A-111")["fields"]
    assert len(web) == int(fields["requests not found"]) and {r["status"] for r in web} == {"404"}
    assert hms(web[0]["timestamp"]) == fields["first"] and hms(web[-1]["timestamp"]) == fields["last"]
    assert not [r for r in rows(GRADED_WORLD) if r["index"] == "web" and r["status"] == "404" and r["src_ip"] != "192.0.2.150"]
    mail = [r for r in rows(GRADED_WORLD) if r["action"] == "deliver"]
    assert len(mail) == 6 and {r["src_ip"] for r in mail} == {alert(GRADED_WORLD, LOOK_ALIKE_MAIL)["fields"]["sending server"]}
    assert "m.osei" not in {r["user"] for r in mail}  # the message is not part of the story


def test_times_are_in_order_and_the_story_runs_in_sequence():
    times = [alert(GRADED_WORLD, aid)["time"] for aid in STORY]
    assert times == sorted(times)
    events = spec(GRADED_WORLD)["followups"]
    assert all(e["timestamp"] > rows(GRADED_WORLD)[-1]["timestamp"] for e in events)
    assert max(r["timestamp"] for r in rows(GRADED_WORLD)) < "2026-11-10T09:20:00Z"  # the briefing's "now"


# ---- the searches the model answers rely on -----------------------------------------------------------

def test_the_reminder_job_is_settled_by_one_search():
    found = query(GRADED_WORLD, "search index=jobs user=d.adeyemi")
    reminders = [r for r in found.rows if "weekly-vaccination-reminders" in r["uri"]]
    days = [datetime.fromisoformat(r["timestamp"][:10]) for r in reminders]
    assert len(reminders) == 5 and all(d.strftime("%A") == "Tuesday" for d in days)
    assert {r["timestamp"][11:] for r in reminders} == {"06:00:00Z"}
    assert all(118 <= int(r["uri"].rsplit("=", 1)[1]) <= 122 for r in reminders)


def test_the_travelling_vet_is_settled_by_one_search():
    found = query(GRADED_WORLD, "search user=t.varga | table timestamp,index,src_ip,uri,action,status,user_agent").rows
    assert any("auto-reply" in r["uri"] and "congress" in r["uri"] and r["timestamp"].startswith("2026-11-09") for r in found)
    today = [r for r in found if r["timestamp"].startswith(DAY)]
    assert {r["status"] for r in today} == {"success"} and any(r["action"] == "mfa" and r["src_ip"] == TRAVEL for r in today)
    assert {r["user_agent"] for r in found} == {"Mozilla/5.0 (Macintosh)"}  # the same browser at her desk and at the congress


def test_the_record_reads_are_settled_by_one_search():
    found = query(GRADED_WORLD, "search index=records user=m.osei action=read | stats count by src_ip").rows
    assert found == [{"src_ip": SPRAY, "count": 140}]
    desk = query(GRADED_WORLD, "search user=m.osei src_ip=10.20.1.44 | sort timestamp").rows
    assert desk[0]["timestamp"] == "2026-11-10T08:40:31Z"


def test_the_forwarding_rule_and_the_spray_are_settled_by_one_search_each():
    mail = query(GRADED_WORLD, "search index=mail user=m.osei action=new_rule").rows
    assert [(r["src_ip"], r["timestamp"]) for r in mail] == [(SPRAY, "2026-11-10T07:22:40Z")]
    spray = query(GRADED_WORLD, f"search index=auth src_ip={SPRAY} | stats dc(user) by status").rows
    assert sorted(spray, key=lambda r: r["status"]) == [{"status": "failure", "dc(user)": 14}, {"status": "success", "dc(user)": 1}]


def test_the_model_answers_name_the_numbers_the_data_gives():
    key = exercise(GRADED).answer_key
    assert "140" in key["s2_settle"].expected_answer and "118 to 122" in key["s2_settle"].expected_answer
    assert "41 failed" in key["s6_known"].expected_answer and "14 accounts" in key["s6_known"].expected_answer
    assert LATER in key["s8_verify"].expected_answer


# ---- scripted runs of the graded lab ----------------------------------------------------------------

def lab(tmp_path, decisions=CAREFUL_DECISIONS, link=STORY, contain=CONTAIN):
    """Work the graded lab: decide at the Detect step, link at Investigate, contain at Defend, and reach Verify."""
    session = start(GRADED, tmp_path)
    answer(session)  # how many alerts and rules
    answer(session)  # the SIEM searches
    for command in decisions:
        assert session.run_tool("alerts", command).ok, command
    assert session.submit("done").accepted
    answer(session)  # the address and the account
    if link:
        assert session.run_tool("alerts", "link " + " ".join(link)).ok
    assert session.submit("done").accepted
    answer(session)  # known, thought, not known
    for command in contain:
        assert session.run_action(command).ok, command
    acted = session.submit("done")
    assert acted.accepted and session.step.phase == "verify"  # a graded lab never says what is still open
    return session, acted.evidence


def events(session):
    return run_alerts("show events", session.world.alerts).text


def statuses(session):
    later = [e for e in session.world.events if e["timestamp"] > "2026-11-10T09:40:00Z"]
    return [(e["src_ip"], e["status"]) for e in later]


def test_the_careful_path_passes_every_check_and_the_intrusion_stops(tmp_path):
    session, evidence = lab(tmp_path)
    assert evidence and all(evidence.values()), evidence
    assert statuses(session) == [(SPRAY, "blocked"), (SPRAY, "blocked"), (MAILER, "success"), (LATER, "denied"), (LATER, "denied")]
    shown = events(session)
    assert "took your case as one incident" in shown
    assert "reopened" not in shown and "escalated" not in shown and "rebuild" not in shown
    answer(session)
    assert session.finished


def test_closing_a_real_alert_brings_it_back_with_the_reason_quoted_even_when_contained(tmp_path):
    reason = "Only failed sign-ins, nobody got in, so nothing to do."
    decisions = [d for d in CAREFUL_DECISIONS if d != "escalate A-106"] + [f"close A-106 {reason}"]
    session, evidence = lab(tmp_path, decisions=decisions)
    assert evidence["blocked_ips_include"] and evidence["accounts_disabled"] and evidence["sessions_killed"]
    assert not evidence["alerts_not_closed"] and not evidence["alerts_decided"]
    assert statuses(session) == [(SPRAY, "blocked"), (SPRAY, "blocked"), (MAILER, "success"), (LATER, "denied"), (LATER, "denied")]  # contained
    shown = events(session)
    assert "The shift lead reopened A-106" in shown and f'Your record on A-106: "{reason}"' in shown
    assert "got into one of them, m.osei" in shown


@pytest.mark.parametrize("aid", STORY + [LOOK_ALIKE_MAIL])
def test_each_closed_real_alert_is_reopened_with_its_own_reason(aid, tmp_path):
    reason = f"Closed {aid} because it looked like ordinary noise to me."
    decisions = [d for d in CAREFUL_DECISIONS if not d.split()[1] == aid] + [f"close {aid} {reason}"]
    session, _ = lab(tmp_path, decisions=decisions)
    shown = events(session)
    assert f"The shift lead reopened {aid}" in shown and f'Your record on {aid}: "{reason}"' in shown
    assert shown.count("reopened") == 1


def test_escalating_everything_without_containing_leaves_the_intrusion_running(tmp_path):
    every = [f"escalate {a['id']}" for a in spec(GRADED_WORLD)["alerts"]["alerts"]]
    session, evidence = lab(tmp_path, decisions=every, contain=[])
    assert evidence["blocked_ips_include"] is False and evidence["accounts_disabled"] is False
    assert evidence["alerts_not_escalated"] is False and evidence["alerts_not_closed"] is True
    assert statuses(session) == [(SPRAY, "success"), (SPRAY, "success"), (MAILER, "success"), (LATER, "success"), (LATER, "success")]
    shown = events(session)
    assert "Because A-102 was escalated" in shown and "paged" in shown  # the reminder job's cost
    assert "Because A-105 was escalated" in shown and "locked the account of t.varga" in shown  # the travelling vet's cost
    assert "reopened" not in shown


def test_blocking_the_address_alone_lets_the_password_back_in_from_another(tmp_path):
    session, evidence = lab(tmp_path, contain=[f"block ip {SPRAY}"])
    assert evidence["blocked_ips_include"] and not evidence["accounts_disabled"] and not evidence["sessions_killed"]
    assert statuses(session) == [(SPRAY, "blocked"), (SPRAY, "blocked"), (MAILER, "success"), (LATER, "success"), (LATER, "success")]


def test_containing_the_travelling_vet_costs_her_her_access(tmp_path):
    session, evidence = lab(tmp_path, contain=CONTAIN + [f"block ip {TRAVEL}", "disable user t.varga"])
    assert all(evidence.values())  # the checks do not see it; the follow-ups do
    shown = events(session)
    assert "her account is disabled" in shown and "congress centre's address" in shown


def test_a_case_that_holds_a_look_alike_or_misses_a_part_is_not_the_case(tmp_path):
    session, evidence = lab(tmp_path, link=STORY + ["A-105"])
    assert evidence["alerts_grouped"] is False and "rebuild the story" in events(session)
    session, evidence = lab(tmp_path / "b", link=STORY[:4])
    assert evidence["alerts_grouped"] is False


def test_a_reason_too_short_to_check_fails_the_reasoned_check(tmp_path):
    decisions = [d for d in CAREFUL_DECISIONS if not d.startswith("close A-102")] + ["close A-102 job"]
    _, evidence = lab(tmp_path, decisions=decisions)
    assert evidence["alerts_reasoned"] is False and evidence["alerts_decided"] is True


def test_watching_the_look_alike_message_or_escalating_it_are_both_accepted(tmp_path):
    decisions = [d for d in CAREFUL_DECISIONS if not d.startswith(f"watch {LOOK_ALIKE_MAIL}")] + [f"escalate {LOOK_ALIKE_MAIL}"]
    _, evidence = lab(tmp_path, decisions=decisions)
    assert all(evidence.values())


def test_decisions_are_fixed_once_verify_begins(tmp_path):
    session, _ = lab(tmp_path)
    refused = session.run_tool("alerts", "reopen A-106")
    assert not refused.ok and "follow-ups" in refused.text
    assert session.run_tool("alerts", "note A-106 read again after the follow-ups").ok


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "alert_queue_careful.json")
    assert script["exercise_id"] == GRADED
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the SIEM say?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    contain = next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s7_contain")
    assert contain["evidence"] and all(contain["evidence"].values())
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    assert any(e["type"] == "tool_command" and e["tool"] == "siem" and e["step_id"] == "s2_settle" for e in logged)


# ---- the practice -----------------------------------------------------------------------------------

def _tool(command):
    return "siem" if command.startswith("search ") and ("=" in command or "|" in command) else "alerts"


def _run(session, command):
    if _tool(command) == "siem":
        result = session.run_query(command)
        return result.error is None and result.total > 0, result.error
    result = session.run_tool("alerts", command)
    return result.ok, result.text


def test_the_practice_runs_from_start_to_finish_on_the_commands_it_teaches(tmp_path):
    session = start(PRACTICE, tmp_path)
    while not session.finished:
        step = session.step
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            ok, text = _run(session, step.example_command)
            assert ok, (step.id, text)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            for command in PRACTICE_ACTIONS[step.id]:
                assert session.run_tool("alerts", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            assert answer(session).model_answer or step.response_type == "explain"
    logged = read_session(session.log.path)
    assert logged[-1]["type"] == "session_end" and logged[0]["mode"] == "practice"


def to_practice_step(session, step_id):
    while session.step.id != step_id:
        step = session.step
        if step.response_type == "run":
            _run(session, step.example_command)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in PRACTICE_ACTIONS[step.id]:
                session.run_tool("alerts", command)
            assert session.submit("done").accepted, step.id
        else:
            answer(session)


def test_the_practice_alerts_agree_with_its_siem():
    events = rows(PRACTICE_WORLD)
    tester = [r for r in events if r["src_ip"] == "198.51.100.66"]
    fields = alert(PRACTICE_WORLD, "MU-05")["fields"]
    declined = [r for r in tester if r["status"] == "declined"]
    assert len(declined) == int(fields["declined payments"]) == 34
    assert hms(declined[0]["timestamp"]) == fields["first"] and hms(declined[-1]["timestamp"]) == fields["last"]
    small = [r for r in events if r["uri"] == "/donate?amount=1.00" and r["status"] == "accepted"]
    assert len(small) == int(alert(PRACTICE_WORLD, "MU-06")["fields"]["donations of 1.00 accepted"]) == 6
    assert {r["src_ip"] for r in small} == {"198.51.100.66"}
    assert all("09:50" > hms(r["timestamp"]) >= "08:50" for r in small)
    door = query(PRACTICE_WORLD, "search user=h.ashdown | table timestamp,index,src_ip,uri,action,status").rows
    assert door[0]["index"] == "doors" and door[0]["timestamp"] == "2026-10-24T06:02:14Z"
    assert door[1]["timestamp"] == alert(PRACTICE_WORLD, "MU-01")["time"]
    assert query(PRACTICE_WORLD, "search index=shop uri=/donate?amount=1.00 status=accepted | stats count by src_ip").rows == [
        {"src_ip": "198.51.100.66", "count": 6}]
    web = [r for r in events if r["src_ip"] == "192.0.2.201"]
    assert len(web) == int(alert(PRACTICE_WORLD, "MU-02")["fields"]["requests not found"]) and {r["status"] for r in web} == {"404"}


def test_the_practice_says_what_is_still_open_and_shows_what_followed(tmp_path):
    session = start(PRACTICE, tmp_path)
    to_practice_step(session, "p15_rest")
    session.run_tool("alerts", "close MU-07 fine")  # closed, and too short to check
    refused = session.submit("done")
    assert not refused.accepted and "has not been given the decision it needs" in refused.message
    assert "without a reason that says why" in refused.message
    to_practice_step(session, "p18_events")
    session.run_tool("alerts", "show events")
    shown = run_alerts("show events", session.world.alerts).text
    assert "testing stolen card numbers" in shown and "renewed the shop's certificate" in shown and "reopened" not in shown


def test_the_practice_world_holds_none_of_the_graded_worlds_answers():
    blob = (json.dumps(spec(PRACTICE_WORLD)) + (ROOT / "data" / "worlds" / PRACTICE_WORLD / "events.csv").read_text(encoding="utf-8")
            + (ROOT / "data" / "exercises" / f"{PRACTICE}.json").read_text(encoding="utf-8")).lower()
    for word in ("kestrel", "osei", "203.0.113.77", "varga", "adeyemi", "vaccination", "congress", "quickpost", "A-1", "forward"):
        assert word.lower() not in blob, word


# ---- review fixes -----------------------------------------------------------------------------------

GIVE_AWAYS = {
    "s2_settle": ["Check the jobs index for that account.", "It looks like a scheduled job to me.", "That is the reminder run.",
                  "Look at what happens every Tuesday.", "She is travelling this week.", "Maybe t.varga is away.",
                  "Notice m.osei has no MFA.", "She only sat down at 08:40."],
    "s3_decide": ["The scheduler explains the high one.", "Think about a reminder job.", "Search the jobs index.",
                  "Is she travelling?", "t.varga is away at a meeting.", "That looks like a spray.", "Look at 08:40."],
    "s5_case": ["Leave out the scheduled job.", "The travelling vet is not part of it.", "Do not add the reminder reads.",
                "t.varga is away, so leave her out.", "Link the spray and what followed."],
    "s6_known": ["It was a spray.", "She came in at 08:40.", "Mail goes to ledger-copies.", "Her account has no MFA.",
                 "It tried 14 accounts.", "There were 41 failed sign-ins.", "140 records were read."],
    "s8_verify": ["The forwarding rule is still there.", "Look at 09:52.", "c.dunmore and w.quigley need it too."],
}


@pytest.mark.parametrize("step", sorted(GIVE_AWAYS))
def test_the_tutor_guard_catches_each_give_away_of_a_graded_step(step):
    key = exercise(GRADED).answer_key[step]
    missed = [line for line in GIVE_AWAYS[step] if not check_leak(line, key).leaked]
    assert missed == []


def test_ordinary_tutoring_is_not_blocked_by_the_leak_terms():
    key = exercise(GRADED).answer_key
    for step in ("s2_settle", "s3_decide", "s5_case"):
        for line in ("Which index might hold the logs you need?", "What would settle this alert?",
                     "Try stats count by index to see what the SIEM holds.", "A quick reminder: a close needs a reason.",
                     "A reminder: run the search first", "As a reminder, read the alert before you decide.",
                     "a reminder to read the logs"):
            assert not check_leak(line, key[step]).leaked, (step, line)


def test_the_practice_queue_shows_a_harmless_high_alert_and_says_so():
    alerts = {a["id"]: a for a in spec(PRACTICE_WORLD)["alerts"]["alerts"]}
    assert [aid for aid, a in alerts.items() if a["severity"] == "high"] == ["MU-08"]
    assert all(a["severity"] in ("info", "low", "medium") for aid, a in alerts.items() if aid != "MU-08")
    assert any(c.startswith("close MU-08 ") for c in PRACTICE_ACTIONS["p15_rest"])  # the high one is closed with a reason
    by_rule = Counter(a["rule"] for a in alerts.values())
    assert by_rule["Removable drive plugged in"] == 1  # the only alert of its rule, so the rule's severity is consistent
    ex = exercise(PRACTICE)
    key, steps = ex.answer_key, {s.id: s for s in ex.steps}
    assert "MU-08 is the only high one" in key["p02_count"].expected_answer
    assert answer_matches("8 alerts, and MU-08 is the highest", key["p02_count"])
    assert not answer_matches("8 alerts, and MU-05 is the highest", key["p02_count"])
    assert "Removable drive plugged in" in steps["p04_rule"].example_command
    assert answer_matches("It counts removable drives, each one on its own, and one is enough.", key["p05_threshold"])


def test_the_practice_teaches_reading_a_rule_window_and_threshold_greater_than_one():
    ex = exercise(PRACTICE)
    rules = {r["name"].lower(): r for r in spec(PRACTICE_WORLD)["alerts"]["rules"]}
    taught = []
    for i, step in enumerate(ex.steps):
        if step.response_type != "run" or not step.example_command.lower().startswith("show rule "):
            continue
        rule = rules[step.example_command[len("show rule "):].strip().lower()]
        threshold = int(re.match(r"\d+", rule["threshold"]).group())
        window = re.match(r"\d+", rule["window"])
        if threshold <= 1 or not window:
            continue
        fact = next(s for s in ex.steps[i + 1:] if s.response_type == "fact")
        groups = ex.answer_key[fact.id].accept_terms
        assert [str(threshold)] in groups, (fact.id, groups)  # the threshold number itself is required
        assert any(window.group() in g for g in groups), (fact.id, groups)  # and so is the window
        taught.append(fact.id)
    assert taught


def test_the_contain_prompt_does_not_say_that_nobody_acts_on_an_escalation():
    for name in (GRADED, PRACTICE):
        ex = exercise(name)
        text = " ".join([ex.briefing] + [f"{st.prompt} {st.teach}" for st in ex.steps]).lower()
        assert "nobody else will act" not in text and "only records" not in text
    assert "does not contain anything for you" in next(st.prompt for st in exercise(GRADED).steps if st.id == "s7_contain")


def test_j_mwangi_reads_records_only_after_she_has_signed_in():
    mine = [r for r in rows(GRADED_WORLD) if r["user"] == "j.mwangi"]
    signed_in = next(r["timestamp"] for r in mine if r["action"] == "password" and r["status"] == "success")
    assert signed_in == "2026-11-10T06:48:02Z"
    assert all(r["timestamp"] > signed_in for r in mine if r["index"] == "records")


def test_the_help_desk_unlock_of_r_haldane_is_in_the_siem():
    found = query(GRADED_WORLD, "search index=auth r.haldane action=unlock").rows
    assert [(r["user"], r["timestamp"]) for r in found] == [("s.okafor", "2026-11-10T07:27:00Z")]
    assert "s.okafor" in exercise(GRADED).answer_key["s3_decide"].expected_answer


def test_mail_still_leaves_through_the_rule_even_after_full_containment(tmp_path):
    session, evidence = lab(tmp_path)
    assert all(evidence.values())
    forwarded = query_events(session, "search index=mail action=forward")
    assert [(r["timestamp"], r["status"]) for r in forwarded] == [("2026-11-10T09:47:20Z", "success")]
    assert "m.osei" in forwarded[0]["uri"] and "ledger-copies@quickpost-mail.example" in forwarded[0]["uri"]
    shown = events(session)
    assert "does not remove a mailbox rule" in shown and "Someone has to delete it" in shown
    assert "09:47" in exercise(GRADED).answer_key["s8_verify"].expected_answer


def query_events(session, text):
    result = run_query(text, session.world.events)
    assert result.error is None
    return result.rows
