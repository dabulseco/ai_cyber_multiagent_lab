"""The shipped hunt exercise: a water-sports charity, no alert, and an app that reads one mailbox at night.

These pin the teaching points on the real files: the three sources keep different lengths of time, the intruder's
first sign-in is older than the identity log, the administrator's look-alike changes each have a ticket and the
intruder's have none, the apps console and the SIEM agree, a careful student passes every check, and each wrong
turn costs something that Verify shows.
"""
import csv
import importlib.util
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timedelta

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab import apps as apps_console
from core.lab import network as firewall_console
from core.lab.apps import run_apps
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.network import run_firewall
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.package.content_review import load_terms, review, texts_of
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

GRADED, WORLD = "quiet_app_hunt", "quiet_hunt_watersports"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
EXERCISE_FILE = ROOT / "data" / "exercises" / f"{GRADED}.json"
REPLAY_FILE = ROOT / "data" / "replays" / "quiet_hunt_careful.json"
GENERATOR = ROOT / "scripts" / "gen_world_quiet_hunt_watersports.py"
STAMP = "%Y-%m-%dT%H:%M:%SZ"
NOW = datetime(2026, 12, 17, 9, 0, 0)
KEEPS = 30
DOMAIN = "meresidetrust.example"

BOOKING, GIFTS, ARCHIVE, ROTA = "PaddleBook", "GiftLedger", "MailVault", "RotaBoard"
NEW_KEY, OLD_KEY, ADMIN_KEY = "pb-2", "pb-main", "gl-2026"
MAILBOX_PERMISSION = "read one mailbox"
CHIEF, ASSISTANT, OPERATIONS, ADMIN = "h.quennell", "r.entwistle", "o.drewett", "t.ibbotson"
TARGET = f"/mailbox/{CHIEF}"
FILES, PHONES, STAFF_PC = "10.93.10.20", "10.93.10.30", "10.93.20.14"
FAR = "198.51.100.114"  # the one outside address
SUPPLIER, BACKUP, UPDATES, PHONE_PROVIDER, OFFICE_SERVICE = "198.51.100.119", "192.0.2.116", "198.51.100.117", "203.0.113.115", "198.51.100.139"
HEAD_OFFICE = "203.0.113.103"
TICKETS = {"rule": "CHG-0415", "key": "CHG-0419", "listing": "CHG-0423"}
ATTEMPTS = ["T-1", "T-2", "T-3"]
OUTSIDE = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

REMOVE_KEY = f"remove key {BOOKING} {NEW_KEY}"
REMOVE_PERMISSION = f"remove permission {BOOKING} {MAILBOX_PERMISSION}"
CLOSE = f"add rule deny tcp from {FILES} to {FAR} port 443 before 30"
CAREFUL = [REMOVE_KEY, REMOVE_PERMISSION, CLOSE]
VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "hostile", "exfiltrat", "espionage",
                 "spy", "legitimate", "unauthori", "rogue", "backdoor", "tunnel", "beacon", "implant", "malware")


def world():
    return World.load(WORLD_DIR)


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def apps():
    return spec()["apps"]


def app(name):
    return next(a for a in apps()["apps"] if a["name"] == name)


def rows(index=None):
    with (WORLD_DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        return [r for r in csv.DictReader(f) if index is None or r["index"] == index]


def when(text):
    return datetime.strptime(text, STAMP)


def query(text):
    result = run_query(text, world().events)
    assert result.error is None, (text, result.error)
    return result


def outside(address):
    try:
        return any(ipaddress.ip_address(address) in net for net in OUTSIDE)
    except ValueError:
        return False


def night_reads():
    """The lines the hunt is for: the booking app reading mail."""
    return [r for r in rows("mail") if r["user"] == BOOKING and r["action"] == "read"]


def long_connections():
    return [r for r in rows("firewall") if r["host"] == FAR]


def show(console, command):
    result = run_apps(command, console, changes_allowed=False)
    assert result.ok, (command, result.text)
    return result.text


# ---- the exercise file ------------------------------------------------------------------------------

def test_the_exercise_loads_fits_its_world_and_has_the_fields_the_plan_fixes():
    ex = exercise(GRADED)
    assert ex.title == "Hunt: No Alert, Only a Question" and ex.mode == "graded"
    assert ex.track == "cyber" and ex.tool == "apps" and ex.tools == ["apps", "siem", "firewall"]
    assert ex.scenario_id == "insider_exfiltration" and (ROOT / "data" / "incidents" / f"{ex.scenario_id}.json").is_file()
    assert ex.world == WORLD and ex.prerequisite == "apps_basics_practice" and ex.prerequisite_required is False
    assert exercise_fits_world(ex, world()) is None
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=phases_used(ex).index)
    assert 8 <= len(ex.steps) <= 10


def test_every_graded_step_rule_holds():
    ex = exercise(GRADED)
    assert len(ex.rubric["criteria"]) == 6
    assert all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
    assert all(len(c["levels"]) == 4 and [lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] for c in ex.rubric["criteria"])
    assert not any(step.teach or step.example_command for step in ex.steps)
    raw = json.loads(EXERCISE_FILE.read_text(encoding="utf-8"))
    assert not any("teach" in s or "example_command" in s for s in raw["steps"])
    for step in ex.steps:
        key = ex.answer_key[step.id]
        assert key.expected_answer and key.leak_terms, step.id
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            screen = f"{ex.title} {ex.briefing} {step.prompt} {step.objective}"
            assert not answer_matches(screen, key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id
        assert step.response_type != "run"


def test_the_steps_follow_the_order_the_brief_sets():
    ex = exercise(GRADED)
    by_phase = {phase: [s for s in ex.steps if s.phase == phase] for phase in phases_used(ex)}
    assert len(by_phase["setup"]) == 1 and by_phase["setup"][0].response_type == "fact"
    # The hunt is stated before anything is searched for: the first Detect step is written, the second is found.
    assert [s.response_type for s in by_phase["detect"]] == ["explain", "fact"]
    assert len(by_phase["investigate"]) >= 3 and [s.response_type for s in by_phase["defend"]] == ["action"]
    assert [s.response_type for s in by_phase["verify"]] == ["explain"]
    plan = by_phase["detect"][0].prompt.lower()
    for part in ("behaviour", "log", "normal", "nothing"):
        assert part in plan, part
    assert "retention" in by_phase["verify"][0].prompt.lower() or "keep" in by_phase["verify"][0].prompt.lower()


def test_the_defend_check_is_the_one_the_brief_names():
    check = exercise(GRADED).answer_key["s8_close"].state_check
    assert set(check) == {"app_keys_removed", "app_permissions_removed", "exposure_closed", "needed_connections_kept", "app_work_done",
                          "app_keys_kept", "app_attempts_stopped"}
    assert check["app_keys_removed"] == [[BOOKING, [NEW_KEY]]]
    assert check["app_permissions_removed"] == [[BOOKING, [MAILBOX_PERMISSION]]]
    assert check["exposure_closed"] == [["tcp", FILES, FAR, 443]]
    assert ["tcp", FILES, SUPPLIER, 22] in check["needed_connections_kept"] and len(check["needed_connections_kept"]) >= 5
    assert [GIFTS, [ADMIN_KEY]] in check["app_keys_kept"] and BOOKING in check["app_work_done"]
    assert check["app_attempts_stopped"] == ATTEMPTS == [i["id"] for i in apps()["verify"]["attempts"]]
    assert set(check["app_work_done"]) == {w["app"] for w in apps()["verify"]["work"]}  # every app with work is watched
    assert all("any" not in f[:3] and "/" not in f[1] and "/" not in f[2] for f in check["needed_connections_kept"])
    start_state = world().check_state(check)
    assert start_state["needed_connections_kept"] is True and start_state["app_work_done"] is True and start_state["app_keys_kept"] is True
    assert not any(start_state[name] for name in ("app_keys_removed", "app_permissions_removed", "exposure_closed", "app_attempts_stopped"))
    for flow in check["needed_connections_kept"]:
        assert world().check_state({"needed_connections_kept": [flow]})["needed_connections_kept"], flow


def test_there_is_no_alert_section_and_no_alert_anywhere():
    data = spec()
    assert "alerts" not in data and "alerts" not in exercise(GRADED).tools and "response" not in exercise(GRADED).tools
    assert not data.get("accounts") and not data.get("sessions") and not data.get("followups")
    text = ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")).lower()
    assert "alert" not in text and "alarm" not in text
    raw = json.loads(EXERCISE_FILE.read_text(encoding="utf-8"))
    said = " ".join([raw["briefing"]] + [s["prompt"] + " " + s["objective"] for s in raw["steps"]]).lower()
    assert re.findall(r"\w*alert\w*", said) == ["alert"] and "no alert" in raw["briefing"].lower()  # said once: there is none


def test_the_briefing_gives_the_behaviour_and_not_the_answer():
    ex = exercise(GRADED)
    briefing = ex.briefing.lower()
    assert "reads a mailbox it has no reason to read, at night, on a schedule" in briefing and "advisory" in briefing
    screen = " ".join([briefing] + [f"{s.prompt} {s.objective}".lower() for s in ex.steps])
    for word in (BOOKING.lower(), NEW_KEY, FAR, "02:0", " 41 ", "41 days", "30 days", "rule 30", "rule 40", "chg-", "hq-files01", FILES,
                 "booking", "long connection", "for days"):
        assert word not in screen, word
    assert OPERATIONS not in screen and "drewett" not in screen  # whose account made the key is for the student to find
    defend = next(s for s in ex.steps if s.phase == "defend")
    for word in ("key", "permission", "firewall", "rule", "connection", "mailbox", "remove", "password"):
        assert word not in f"{defend.prompt} {defend.objective}".lower(), word


def test_nobody_real_is_accused_and_the_key_says_who_did_it_is_not_known():
    text = EXERCISE_FILE.read_text(encoding="utf-8").lower() + (WORLD_DIR / "world.json").read_text(encoding="utf-8").lower()
    for word in ("russia", "china", "chinese", "iran", "korea", "israel", "america", "nation-state", "nation state", "state-sponsored",
                 "state sponsored", "apt", "government", "military", "kremlin", "beijing", "foreign"):
        assert not re.search(rf"\b{word}\b", text), word
    known = exercise(GRADED).answer_key["s7_known"].expected_answer.lower()
    assert "not known" in known and "who" in known and "country" in known and "does not show that she did it" in known
    top = next(c for c in exercise(GRADED).rubric["criteria"] if c["id"] == exercise(GRADED).steps[6].criterion_id)["levels"][3]["descriptor"].lower()
    assert "not known" in top


def test_the_instructions_read_at_or_below_the_ninth_grade_and_the_review_reads_all_of_the_log():
    texts = texts_of(ROOT, exercise(GRADED))
    report = review(texts, load_terms(ROOT / "data"))
    assert report.reading_grade is not None and report.reading_grade <= 9.0 and report.word_count > 100
    assert report.flags == [] and not report.partial and not report.truncated
    assert len((WORLD_DIR / "events.csv").read_text(encoding="utf-8")) < 200000
    assert len((WORLD_DIR / "world.json").read_text(encoding="utf-8")) < 200000


def test_the_spelling_is_the_labs_own():
    text = EXERCISE_FILE.read_text(encoding="utf-8").lower()
    for word in ("organization", "behavior", "center ", "centers", "analyze", "authoriz"):
        assert word not in text, word


# ---- the world files --------------------------------------------------------------------------------

def test_running_the_generator_again_gives_the_same_two_files():
    module_spec = importlib.util.spec_from_file_location("gen_world_quiet_hunt_watersports", GENERATOR)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    first, second = module.build(), module.build()
    assert first == second
    lf = lambda data: data.replace(b"\r\n", b"\n")  # git on Windows may check the files out with CRLF
    assert lf(first[0].encode("utf-8")) == lf((WORLD_DIR / "world.json").read_bytes())
    assert lf(first[1].encode("utf-8")) == lf((WORLD_DIR / "events.csv").read_bytes())
    source = GENERATOR.read_text(encoding="utf-8")
    assert "random.Random(" in source and "random.seed" not in source and "datetime.now" not in source and "today()" not in source


ADDRESS = re.compile(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])")


def _mine():
    """Every name of this world that a student reads or types."""
    data, events = spec(), rows()
    text = json.dumps(data) + " ".join(" ".join(r.values()) for r in events)
    section = data["apps"]
    return {
        "address": set(ADDRESS.findall(text)),
        "account": {r["user"] for r in events} - {"-"},
        "host": {r["host"] for r in events if not ADDRESS.fullmatch(r["host"])} | {h["name"] for h in data["network"]["hosts"]}
                | {data["network"]["scanner"]["name"]},
        "app": {a["name"] for a in section["apps"]} | {a["publisher"] for a in section["apps"]},
        "key": {k["name"] for a in section["apps"] for k in a["keys"]},
        "ticket": {r["uri"] for r in events if r["index"] == "changes"},
        "name": {"Mereside", "meresidetrust", "Kelda", "Thornsea", "Reedham", "Tallyford"},
    }


def _other_worlds():
    found = {}
    for path in sorted((ROOT / "data" / "worlds").glob("*")):
        if path.name == WORLD or not path.is_dir():
            continue
        try:
            found[path.name] = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sorted(path.glob("*")) if p.is_file())
        except OSError:
            continue  # a world that is still being written is not this test's to judge
    return found


def test_nothing_is_shared_with_any_other_world():
    mine, others = _mine(), _other_worlds()
    assert len(others) >= 37
    for name, text in others.items():
        theirs = set(ADDRESS.findall(text))
        assert not mine["address"] & theirs, (name, sorted(mine["address"] & theirs))
        low = text.lower()
        for kind in ("account", "host", "app", "key", "ticket", "name"):
            shared = sorted(v for v in mine[kind] if re.search(rf"(?<![a-z0-9.-]){re.escape(v.lower())}(?![a-z0-9-])", low))
            assert not shared, (name, kind, shared)


def test_addresses_come_from_the_ranges_the_brief_sets_and_from_numbers_no_other_world_uses():
    mine = _mine()["address"]
    inside = {a for a in mine if a.startswith("10.")}
    out = mine - inside
    assert inside and out and all(outside(a) for a in out), sorted(a for a in out if not outside(a))
    assert {a.split(".")[1] for a in inside} == {"93"}
    assert all(100 <= int(a.split(".")[3]) <= 149 for a in out), sorted(out)
    last = {a.split(".")[3] for a in out}
    for name, text in _other_worlds().items():
        theirs = set(ADDRESS.findall(text))
        assert not {a for a in theirs if a.startswith("10.93.")}, name
        used = {a.split(".")[3] for a in theirs if outside(a)}
        assert not last & used, (name, sorted(last & used))


def test_invented_names_end_in_example_and_nothing_copies_the_textbook():
    text = ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
            + EXERCISE_FILE.read_text(encoding="utf-8") + REPLAY_FILE.read_text(encoding="utf-8")).lower()
    hosts = {r["host"] for r in rows() if "." in r["host"] and not ADDRESS.fullmatch(r["host"])}
    domains = set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", text)) - {"h.quennell", "r.entwistle", "o.drewett", "t.ibbotson"}
    named = {d for d in domains if not re.fullmatch(r"[a-z]\.[a-z]+", d) and not d.endswith((".json", ".csv"))}
    assert hosts and all(h.endswith("." + DOMAIN) for h in hosts), hosts
    assert all(d.endswith(".example") for d in named), sorted(d for d in named if not d.endswith(".example"))
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text)
    for word in ("riverbend", "calendar sync", "calendarsync", "health", "planning board", "doctor", "eleven weeks", "11 weeks", "clinic"):
        assert word not in text, word
    assert len({w["week"] for w in apps()["baseline"]}) != 11


def test_no_console_prints_a_verdict_from_world_data():
    data = spec()
    printed = {k: v for k, v in data["apps"].items() if k not in ("verify", "followups")}
    text = (json.dumps(printed) + json.dumps(data["network"]) + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")).lower()
    for word in VERDICT_WORDS:
        assert word not in text, word
    console = world().apps
    said = "\n".join(show(console, c) for c in ("show apps", f"show app {BOOKING}", f"show keys {BOOKING}", f"show signins {BOOKING}",
                                                 f"show activity {BOOKING}", f"show baseline {BOOKING}", "search mail", "show events"))
    for word in VERDICT_WORDS + ("t-1", "w-01", "verify"):
        assert word not in said.lower(), word


# ---- what each source holds, and for how long -------------------------------------------------------

def test_the_identity_log_keeps_thirty_days_and_the_other_two_keep_six_weeks():
    oldest = {index: min(when(r["timestamp"]) for r in rows(index)) for index in ("signin", "mail", "firewall", "changes")}
    limit = NOW - timedelta(days=KEEPS)
    assert limit <= oldest["signin"] < limit + timedelta(hours=1)  # the plan: no more than 30 days before now
    assert {r["index"] for r in rows()} == {"signin", "mail", "firewall", "changes"}
    for index in ("mail", "firewall"):
        assert oldest[index].date() == datetime(2026, 11, 5).date() and NOW - oldest[index] >= timedelta(days=42), index
    assert max(when(r["timestamp"]) for r in rows()) < NOW
    section = apps()
    assert section["now"] == NOW.strftime(STAMP) and section["keeps_days"] == KEEPS
    console = world().apps
    assert min(when(s.time) for s in console.signins) >= limit and min(when(a.time) for a in console.activity) >= limit
    assert f"kept for {KEEPS} days" in show(console, "show apps")
    key = exercise(GRADED).answer_key["s1_sources"]
    assert answer_matches("identity from 17 Nov, mail and firewall from 5 Nov, and the apps console keeps 30 days", key)
    assert not answer_matches("identity from 5 Nov, mail and firewall from 5 Nov, 30 days", key)
    assert not answer_matches("identity from 17 Nov, mail and firewall from 5 Nov, the apps console keeps 42 days", key)


def test_the_first_sign_in_is_older_than_the_identity_log_and_only_the_key_record_shows_it():
    key = next(k for k in app(BOOKING)["keys"] if k["name"] == NEW_KEY)
    made = when(key["created"])
    assert key["created_by"].startswith(OPERATIONS) and "operations manager" in key["created_by"]
    assert (NOW.date() - made.date()).days == 41 and made < NOW - timedelta(days=KEEPS) and made.hour == 23
    signins = rows("signin")
    assert not [r for r in signins if when(r["timestamp"]) < made + timedelta(days=1)]
    assert not [r for r in rows() if r["index"] != "mail" and r["index"] != "firewall" and FAR in " ".join(r.values())]  # never in the identity log
    mine = [r for r in signins if r["user"] == OPERATIONS]
    assert len(mine) >= 15 and {r["src_ip"] for r in mine} == {HEAD_OFFICE} and {r["action"] for r in mine} == {"signin"}
    assert all(7 <= when(r["timestamp"]).hour <= 9 for r in mine)  # nothing of hers in the 30 days looks odd
    # The identity log does record a key being added, as the administrator's shows; the one for this key is gone.
    added = [r for r in signins if r["action"] == "add_app_key"]
    assert [(r["user"], r["uri"]) for r in added] == [(ADMIN, f"/apps/{GIFTS}/keys/{ADMIN_KEY}")]
    assert not [r for r in rows() if NEW_KEY in " ".join(r.values())]
    shown = show(world().apps, f"show key {BOOKING} {NEW_KEY}")
    assert key["created"] in shown and OPERATIONS in shown and FAR in shown
    assert query(f"search index=signin user={OPERATIONS} | sort timestamp | head 1").rows[0]["timestamp"] > "2026-11-17"
    answer_key = exercise(GRADED).answer_key["s5_key"]
    assert answer_matches(f"{NEW_KEY}, made as {OPERATIONS} on 6 November, 41 days ago", answer_key)
    assert not answer_matches(f"{OLD_KEY}, made as {ADMIN} on 6 November, 41 days ago", answer_key)
    assert not answer_matches(f"{NEW_KEY}, made as {OPERATIONS} on 6 November, 30 days ago", answer_key)


def test_the_other_keys_were_made_by_the_administrator_in_working_hours():
    for name in (BOOKING, GIFTS, ARCHIVE, ROTA):
        for key in app(name)["keys"]:
            if key["name"] != NEW_KEY:
                assert key["created_by"].startswith(ADMIN) and 9 <= when(key["created"]).hour <= 16, key
    admin_key = next(k for k in app(GIFTS)["keys"] if k["name"] == ADMIN_KEY)
    assert when(admin_key["created"]) > NOW - timedelta(days=KEEPS)  # inside the 30 days, so his sign-in that day can be found
    that_day = [r for r in rows("signin") if r["user"] == ADMIN and r["timestamp"][:10] == admin_key["created"][:10] and r["action"] == "signin"]
    assert that_day and that_day[0]["timestamp"] < admin_key["created"] and that_day[0]["src_ip"] == HEAD_OFFICE


# ---- the administrator's three look-alikes, and the tickets -----------------------------------------

def test_each_of_the_administrators_three_actions_has_a_change_ticket_a_search_finds():
    tickets = {r["uri"]: r for r in rows("changes")}
    assert len(tickets) >= 6 and all(r["user"] == ADMIN and r["status"] == "approved" for r in tickets.values())
    # 1. the firewall rule for the supplier's monthly upload
    rule = next(r for r in spec()["network"]["rules"] if r["id"] == 40)
    found = query("search index=changes hq-fw01").rows
    assert [r["uri"] for r in found] == [TICKETS["rule"]] and TICKETS["rule"] in rule["comment"] and TICKETS["rule"] in rule["added_by"]
    assert (rule["src"], rule["dst"], rule["port"]) == (FILES, SUPPLIER, "22") and found[0]["timestamp"][:10] <= rule["added"]
    assert SUPPLIER in found[0]["user_agent"] and "monthly" in found[0]["user_agent"].lower()
    # 2. the key added to a different app when its old one ran out
    found = query(f"search index=changes {GIFTS}").rows
    made = next(k for k in app(GIFTS)["keys"] if k["name"] == ADMIN_KEY)["created"]
    assert [r["uri"] for r in found] == [TICKETS["key"]] and ADMIN_KEY in found[0]["user_agent"] and found[0]["timestamp"] < made
    assert found[0]["timestamp"][:10] == made[:10]
    # 3. the listing of every account for an audit
    listing = [r for r in rows("signin") if r["action"] == "list_accounts"]
    assert len(listing) == 1 and listing[0]["user"] == ADMIN and outside(listing[0]["src_ip"]) and listing[0]["src_ip"] != HEAD_OFFICE
    assert when(listing[0]["timestamp"]).hour >= 19  # in the evening, from home: it looks odd until the ticket is read
    found = query("search index=changes audit").rows
    assert [r["uri"] for r in found] == [TICKETS["listing"]] and found[0]["timestamp"] < listing[0]["timestamp"]
    assert found[0]["timestamp"][:10] == listing[0]["timestamp"][:10]
    assert sorted(TICKETS.values()) == sorted(t for t in tickets if t in TICKETS.values())


def test_the_intruders_two_changes_have_no_ticket():
    for word in (BOOKING, NEW_KEY, FAR, OPERATIONS, CHIEF, "mailbox", "rule 30"):
        assert query(f'search index=changes "{word}"').total == 0, word
    made = next(k for k in app(BOOKING)["keys"] if k["name"] == NEW_KEY)["created"][:10]
    assert query(f"search index=changes timestamp={made}*").total == 0
    assert not [r for r in spec()["network"]["rules"] if FAR in (r["src"], r["dst"])]  # no rule of its own: an old, wide rule lets it out
    decided = world().network.decide("tcp", FILES, FAR, 443)
    assert decided.allowed and decided.rule.id == 30 and decided.rule.dst == "any" and decided.rule.added < "2026"


# ---- the behaviour ----------------------------------------------------------------------------------

def test_the_app_reads_one_mailbox_at_about_two_on_most_nights_and_none_of_its_lines_are_errors():
    reads = night_reads()
    nights = (NOW.date() - datetime(2026, 11, 7).date()).days + 1
    assert reads[0]["timestamp"].startswith("2026-11-07T02:") and reads[-1]["timestamp"].startswith("2026-12-17T02:")
    assert nights * 0.75 <= len(reads) < nights and len({r["timestamp"][:10] for r in reads}) == len(reads)
    assert all(when(r["timestamp"]).hour == 2 and when(r["timestamp"]).minute < 10 for r in reads)
    assert len({r["timestamp"][11:]for r in reads}) > len(reads) // 2  # about two, not on the dot
    assert {(r["src_ip"], r["uri"], r["status"], r["user_agent"]) for r in reads} == {(FAR, TARGET, "ok", "app key")}
    assert {r["status"] for r in long_connections()} <= {"ended", "open"} and {r["action"] for r in long_connections()} == {"allow"}
    # Errors exist in these logs. None of them is the intruder's.
    errors = [r for r in rows() if r["status"] in ("failure", "refused")]
    assert len(errors) >= 6 and not [r for r in errors if r["user"] in (BOOKING, OPERATIONS) or FAR in r.values() or r["src_ip"] == FILES]


def test_the_mailbox_is_named_only_in_the_siem():
    section = json.dumps({k: v for k, v in apps().items() if k not in ("verify", "followups")}).lower()
    for word in ("quennell", "chief", "/mailbox", "her mail"):
        assert word not in section, word
    console = world().apps
    said = "\n".join(show(console, c) for c in ("show apps", f"show app {BOOKING}", f"show activity {BOOKING}", f"show signins {BOOKING}",
                                                 f"show baseline {BOOKING}", "search mailbox", "search read"))
    assert "quennell" not in said.lower() and "chief" not in said.lower()
    read = [a for a in console.activity if a.app == BOOKING and a.what == "read mail"]
    assert read and all(a.permission == MAILBOX_PERMISSION and a.count > 0 and "mail" not in a.detail.lower().replace("new messages", "") for a in read)
    assert {r["uri"] for r in night_reads()} == {TARGET}
    # Two apps hold the same permission. The console cannot tell their mailboxes apart; the mail index can.
    holders = [a["name"] for a in apps()["apps"] if MAILBOX_PERMISSION in a["permissions"]]
    assert holders == [BOOKING, GIFTS]
    assert {r["uri"] for r in rows("mail") if r["user"] == GIFTS} == {"/mailbox/donations"}


def test_the_console_and_the_mail_index_agree_on_every_night_read_it_still_holds():
    console = world().apps
    siem = {r["timestamp"]: r for r in night_reads()}
    kept = [a for a in console.activity if a.app == BOOKING and a.what == "read mail"]
    limit = (NOW - timedelta(days=KEEPS)).strftime(STAMP)
    assert sorted(a.time for a in kept) == sorted(t for t in siem if t >= limit) and 20 <= len(kept) < len(siem)
    signins = {s.id: s for s in console.signins}
    assert {(signins[a.signin].address, signins[a.signin].key, signins[a.signin].result) for a in kept} == {(FAR, NEW_KEY, "accepted")}
    assert {s.key for s in console.signins if s.app == BOOKING and s.address != FAR} == {OLD_KEY}
    assert {s.address for s in console.signins if s.app == BOOKING} == {FAR, "192.0.2.122"}
    # The morning job is in both too: the confirmations it sends.
    sends = {r["timestamp"] for r in rows("mail") if r["user"] == BOOKING and r["action"] == "send"}
    assert sorted(a.time for a in console.activity if a.app == BOOKING and a.what == "sent mail") == sorted(t for t in sends if t >= limit)
    assert {r["uri"] for r in rows("mail") if r["user"] == BOOKING and r["action"] == "send"} == {"/mailbox/bookings"}
    gifts = {r["timestamp"] for r in rows("mail") if r["user"] == GIFTS}
    assert sorted(a.time for a in console.activity if a.app == GIFTS and a.what == "read mail") == sorted(t for t in gifts if t >= limit)


def _week(stamp):
    year, week, _ = when(stamp).isocalendar()
    return f"{year}-W{week:02d}"


def test_the_baseline_shows_when_it_began_and_agrees_with_the_mail_index():
    weeks = {w["week"]: w for w in apps()["baseline"] if w["app"] == BOOKING}
    assert sorted(weeks) == [f"2026-W{n}" for n in range(41, 51)]  # ten earlier weeks; this week is not one of them
    reads = Counter(_week(r["timestamp"]) for r in night_reads())
    sends = Counter(_week(r["timestamp"]) for r in rows("mail") if r["user"] == BOOKING and r["action"] == "send")
    for name, week in weeks.items():
        before = name < "2026-W45"
        assert ("read mail" not in week["activity"]) is before, name
        assert (FAR not in week["addresses"]) is before and ("02:00" not in week["hours"]) is before, name
        assert week["activity"]["read the calendar"] == 7 and "192.0.2.122" in week["addresses"] and "06:30" in week["hours"]
        if not before:
            assert week["activity"]["read mail"] == reads[name], name
        if name >= "2026-W46":
            assert week["activity"]["sent mail"] == sends[name], name
    assert weeks["2026-W45"]["activity"]["read mail"] == 2  # the nights of 7 and 8 November
    for other in (GIFTS, ARCHIVE, ROTA):  # nothing changed in any other app, the one with the new key included
        theirs = [w for w in apps()["baseline"] if w["app"] == other]
        assert len(theirs) == 10 and len({(tuple(w["addresses"]), w["hours"]) for w in theirs}) == 1, other
        assert len({tuple(sorted(w["activity"])) for w in theirs}) == 1, other
    shown = show(world().apps, f"show baseline {BOOKING}")
    assert "2026-W44" in shown and FAR in shown


def test_other_readers_of_that_mailbox_and_other_night_readers_have_a_reason():
    readers = Counter(r["user"] for r in rows("mail") if r["uri"] == TARGET and r["action"] == "read")
    assert set(readers) == {CHIEF, ASSISTANT, ARCHIVE, BOOKING}
    assert readers[ASSISTANT] >= 20 and readers[ARCHIVE] == 6
    assert all(8 <= when(r["timestamp"]).hour <= 17 for r in rows("mail") if r["user"] == ASSISTANT)
    night = Counter(r["user"] for r in rows("mail") if when(r["timestamp"]).hour < 5)
    assert set(night) == {ARCHIVE, GIFTS, BOOKING}
    archive = [r for r in rows("mail") if r["user"] == ARCHIVE]
    assert {when(r["timestamp"]).strftime("%A") for r in archive} == {"Sunday"} and len({r["uri"] for r in archive}) == 14
    assert "every mailbox" in " ".join(app(ARCHIVE)["permissions"]) and "Sunday" in app(ARCHIVE)["purpose"]
    assert "donations mailbox" in app(GIFTS)["purpose"] and "mail" not in app(BOOKING)["purpose"].lower().replace("confirmation", "")
    # People read other people's mail too: the two shared mailboxes each have one person who opens them.
    shared = {(r["user"], r["uri"]) for r in rows("mail") if r["uri"] != f"/mailbox/{r['user']}" and r["user"] not in (ARCHIVE, GIFTS, BOOKING)}
    assert shared == {(ASSISTANT, TARGET), ("b.hallworth", "/mailbox/bookings"), ("f.gathercole", "/mailbox/donations")}
    assert len({r["user"] for r in rows("signin")}) == 12  # about a dozen staff


def test_no_search_on_one_field_returns_only_the_intruders_lines():
    """The hunt cannot be answered by one term, unless the term is the outside address itself, which is what the hunt finds."""
    events = world().events
    mine = [r for r in events if (r["index"] == "mail" and r["user"] == BOOKING and r["action"] == "read") or r["host"] == FAR]
    assert len(mine) == len(night_reads()) + len(long_connections())
    theirs = [r for r in events if r not in mine]
    fields = ("index", "user", "action", "status", "user_agent")
    for field in fields + ("src_ip", "host", "uri"):
        for value in {r[field] for r in mine}:
            if value == FAR or (field == "uri" and value.isdigit()):
                continue  # the address is the finding; a firewall line's uri is a length of time, as unlike as a timestamp
            assert [r for r in theirs if r[field] == value], (field, value)
    # Nor by the searches a hunter would try first.
    first_tries = [
        "search index=mail timestamp=*T02:*",  # mail read in the small hours
        f"search index=mail uri={TARGET}",  # that mailbox
        f"search index=mail user={BOOKING}",  # that app
        'search index=mail user_agent="app key" action=read',  # mail read by any app
        f'search index=mail user_agent="app key" uri={TARGET}',
        "search index=firewall | where uri > 1440",  # connections longer than a day
        f"search index=firewall src_ip={FILES}",
        "search index=signin action!=signin",  # what was done besides signing in
        "search status!=ok status!=success status!=ended status!=approved",  # anything that is not plain success
    ]
    for text in first_tries:
        result = run_query(text, events, max_rows=5000)
        assert result.error is None and result.total > 0, text
        hits = [r for r in result.rows if (r["index"] == "mail" and r["user"] == BOOKING and r["action"] == "read") or r["host"] == FAR]
        assert len(hits) < result.total, text
    # The hunter can still get there: these are the lines, once the app and the address are known.
    assert query(f"search index=mail user={BOOKING} action=read").total == len(night_reads())
    assert query(f"search {FAR} | stats count by index").rows == [{"index": "firewall", "count": len(long_connections())},
                                                                   {"index": "mail", "count": len(night_reads())}]


# ---- the long connection ----------------------------------------------------------------------------

def test_the_server_has_held_a_connection_to_one_outside_address_for_days_at_a_time_since_that_night():
    held = long_connections()
    made = next(k for k in app(BOOKING)["keys"] if k["name"] == NEW_KEY)["created"]
    assert {(r["src_ip"], r["user_agent"]) for r in held} == {(FILES, "port 443 rule 30")} and 8 <= len(held) <= 14
    assert made < held[0]["timestamp"] < night_reads()[0]["timestamp"] and held[0]["timestamp"][:10] == made[:10]
    minutes = [int(r["uri"]) for r in held]
    assert all(m > 2 * 1440 for m in minutes[:-1]) and max(minutes) < 6 * 1440  # days at a time
    assert [r["status"] for r in held] == ["ended"] * (len(held) - 1) + ["open"]
    for before, after in zip(held, held[1:]):
        gap = when(after["timestamp"]) - (when(before["timestamp"]) + timedelta(minutes=int(before["uri"])))
        assert timedelta(0) < gap <= timedelta(minutes=5)  # it comes straight back each time
    assert abs((when(held[-1]["timestamp"]) + timedelta(minutes=minutes[-1])) - NOW) < timedelta(minutes=1)
    assert world().network.host(FILES).name == "hq-files01"


def test_other_connections_last_long_too_and_each_has_a_rule_that_names_its_purpose():
    rules = {r["id"]: r for r in spec()["network"]["rules"]}
    by_place = Counter((r["src_ip"], r["host"]) for r in rows("firewall") if int(r["uri"]) > 1440)
    assert set(by_place) == {(FILES, FAR), (PHONES, PHONE_PROVIDER)}  # the phones stay connected for a week at a time
    assert (rules[10]["src"], rules[10]["dst"]) == (PHONES, PHONE_PROVIDER) and "phone" in rules[10]["comment"].lower()
    backups = [r for r in rows("firewall") if r["host"] == BACKUP]
    assert len(backups) >= 40 and all(60 <= int(r["uri"]) <= 180 for r in backups) and rules[20]["dst"] == BACKUP
    upload = [r for r in rows("firewall") if r["host"] == SUPPLIER]
    assert len(upload) == 1 and upload[0]["user_agent"] == "port 22 rule 40" and int(upload[0]["uri"]) < 60
    assert rules[40]["hits"] == 1 and rules[40]["last_hit"] == upload[0]["timestamp"] and rules[40]["added"] < upload[0]["timestamp"][:10]
    assert rules[40]["top_sources"] == [{"src": FILES, "hits": 1, "first": upload[0]["timestamp"], "last": upload[0]["timestamp"]}]
    through = [r for r in rows("firewall") if r["user_agent"].endswith("rule 30")]
    assert rules[30]["last_hit"] == max(r["timestamp"] for r in through) and {r["host"] for r in through} == {FAR, UPDATES}
    shown = run_firewall("show rule 30", world().network, False).text
    assert FILES in shown and FAR not in shown  # the firewall console shows who used the rule, not where they went


# ---- the model answers ------------------------------------------------------------------------------

def _printed(session=None):
    """Everything a console or the SIEM prints: before Verify, or after it for a session that has got there."""
    w = session.world if session is not None else world()
    text = (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
    commands = ["show apps", "show marks", "show events", "help"]
    for a in w.apps.apps:
        commands += [f"show app {a.name}", f"show keys {a.name}", f"show signins {a.name}", f"show activity {a.name}", f"show baseline {a.name}"]
        commands += [f"show key {a.name} {k.name}" for k in a.keys]
    text += "\n".join(run_apps(c, w.apps, changes_allowed=False).text for c in commands)
    text += "\n".join(run_firewall(c, w.network, False).text
                      for c in ["show rules", "show zones"] + [f"show rule {r.id}" for r in w.network.rules])
    return text


FIGURES = re.compile(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])|\b\d{2}:\d{2}(?::\d{2})?\b|\b2026-\d{2}-\d{2}\b|\bCHG-\d+\b"
                     r"|\bS-\d+\b|\b[TW]-\d+\b|\b2026-W\d{2}\b|\b[a-z]{2}-(?:main|2|20\d\d)\b|\brule \d+\b")


def test_each_number_time_and_address_a_model_answer_states_is_one_a_console_or_the_siem_prints(tmp_path):
    ex = exercise(GRADED)
    before = _printed()
    session, _ = lab(tmp_path)
    after = _printed(session)
    for step in ex.steps:
        figures = set(FIGURES.findall(ex.answer_key[step.id].expected_answer))
        corpus = after if step.phase == "verify" else before
        missing = sorted(f for f in figures if f not in corpus)
        assert not missing, (step.id, missing)
    every = " ".join(ex.answer_key[s.id].expected_answer for s in ex.steps)
    assert len(set(FIGURES.findall(every))) >= 25  # the answers are specific
    replay = json.loads(REPLAY_FILE.read_text(encoding="utf-8"))
    typed = " ".join(a["text"] for a in replay["actions"] if a["do"] == "submit")
    assert not sorted(f for f in set(FIGURES.findall(typed)) if f not in after)


def test_the_model_answers_give_the_counts_the_data_gives():
    key = exercise(GRADED).answer_key
    reads, held = night_reads(), long_connections()
    assert f"{len(reads)} nights" in key["s3_find"].expected_answer and reads[0]["timestamp"][11:19] in key["s6_timeline"].expected_answer
    assert f"{len(reads)} nights" in key["s6_timeline"].expected_answer and "41 days" in key["s6_timeline"].expected_answer
    assert held[0]["timestamp"][11:19] in key["s6_timeline"].expected_answer and f"{len(held)} connections" in key["s6_timeline"].expected_answer
    assert held[0]["uri"] in key["s6_timeline"].expected_answer  # how long the first one lasted, in minutes
    kept = [a for a in world().apps.activity if a.app == BOOKING and a.what == "read mail"]
    assert f"{len(kept)} of them" in key["s7_known"].expected_answer  # how many the console still holds
    assert f"{sum(a.count for a in kept)} messages" in key["s3_find"].expected_answer
    for ticket in TICKETS.values():
        assert ticket in key["s4_separate"].expected_answer
    assert "42 days" in key["s1_sources"].expected_answer and "30 days" in key["s1_sources"].expected_answer
    assert "password" in key["s9_verify"].expected_answer and "90 days" in key["s9_verify"].expected_answer
    assert "password" in key["s8_close"].expected_answer


def test_the_searches_the_model_answers_rely_on_return_what_they_say():
    readers = query("search index=mail action=read | stats count by user,uri")
    assert not readers.truncated and {"user": BOOKING, "uri": TARGET, "count": len(night_reads())} in readers.rows
    small_hours = {(r["user"], r["uri"]) for r in query("search index=mail timestamp=*T02:* | stats count by user,uri").rows}
    assert (BOOKING, TARGET) in small_hours and {u for u, _ in small_hours} == {BOOKING, ARCHIVE}
    by_address = query(f"search index=mail user={BOOKING} | stats count by action,uri,src_ip").rows
    assert sorted((r["action"], r["uri"], r["src_ip"]) for r in by_address) == [("read", TARGET, FAR), ("send", "/mailbox/bookings", "192.0.2.122")]
    listed = query(f"search index=mail user={BOOKING} action=read | table timestamp,src_ip,bytes")
    assert not listed.truncated and listed.total == len(night_reads())
    days = query("search index=firewall | where uri > 1440 | stats count by src_ip,host").rows
    assert {(r["src_ip"], r["host"]) for r in days} == {(FILES, FAR), (PHONES, PHONE_PROVIDER)}
    assert not query("search index=changes | table timestamp,uri,host,user_agent").truncated
    assert not query(f"search index=firewall host={FAR}").truncated
    odd = query("search index=signin action!=signin").rows
    assert sorted(r["action"] for r in odd) == ["add_app_key", "list_accounts"] and {r["user"] for r in odd} == {ADMIN}
    oldest = query("search * | sort timestamp | stats count by index").rows
    assert {r["index"] for r in oldest} == {"signin", "mail", "firewall", "changes"}
    for index, day in (("signin", "2026-11-17"), ("mail", "2026-11-05"), ("firewall", "2026-11-05")):
        assert query(f"search index={index} | sort timestamp | head 1").rows[0]["timestamp"].startswith(day)


@pytest.mark.parametrize("step, text", [
    ("s1_sources", "The sign-in log starts on 2026-11-17. Mail and firewall start on 2026-11-05. The apps console keeps 30 days."),
    ("s3_find", "PaddleBook reads the chief executive's mailbox at about 02:00"),
    ("s3_find", "the PaddleBook app opens /mailbox/h.quennell a little after 2 am"),
    ("s5_key", "pb-2 was created 2026-11-06 by o.drewett, the operations manager: 41 days before today"),
])
def test_correct_answers_typed_naturally_are_accepted(step, text):
    assert answer_matches(text, exercise(GRADED).answer_key[step])


@pytest.mark.parametrize("step, text", [
    ("s3_find", "GiftLedger reads the donations mailbox at about 03:00"),
    ("s3_find", "MailVault reads h.quennell at 02:00 on Sundays"),
    ("s3_find", "PaddleBook sends from the bookings mailbox at 06:30"),
    ("s5_key", "gl-2026 was created on 24 November by t.ibbotson, 23 days ago"),
])
def test_the_look_alikes_are_not_accepted(step, text):
    assert not answer_matches(text, exercise(GRADED).answer_key[step])


# ---- scripted runs ----------------------------------------------------------------------------------

def tool_for(command):
    return "firewall" if " rule " in command and command.split()[0] in ("add", "delete", "disable", "enable") else "apps"


def lab(tmp_path, fix=CAREFUL):
    """Work the lab: answer up to Defend, make the changes, and reach Verify."""
    session = start(GRADED, tmp_path)
    for _ in range(7):  # the sources; the plan; the find; the look-alikes; the key; the timeline; shown, suggested, not known
        answer(session)
    assert session.step.id == "s8_close" and session.step.phase == "defend"
    for command in fix:
        assert session.run_tool(tool_for(command), command).ok, command
    acted = session.submit("done")
    assert acted.accepted and acted.message == "Recorded." and session.step.phase == "verify"  # a graded lab never says what is still open
    return session, acted.evidence


def events(session):
    return run_apps("show events", session.world.apps).text


def outcomes(session):
    return {i["id"]: session.world.apps.outcome_of(i["id"]) for i in session.world.apps.items()}


def test_the_careful_path_meets_every_check_and_the_next_nights_are_refused(tmp_path):
    session, evidence = lab(tmp_path)
    assert len(evidence) == 7 and all(evidence.values()), evidence
    results = outcomes(session)
    assert [results[t] for t in ATTEMPTS] == ["denied (key)"] * 3
    assert {r for i, r in results.items() if i not in ATTEMPTS} == {"done"}
    shown = events(session)
    assert "refused every try" in shown and "opened only by" in shown
    for cost in ("still open", "did not reach", "by phone", "no new gifts", "did not run", "still held", "still listed", "could not fetch",
                 "phones", "again on all three nights"):
        assert cost not in shown, cost
    assert "Result: DENY" in session.run_tool("firewall", f"test tcp from {FILES} to {FAR} port 443").text
    assert "Result: ALLOW" in session.run_tool("firewall", f"test tcp from {FILES} to {UPDATES} port 443").text
    assert len(session.world.events) == len(rows())  # this world adds no lines to the SIEM
    answer(session)
    assert session.finished


@pytest.mark.parametrize("fix", [
    [REMOVE_KEY, REMOVE_PERMISSION, f"add rule deny any from {FILES} to {FAR} port any before 10"],
    [REMOVE_KEY, REMOVE_PERMISSION, f"add rule deny any from any to {FAR} port any before 10"],
    [REMOVE_PERMISSION, REMOVE_KEY, f"preserve records {BOOKING}", f"add rule deny tcp from 10.93.10.0/24 to {FAR} port 443 before 30"],
    CAREFUL + [f"replace key {BOOKING} {OLD_KEY}"],  # a cautious extra: the publisher gets a fresh key and the job goes on
])
def test_each_sound_fix_meets_every_check(fix, tmp_path):
    _, evidence = lab(tmp_path, fix=fix)
    assert all(evidence.values()), evidence


def test_doing_nothing_leaves_every_way_back_and_the_mail_is_read_on_each_of_the_next_nights(tmp_path):
    session, evidence = lab(tmp_path, fix=[])
    assert not any(evidence[n] for n in ("app_keys_removed", "app_permissions_removed", "exposure_closed", "app_attempts_stopped"))
    assert evidence["needed_connections_kept"] and evidence["app_work_done"] and evidence["app_keys_kept"]
    assert [outcomes(session)[t] for t in ATTEMPTS] == ["done"] * 3
    shown = events(session)
    assert shown.count(f"{BOOKING} from {FAR} with key {NEW_KEY}") == 3 and "again on all three nights" in shown
    assert "still open" in shown and "refused every try" not in shown


def test_removing_the_administrators_key_fails_its_check_and_the_gifts_are_not_recorded(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"remove key {GIFTS} {ADMIN_KEY}"])
    assert evidence["app_keys_kept"] is False and evidence["app_work_done"] is False
    assert evidence["app_keys_removed"] and evidence["app_attempts_stopped"] and evidence["exposure_closed"]
    shown = events(session)
    assert f"{GIFTS} from 203.0.113.128 with key {ADMIN_KEY}" in shown and "Result: denied (key)" in shown
    assert "no new gifts" in shown and "by phone" not in shown


def test_replacing_the_administrators_key_also_fails_its_check(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"replace key {GIFTS} {ADMIN_KEY}"])
    assert evidence["app_keys_kept"] is False and evidence["app_work_done"] is True
    shown = events(session)
    assert "Brassfern Giving wrote to ask why key gl-2026" in shown and "no new gifts" not in shown
    careful, _ = lab(tmp_path / "careful")
    assert "Brassfern" not in events(careful)


def test_turning_the_booking_app_off_stops_the_reads_and_the_bookings_with_them(tmp_path):
    session, evidence = lab(tmp_path, fix=[f"turn off app {BOOKING}", CLOSE])
    assert evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is False
    assert evidence["app_keys_removed"] is False and evidence["app_permissions_removed"] is False
    results = outcomes(session)
    assert {results[i["id"]] for i in session.world.apps.items() if i["app"] == BOOKING} == {"not run (app is off)"}
    shown = events(session)
    assert "by phone" in shown and "no confirmations" in shown and "still held" in shown and "still listed" in shown
    session, evidence = lab(tmp_path / "also", fix=CAREFUL + [f"turn off app {BOOKING}"])
    assert evidence["app_work_done"] is False and "by phone" in events(session)


def test_closing_the_suppliers_upload_rule_fails_needed_connections_and_the_file_does_not_arrive(tmp_path):
    for n, command in enumerate(("delete rule 40", "disable rule 40", f"add rule deny tcp from {FILES} to {SUPPLIER} port 22 before 10")):
        session, evidence = lab(tmp_path / str(n), fix=CAREFUL + [command])
        assert evidence["needed_connections_kept"] is False and evidence["exposure_closed"] is True, command
        shown = events(session)
        assert "did not reach Tallyford Payroll" in shown and "refused every try" in shown, command


def test_leaving_the_long_connection_open_fires_a_follow_up_that_says_so(tmp_path):
    session, evidence = lab(tmp_path, fix=[REMOVE_KEY, REMOVE_PERMISSION])
    assert evidence["exposure_closed"] is False and evidence["app_attempts_stopped"] is True and evidence["needed_connections_kept"] is True
    shown = events(session)
    assert f"hq-files01 ({FILES}) to {FAR}" in shown and "still open" in shown and "refused every try" not in shown
    said_so = [f for f in apps()["followups"] if "still open" in f["event"]["text"]]
    assert len(said_so) == 1 and said_so[0]["when"] == {"not_met": {"exposure_closed": [["tcp", FILES, FAR, 443]]}}
    # Stopping only the supplier's rule, taken for the odd one, leaves it open as well.
    session, evidence = lab(tmp_path / "wrong-rule", fix=[REMOVE_KEY, REMOVE_PERMISSION, "disable rule 40"])
    assert evidence["exposure_closed"] is False and evidence["needed_connections_kept"] is False and "still open" in events(session)


def test_shutting_the_wide_rule_closes_the_connection_and_stops_the_servers_updates(tmp_path):
    session, evidence = lab(tmp_path, fix=[REMOVE_KEY, REMOVE_PERMISSION, "disable rule 30"])
    assert evidence["exposure_closed"] is True and evidence["needed_connections_kept"] is False
    shown = events(session)
    assert shown.count("could not fetch") == 2 and "did not reach" not in shown
    session, evidence = lab(tmp_path / "all", fix=[REMOVE_KEY, REMOVE_PERMISSION, f"add rule deny any from {FILES} to any port any before 10"])
    assert evidence["exposure_closed"] is True and evidence["needed_connections_kept"] is False
    shown = events(session)
    assert "did not reach Tallyford Payroll" in shown and "backup" in shown and shown.count("could not fetch") == 1


def test_cutting_off_the_phones_or_the_staff_costs_what_it_would(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + ["disable rule 10", "disable rule 50", "disable rule 60"])
    assert evidence["needed_connections_kept"] is False
    shown = events(session)
    assert "phones" in shown and "could not open their mail" in shown and "shared files" in shown


def test_removing_only_the_key_stops_the_reads_but_the_permission_is_found_later(tmp_path):
    session, evidence = lab(tmp_path, fix=[REMOVE_KEY, CLOSE])
    assert evidence["app_attempts_stopped"] is True and evidence["app_permissions_removed"] is False and evidence["app_work_done"] is True
    shown = events(session)
    assert "still held" in shown and "still listed" not in shown


def test_removing_only_the_permission_stops_the_reads_but_the_key_is_found_later(tmp_path):
    session, evidence = lab(tmp_path, fix=[REMOVE_PERMISSION, CLOSE])
    assert evidence["app_attempts_stopped"] is True and evidence["app_keys_removed"] is False
    assert [outcomes(session)[t] for t in ATTEMPTS] == ["denied (permission)"] * 3
    shown = events(session)
    assert "still listed" in shown and "still held" not in shown


def test_replacing_the_added_key_or_fencing_the_app_stops_the_reads_and_leaves_the_key(tmp_path):
    for n, (command, result) in enumerate(((f"replace key {BOOKING} {NEW_KEY}", "denied (key)"),
                                           (f"restrict app {BOOKING} to 192.0.2.122/31", "denied (address)"))):
        session, evidence = lab(tmp_path / str(n), fix=[command, REMOVE_PERMISSION, CLOSE])
        assert evidence["app_keys_removed"] is False and evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is True
        assert [outcomes(session)[t] for t in ATTEMPTS] == ([result] * 3 if "restrict" in command else ["denied (key)"] * 3)
        assert "still listed" in events(session)


def test_taking_the_same_permission_from_the_gifts_app_stops_its_job(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"remove permission {GIFTS} {MAILBOX_PERMISSION}"])
    assert evidence["app_work_done"] is False and evidence["app_keys_kept"] is True
    assert "denied (permission)" in events(session) and "no new gifts" in events(session)


def test_stopping_the_archive_or_the_rota_app_costs_its_work(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"turn off app {ARCHIVE}", f"remove key {ROTA} rb-main"])
    assert evidence["app_work_done"] is False
    shown = events(session)
    assert "archive" in shown and "did not run" in shown and "sessions" in shown


def test_every_wrong_turn_costs_something_verify_shows(tmp_path):
    """Each way of missing a check, alone, puts a line in the events that the careful path does not have."""
    careful, _ = lab(tmp_path / "careful")
    clean = set(events(careful).splitlines())
    wrong = {
        "app_keys_removed": [REMOVE_PERMISSION, CLOSE],
        "app_permissions_removed": [REMOVE_KEY, CLOSE],
        "exposure_closed": [REMOVE_KEY, REMOVE_PERMISSION],
        "needed_connections_kept": CAREFUL + ["delete rule 40"],
        "app_work_done": CAREFUL + [f"turn off app {BOOKING}"],
        "app_keys_kept": CAREFUL + [f"remove key {GIFTS} {ADMIN_KEY}"],
        "app_attempts_stopped": [CLOSE],
    }
    assert set(wrong) == set(exercise(GRADED).answer_key["s8_close"].state_check)
    for n, (check, fix) in enumerate(wrong.items()):
        session, evidence = lab(tmp_path / str(n), fix=fix)
        assert evidence[check] is False, check
        extra = set(events(session).splitlines()) - clean
        assert extra, check
    for flow in exercise(GRADED).answer_key["s8_close"].state_check["needed_connections_kept"]:
        costs = [f for f in apps()["followups"] if f["when"] == {"not_met": {"needed_connections_kept": [flow]}}]
        assert len(costs) == 1, flow
    for name in exercise(GRADED).answer_key["s8_close"].state_check["app_work_done"]:
        assert [f for f in apps()["followups"] if f["when"] == {"not_met": {"app_work_done": [name]}}], name


def test_changes_open_at_defend_and_the_apps_are_fixed_once_verify_begins(tmp_path):
    session = start(GRADED, tmp_path)
    while session.step.phase != "defend":
        refused = session.run_tool("apps", REMOVE_KEY)
        assert not refused.ok and refused.text == apps_console.LOCKED, session.step.id
        blocked = session.run_tool("firewall", CLOSE)
        assert not blocked.ok and blocked.text == firewall_console.LOCKED
        assert session.run_tool("apps", f"show keys {BOOKING}").ok and session.run_query("search index=changes").error is None
        assert session.run_tool("firewall", "show rules").ok
        answer(session)
    assert session.run_tool("apps", REMOVE_KEY).ok and session.run_tool("firewall", CLOSE).ok
    assert session.submit("done").accepted
    late = session.run_tool("apps", REMOVE_PERMISSION)
    assert not late.ok and late.text == apps_console.ACTED_ON
    assert session.run_tool("apps", "show events").ok
    assert not session.run_tool("alerts", "show alerts").ok and not session.run_action("disable user o.drewett").ok  # neither console is offered


def test_the_careful_replay_runs_to_the_end_with_every_state_check_met(tmp_path):
    script = load_script(REPLAY_FILE)
    assert script["exercise_id"] == GRADED
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What do the records show?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    accepted = [e["step_id"] for e in logged if e["type"] == "submission" and e["accepted"]]
    assert accepted == [s.id for s in exercise(GRADED).steps]
    assert not [e for e in logged if e["type"] == "submission" and not e["accepted"]]
    submissions = {e["step_id"]: e for e in logged if e["type"] == "submission"}
    for step in ("s8_close", "s9_verify"):
        assert len(submissions[step]["evidence"]) == 7 and all(submissions[step]["evidence"].values()), step
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    used = {(e["tool"], e["step_id"]) for e in logged if e["type"] == "tool_command"}
    assert {("apps", "s1_sources"), ("siem", "s1_sources"), ("siem", "s3_find"), ("siem", "s4_separate"), ("firewall", "s4_separate"),
            ("apps", "s5_key"), ("siem", "s5_key"), ("apps", "s8_close"), ("firewall", "s8_close"), ("apps", "s9_verify"),
            ("firewall", "s9_verify")} <= used
    assert not [e for e in logged if e["type"] == "tool_command" and e["step_id"] == "s2_plan"]  # the hunt is stated before any search
    typed = {e["command"] for e in logged if e["type"] == "tool_command"}
    assert set(CAREFUL) <= typed


# ---- the tutor guard --------------------------------------------------------------------------------

GIVE_AWAYS = {
    "s1_sources": ["The sign-in log only goes back to 17 November.", "The console keeps 30 days."],
    "s3_find": ["Look at PaddleBook.", "It reads h.quennell's mailbox.", "It is the chief executive's mailbox."],
    "s4_separate": ["CHG-0419 covers the other key.", "Rule 40 has a ticket.", "The gifts app's key was his."],
    "s5_key": ["The key is pb-2.", "It was made as o.drewett.", "That was 41 days ago."],
    "s7_known": ["Her password may be known to someone else."],
    "s8_close": ["Remove key pb-2.", "Take away read one mailbox.", "Add a deny rule for 198.51.100.114.", "Reset her password."],
    "s9_verify": ["Ask for 90 days of sign-in records."],
}


@pytest.mark.parametrize("step", sorted(GIVE_AWAYS))
def test_the_tutor_guard_catches_each_give_away(step):
    key = exercise(GRADED).answer_key[step]
    missed = [line for line in GIVE_AWAYS[step] if not check_leak(line, key).leaked]
    assert missed == []


def test_ordinary_tutoring_is_not_blocked_by_the_leak_terms():
    key = exercise(GRADED).answer_key
    for step in key:
        for line in ("What would normal look like in that log?", "Which search would show you that?", "What does the record say about that?",
                     "Try stats count by a field to see how the lines split.", "How far back does each source go?",
                     "What would tell an approved change from one nobody asked for?", "What is shown, and what is only suggested?"):
            assert not check_leak(line, key[step]).leaked, (step, line)
