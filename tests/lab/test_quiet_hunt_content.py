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
FACT_STEPS = ("s1_signin", "s1_mail", "s1_console", "s3_find", "s3_mailbox", "s5_key", "s5_when")
KEPT_KEYS = [[GIFTS, [ADMIN_KEY]], [ARCHIVE, ["mv-main"]], [ROTA, ["rb-main"]]]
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
    assert 12 <= len(ex.steps) <= 14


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
    assert [s.response_type for s in by_phase["setup"]] == ["fact"] * 3
    # The hunt is stated before anything is searched for: the first Detect step is written, the next two are found.
    assert [s.response_type for s in by_phase["detect"]] == ["explain", "fact", "fact"]
    assert tuple(s.id for s in ex.steps if s.response_type == "fact") == FACT_STEPS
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
    assert check["app_keys_kept"] == KEPT_KEYS and BOOKING in check["app_work_done"]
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
    # Nor does the screen say what the student is graded on finding: that someone broke in, and that who it was is not known.
    for word in ("intruder", "who did it", "attacker", "break-in", "broke in", "stolen"):
        assert word not in screen.replace("a quiet kind of break-in", ""), word
    known = next(s for s in ex.steps if s.id == "s7_known").prompt.lower()
    for part in ("shows", "suggests", "cannot tell"):
        assert part in known, part
    defend = next(s for s in ex.steps if s.phase == "defend")
    for word in ("key", "permission", "firewall", "rule", "connection", "mailbox", "remove", "password"):
        assert word not in f"{defend.prompt} {defend.objective}".lower(), word


def _sentences(text):
    return [s for s in re.split(r"(?<=[.?!]) ", text) if s]


def test_the_briefing_says_what_the_sign_in_records_hold_and_explains_a_firewall_line_with_one_from_the_log():
    briefing = exercise(GRADED).briefing
    assert "sign-ins and administrator actions (index=signin)" in briefing and "staff sign-ins (index=signin)" not in briefing
    kinds = {r["action"] for r in rows("signin")}
    assert kinds == {"signin", "add_app_key", "list_accounts"}  # what "administrator actions" stands for
    about = [s for s in _sentences(briefing) if "host" in s.split() or "uri" in s.split() or "host=" in s]
    assert len(about) == 3 and all(len(s.split()) <= 16 for s in about), about  # two short sentences and one example
    assert "host is the address" in about[0] and "uri is" in about[1] and "minutes" in about[1]
    example = re.search(r"host=(\S+) (?:and|with) uri=(\d+)", about[2])
    assert example, about[2]
    lines = [r for r in rows("firewall") if r["host"] == example.group(1) and r["uri"] == example.group(2)]
    assert lines and lines[0]["host"] == BACKUP and lines[0]["timestamp"] == min(r["timestamp"] for r in rows("firewall") if r["host"] == BACKUP)
    assert f"{example.group(2)} minutes" in about[2]
    assert max(len(s.split()) for s in _sentences(briefing)) <= 30


def test_nobody_real_is_accused_and_the_key_says_who_did_it_is_not_known():
    text = EXERCISE_FILE.read_text(encoding="utf-8").lower() + (WORLD_DIR / "world.json").read_text(encoding="utf-8").lower()
    for word in ("russia", "china", "chinese", "iran", "korea", "israel", "america", "nation-state", "nation state", "state-sponsored",
                 "state sponsored", "apt", "government", "military", "kremlin", "beijing", "foreign"):
        assert not re.search(rf"\b{word}\b", text), word
    known = exercise(GRADED).answer_key["s7_known"].expected_answer.lower()
    assert "not known" in known and "who" in known and "country" in known and "does not show that she did it" in known
    known_step = next(s for s in exercise(GRADED).steps if s.id == "s7_known")
    top = next(c for c in exercise(GRADED).rubric["criteria"] if c["id"] == known_step.criterion_id)["levels"][3]["descriptor"].lower()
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
    key = exercise(GRADED).answer_key
    # Each source is asked for by itself, so a date cannot be given to the wrong source.
    assert answer_matches(f"{oldest['signin']:%d %B}", key["s1_signin"]) and not answer_matches(f"{oldest['mail']:%d %B}".lstrip("0"), key["s1_signin"])
    assert answer_matches(f"{oldest['mail']:%d %B}".lstrip("0"), key["s1_mail"]) and not answer_matches(f"{oldest['signin']:%d %B}", key["s1_mail"])
    assert answer_matches(f"{KEEPS} days", key["s1_console"]) and not answer_matches("42 days", key["s1_console"])
    # The console's own oldest sign-in is a day later than the SIEM's, and the model answer gives the one the console prints.
    first = min(console.signins, key=lambda s: s.time)
    assert first.time > limit.strftime(STAMP) and first.time[:10] != f"{oldest['signin']:%Y-%m-%d}"
    assert first.time in key["s1_console"].expected_answer and f"{oldest['signin']:%Y-%m-%dT%H:%M:%SZ}" in key["s1_signin"].expected_answer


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
    answer_key = exercise(GRADED).answer_key
    assert answer_matches(f"{NEW_KEY}, made as {OPERATIONS}", answer_key["s5_key"])
    assert not answer_matches(f"{OLD_KEY}, made as {ADMIN}", answer_key["s5_key"])
    assert not answer_matches(f"{NEW_KEY}, made as {ADMIN}", answer_key["s5_key"])
    assert answer_matches(f"{made:%d %B}".lstrip("0"), answer_key["s5_when"]) and answer_matches(key["created"], answer_key["s5_when"])
    # The time between is 40 whole days, and 41 by the calendar: the model answers give both and the prompt asks for neither.
    assert (NOW - made).days == 40
    for step in ("s5_when", "s6_timeline"):
        assert "41 days" in answer_key[step].expected_answer and "40 days" in answer_key[step].expected_answer, step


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


def _messages(row):
    """How many messages a night read took, from the size the mail index gives."""
    return (int(row["bytes"]) - 870) // 11300


def test_the_baseline_shows_when_it_began_and_agrees_with_the_mail_index():
    weeks = {w["week"]: w for w in apps()["baseline"] if w["app"] == BOOKING}
    assert sorted(weeks) == [f"2026-W{n}" for n in range(41, 51)]  # ten earlier weeks; this week is not one of them
    read = Counter()
    for r in night_reads():
        read[_week(r["timestamp"])] += _messages(r)
    sends = Counter(_week(r["timestamp"]) for r in rows("mail") if r["user"] == BOOKING and r["action"] == "send")
    for name, week in weeks.items():
        before = name < "2026-W45"
        assert ("read mail" not in week["activity"]) is before, name
        assert (FAR not in week["addresses"]) is before and ("02:00" not in week["hours"]) is before, name
        assert week["activity"]["read the calendar"] >= 7 * 18 and "192.0.2.122" in week["addresses"] and "06:30" in week["hours"]
        if not before:
            assert week["activity"]["read mail"] == read[name], name  # messages, as show activity counts them
        if name >= "2026-W46":
            assert week["activity"]["sent mail"] >= sends[name] > 0, name  # one line in the mail index a morning, one message a booking
    assert weeks["2026-W45"]["activity"]["read mail"] == sum(_messages(r) for r in night_reads()[:2])  # the nights of 7 and 8 November
    for other in (GIFTS, ARCHIVE, ROTA):  # nothing changed in any other app, the one with the new key included
        theirs = [w for w in apps()["baseline"] if w["app"] == other]
        assert len(theirs) == 10 and len({(tuple(w["addresses"]), w["hours"]) for w in theirs}) == 1, other
        assert len({tuple(sorted(w["activity"])) for w in theirs}) == 1, other
    shown = show(world().apps, f"show baseline {BOOKING}")
    assert "2026-W44" in shown and FAR in shown


def test_the_baseline_is_the_sum_of_the_activity_counts_for_every_app_and_week_the_console_holds():
    """show baseline and show activity count the same thing: items, not sign-ins."""
    console = world().apps
    held = Counter()
    for line in console.activity:
        held[(line.app, _week(line.time), line.what)] += line.count
    oldest = min(when(s.time) for s in console.signins)
    first_whole = _week((oldest + timedelta(days=7)).strftime(STAMP))  # the first week the console holds from its Monday
    this_week = _week(NOW.strftime(STAMP))
    assert _week(oldest.strftime(STAMP)) < first_whole < this_week
    checked = set()
    for row in apps()["baseline"]:
        if row["week"] < _week(oldest.strftime(STAMP)):
            continue
        for what, count in row["activity"].items():
            mine = held[(row["app"], row["week"], what)]
            if row["week"] >= first_whole:
                assert count == mine, (row["app"], row["week"], what, count, mine)
                checked.add((row["app"], row["week"]))
            else:
                assert count >= mine, (row["app"], row["week"], what)  # the console holds only the end of this week
        assert set(row["activity"]) >= {what for app, week, what in held if (app, week) == (row["app"], row["week"])}
    whole = [f"2026-W{n}" for n in range(int(first_whole[-2:]), int(this_week[-2:]))]
    assert len(whole) >= 3 and checked == {(name, week) for name in (BOOKING, GIFTS, ARCHIVE, ROTA) for week in whole}
    # No week counts sign-ins: a week of seven mornings reads far more than seven calendar entries.
    assert all(n > 7 for row in apps()["baseline"] for what, n in row["activity"].items() if what in ("read the calendar", "read mail")
               and row["app"] in (BOOKING, ARCHIVE))
    shown = show(console, f"show baseline {ARCHIVE}")
    week_row = next(r for r in apps()["baseline"] if r["app"] == ARCHIVE and r["week"] == whole[-1])
    assert f"read mail {week_row['activity']['read mail']}" in shown and "read mail 1\n" not in shown + "\n"


def test_the_console_shows_the_mailbox_permission_as_given_after_the_app_was_approved():
    booking = app(BOOKING)
    assert MAILBOX_PERMISSION in booking["permissions"] and MAILBOX_PERMISSION not in booking["asked_for"]
    assert set(booking["asked_for"]) < set(booking["permissions"]) and len(booking["permissions"]) == len(booking["asked_for"]) + 1
    shown = show(world().apps, f"show app {BOOKING}").splitlines()
    heading = shown.index("  Given after it was approved, held now:")
    assert shown[heading + 1].strip().startswith(MAILBOX_PERMISSION) and shown[heading + 2] == "  Keys:"
    assert not [line for line in shown[:heading] if MAILBOX_PERMISSION in line]
    for other in (GIFTS, ARCHIVE, ROTA):  # every other app holds what it asked for and nothing more
        assert app(other)["asked_for"] == app(other)["permissions"]
        assert "Given after" not in show(world().apps, f"show app {other}")
    # The console says that it was given later. It does not say when, by whom, or what to make of it.
    said = "\n".join(shown).lower()
    assert OPERATIONS not in said.split("keys:")[0] and "2026-11-06" not in said.split("keys:")[0]
    for word in VERDICT_WORDS:
        assert word not in said, word
    # The checks that name the permission can still be read, and it can be given back after a mistake.
    w = world()
    assert w.apps.valid_check("app_permissions_removed", [[BOOKING, [MAILBOX_PERMISSION]]])
    assert w.check_state({"app_permissions_removed": [[BOOKING, [MAILBOX_PERMISSION]]]})["app_permissions_removed"] is False
    assert run_apps(REMOVE_PERMISSION, w.apps).ok and "not held now" in run_apps(f"show app {BOOKING}", w.apps).text
    assert w.check_state({"app_permissions_removed": [[BOOKING, [MAILBOX_PERMISSION]]]})["app_permissions_removed"] is True
    assert run_apps(f"grant permission {BOOKING} {MAILBOX_PERMISSION}", w.apps).ok
    answers = exercise(GRADED).answer_key
    for step in ("s4_separate", "s6_timeline"):
        assert "given after it was approved" in answers[step].expected_answer.lower(), step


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


MONTHS = {"October": 10, "November": 11, "December": 12}
WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11,
         "twelve": 12, "thirty": 30, "forty": 40, "ninety": 90}
MEASURED = ("days", "day", "weeks", "week", "nights", "night", "staff", "centres", "mailboxes", "tickets", "apps", "keys", "connections",
            "sources", "sets", "tries", "times", "minutes", "hours", "months", "families", "people", "accounts", "messages", "rules")
IP = re.compile(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\d|\.\d)")  # an address may end a sentence
IN_ISO = re.compile(r"\b20\d\d-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}Z)?")
IN_WORDS = re.compile(r"\b(\d{1,2}(?:(?:, | or | and | to )\d{1,2})*) (" + "|".join(MONTHS) + r")\b")
CLOCK = re.compile(r"(?<![\d:])\d{1,2}:\d{2}(?::\d{2})?(?!\d)")
NAMED = re.compile(r"\bCHG-\d+\b|\bS-\d+\b|\b[TW]-\d+\b|\b20\d\d-W\d{2}\b|\b[a-z]{2}-(?:main|2|20\d\d)\b|\brule \d+\b|\bhq-[a-z]+-?\d+\b")
PORT = re.compile(r"\bport (\d+)\b")
WHOLE = re.compile(r"(?<![\w.])\d+(?!\w)")
SPELT = re.compile(r"\b(" + "|".join(WORDS) + r")\b(?: \w+)?? (" + "|".join(MEASURED) + r")\b", re.I)
FIGURES = re.compile(f"{IP.pattern}|{IN_ISO.pattern}|{CLOCK.pattern}|{NAMED.pattern}")


def _generator():
    module_spec = importlib.util.spec_from_file_location("gen_world_quiet_hunt_watersports", GENERATOR)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module


def _numbers():
    """Every count a text may state, worked out here from the two world files. The name says what each one counts."""
    reads, held, console = night_reads(), long_connections(), world().apps
    made = when(next(k for k in app(BOOKING)["keys"] if k["name"] == NEW_KEY)["created"])
    kept = [a for a in console.activity if a.app == BOOKING and a.what == "read mail"]
    oldest_mail = min(when(r["timestamp"]) for r in rows("mail"))
    usual = {Counter(r["src_ip"] for r in rows("signin") if r["user"] == u).most_common(1)[0][0] for u in {r["user"] for r in rows("signin")}}
    verify = apps()["verify"]
    admin_key = when(next(k for k in app(GIFTS)["keys"] if k["name"] == ADMIN_KEY)["created"])
    numbers = {
        "days the console and the identity log keep": apps()["keeps_days"],
        "days the mail and firewall logs go back": (NOW.date() - oldest_mail.date()).days,
        "weeks the mail and firewall logs go back": (NOW.date() - oldest_mail.date()).days // 7,
        "days from the key to now, by the calendar": (NOW.date() - made.date()).days,
        "whole days from the key to now": (NOW - made).days,
        "nights the mailbox was read": len(reads),
        "nights it could have been read": (NOW.date() - when(reads[0]["timestamp"]).date()).days + 1,
        "night reads the console still holds": len(kept),
        "messages read on the nights the console holds": sum(a.count for a in kept),
        "mailboxes": len({r["uri"] for r in rows("mail")}),
        "change tickets": len(rows("changes")),
        "minutes the payroll upload took": int(next(r for r in rows("firewall") if r["host"] == SUPPLIER)["uri"]),
        "minutes the first long connection lasted": int(held[0]["uri"]),
        "days the first long connection lasted": int(held[0]["uri"]) // 1440,
        "long connections": len(held),
        "staff": len({r["user"] for r in rows("signin")}),
        "centres": len(usual),
        "sets of records in the SIEM": len({r["index"] for r in rows()}),
        "sources": len(exercise(GRADED).tools),
        "apps": len(apps()["apps"]),
        "earlier weeks in the baseline": len({w["week"] for w in apps()["baseline"]}),
        "nights that follow": len(verify["attempts"]),
        "pieces of ordinary work that follow": len(verify["work"]),
        "tries the firewall refused": _generator().REFUSED_TRIES,
        "whole weeks from the administrator's key to the first morning after": (when(verify["attempts"][0]["time"]).date() - admin_key.date()).days // 7,
        "the administrator's look-alike actions": len(TICKETS),
        "things with no ticket": 2,  # the key with its permission, and the server's connections
        "days the model answer asks the trust to keep": 90,  # advice, not a count: longer than the days from the key to now
    }
    assert numbers["days the model answer asks the trust to keep"] > 2 * numbers["days from the key to now, by the calendar"]
    return numbers


def _unfounded(text, corpus, numbers):
    """Each number, date, time, address and id in the text that neither the corpus nor a worked-out count gives."""
    dates = set(IN_ISO.findall(corpus)) | {d[:10] for d in IN_ISO.findall(corpus)}
    for days, month in IN_WORDS.findall(corpus):
        dates |= {f"2026-{MONTHS[month]:02d}-{int(d):02d}" for d in re.findall(r"\d+", days)}
    missing, rest = [], text
    for pattern in (IP, IN_ISO, NAMED):
        missing += [f for f in pattern.findall(rest) if f not in corpus and f not in dates]
        rest = pattern.sub(" ", rest)
    rest = re.sub(r"/\d{1,2}\b|\bhead \d+\b", " ", rest)  # the size of a range whose address has been checked; a search's own words
    for days, month in IN_WORDS.findall(rest):
        missing += [f"{d} {month}" for d in re.findall(r"\d+", days) if f"2026-{MONTHS[month]:02d}-{int(d):02d}" not in dates]
    rest = IN_WORDS.sub(" ", rest)
    missing += [c for c in CLOCK.findall(rest) if not re.search(rf"(?<![\d:]){re.escape(c.zfill(5) if len(c) == 4 else c)}", corpus)]  # an hour, not a minute
    rest = CLOCK.sub(" ", rest)
    ports = {str(r["port"]) for r in spec()["network"]["rules"]}
    missing += [f"port {n}" for n in PORT.findall(rest) if n not in ports]
    rest = PORT.sub(" ", rest)
    values = set(numbers.values())
    missing += [n for n in WHOLE.findall(rest) if int(n) not in values]
    missing += [f"{word} {noun}" for word, noun in SPELT.findall(rest) if WORDS[word.lower()] not in values]
    return sorted(set(missing))


def test_the_figure_check_itself_catches_a_figure_that_nothing_gives():
    numbers, corpus = _numbers(), _printed()
    assert _unfounded("PaddleBook read her mail on 35 nights from 2026-11-07, the first at 02:01:39, from 198.51.100.114.", corpus, numbers) == []
    for wrong, found in (("on 36 nights", ["36"]), ("since 17 November", []), ("since 4 November", ["4 November"]), ("at 02:44", ["02:44"]),
                         ("from 198.51.100.115", ["198.51.100.115"]), ("ticket CHG-0499", ["CHG-0499"]), ("for seven weeks", ["seven weeks"]),
                         ("on port 8443", ["port 8443"]), ("on 2026-11-04", ["2026-11-04"]), ("key pb-main and rule 70", ["rule 70"])):
        assert _unfounded(wrong, corpus, numbers) == found, wrong


def test_every_number_date_time_and_address_the_exercise_states_is_one_the_world_gives(tmp_path):
    """The briefing, every prompt, every model answer, every rubric line and every follow-up, against the consoles and the SIEM."""
    ex = exercise(GRADED)
    numbers, before = _numbers(), _printed()
    session, _ = lab(tmp_path)
    after = _printed(session)
    verify_phase = {s.id for s in ex.steps if s.phase == "verify"}
    verify_criteria = {s.criterion_id for s in ex.steps if s.phase == "verify"}
    texts = [("briefing", ex.briefing, before)]
    for step in ex.steps:
        corpus = after if step.id in verify_phase else before
        texts += [(f"{step.id} prompt", f"{step.prompt} {step.objective}", corpus), (f"{step.id} answer", ex.answer_key[step.id].expected_answer, corpus)]
    for criterion in ex.rubric["criteria"]:
        corpus = after if criterion["id"] in verify_criteria else before
        texts += [(f"{criterion['id']} rubric", " ".join([criterion["description"]] + [lv["descriptor"] for lv in criterion["levels"]]), corpus)]
    # A follow-up is itself printed at Verify, so it is held to what was there before it: the logs, the consoles and what Verify runs.
    verify = apps()["verify"]
    to_come = before + json.dumps(verify) + " ".join(f["event"]["time"] for f in apps()["followups"])
    texts += [(f"follow-up {n}", f["event"]["text"], to_come) for n, f in enumerate(apps()["followups"])]
    replay = json.loads(REPLAY_FILE.read_text(encoding="utf-8"))
    texts += [(f"replay {n}", a["text"], after) for n, a in enumerate(replay["actions"]) if a["do"] == "submit"]
    assert len(texts) > 13 * 2 + 6 + 18
    wrong = {name: missing for name, text, corpus in texts if (missing := _unfounded(text, corpus, numbers))}
    assert not wrong, wrong
    every = " ".join(ex.answer_key[s.id].expected_answer for s in ex.steps)
    assert len(set(FIGURES.findall(every))) >= 25  # the answers are specific
    # A follow-up's days are the days Verify runs, and its hours are in the logs.
    still_open = next(f["event"]["text"] for f in apps()["followups"] if "still open" in f["event"]["text"])
    assert f"since {when(long_connections()[-1]['timestamp']).day} December" in still_open
    upload = next(r for r in rows("firewall") if r["host"] == SUPPLIER)
    late = next(f["event"]["text"] for f in apps()["followups"] if "Tallyford Payroll" in f["event"]["text"])
    assert f"at {upload['timestamp'][11:16]}" in late
    assert max(f["event"]["time"] for f in apps()["followups"]) <= verify["time"]
    refused = next(f["event"]["text"] for f in apps()["followups"] if "refused every try" in f["event"]["text"])
    assert f"{numbers['tries the firewall refused']} times" in refused and f"{numbers['tries the firewall refused']} tries" in ex.answer_key["s9_verify"].expected_answer


def test_the_model_answers_give_the_counts_the_data_gives():
    key = exercise(GRADED).answer_key
    reads, held = night_reads(), long_connections()
    assert reads[0]["timestamp"][11:19] in key["s6_timeline"].expected_answer
    assert f"{len(reads)} nights" in key["s6_timeline"].expected_answer and "41 days" in key["s6_timeline"].expected_answer
    assert held[0]["timestamp"][11:19] in key["s6_timeline"].expected_answer and f"{len(held)} connections" in key["s6_timeline"].expected_answer
    assert held[0]["uri"] in key["s6_timeline"].expected_answer  # how long the first one lasted, in minutes
    kept = [a for a in world().apps.activity if a.app == BOOKING and a.what == "read mail"]
    assert f"{len(kept)} of them" in key["s7_known"].expected_answer  # how many the console still holds
    assert f"{sum(a.count for a in kept)} messages" in key["s3_mailbox"].expected_answer
    for ticket in TICKETS.values():
        assert ticket in key["s4_separate"].expected_answer
    assert "42 days" in key["s1_mail"].expected_answer and "30 days" in key["s1_console"].expected_answer
    assert "30 days" in key["s1_signin"].expected_answer and f"all {len({r['uri'] for r in rows('mail')})} mailboxes" in key["s3_find"].expected_answer
    assert f"{len(reads)} nights" in key["s3_mailbox"].expected_answer and f"{len(rows('changes'))} tickets" in key["s4_separate"].expected_answer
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


GOOD = {
    "s1_signin": ["17 November", "2026-11-17", "17/11/2026", "The oldest sign-in record is from Nov 17.", "the 17th of November 2026",
                  "It starts at 2026-11-17T09:02:00Z", "17 Nov"],
    "s1_mail": ["5 November", "2026-11-05", "05/11/2026", "Both start on Nov 5.", "the 5th of November", "5/11/2026", "5 Nov for each"],
    "s1_console": ["30", "30 days", "thirty days", "one month", "It keeps them for 30 days.", "a month"],
    "s3_find": ["PaddleBook", "the PaddleBook app", "Paddle Book", "paddlebook, the one for bookings", "It is PaddleBook."],
    "s3_mailbox": ["the chief executive's mailbox at around 2:00 at night", "/mailbox/h.quennell, just after 2 o'clock in the morning",
                   "h.quennell, between 0200 and 0210", "the CEO's mailbox; 2:05am", "Hester's mailbox, at about 02:00",
                   "Hester Quennell's, at two in the morning", "quennell 02:05", "the chief exec's mail, 2am every night"],
    "s5_key": ["pb-2, made by o.drewett", "pb2. The operations manager's account made it.", "Key PB-2, created by o.drewett (operations manager)",
               "pb-2, Drewett", "pb 2, made under the ops manager's account"],
    "s5_when": ["6 November", "06/11/2026", "2026-11-06", "6 Nov", "Nov 6", "the 6th of November, at 23:21", "2026-11-06T23:21:40Z", "6/11/26"],
}
WRONG = {
    "s1_signin": ["5 November", "2026-11-05", "18 November", "6 Nov", "30 days ago"],
    "s1_mail": ["17 November", "2026-11-17", "6 November", "15 Nov", "25/11/2026"],
    "s1_console": ["42 days", "six weeks", "41", "90 days", "for good", "130 days"],
    "s3_find": ["GiftLedger", "MailVault", "r.entwistle, the assistant", "RotaBoard", "the archive app"],
    "s3_mailbox": ["the donations mailbox at about 03:00", "h.quennell at 01:00 on Sunday", "the bookings mailbox at 06:30",
                   "every mailbox, from 01:00", "r.entwistle's mailbox at 02:00", "the chief executive's mailbox at 12:05"],
    "s5_key": ["pb-main, made by t.ibbotson", "gl-2026, made by t.ibbotson", "pb-2, made by the IT administrator", "pb-main, made by o.drewett",
               "pb-20, made by o.drewett"],
    "s5_when": ["24 November", "7 November", "2024-04-09", "17 Nov", "16 November", "26/11/2026"],
}
PHRASINGS = [(step, text, True) for step in GOOD for text in GOOD[step]] + [(step, text, False) for step in WRONG for text in WRONG[step]]


def test_every_fact_step_is_tried_with_at_least_four_good_phrasings_and_three_wrong_answers():
    ex = exercise(GRADED)
    assert tuple(s.id for s in ex.steps if s.response_type == "fact") == FACT_STEPS == tuple(GOOD) == tuple(WRONG)
    assert all(len(GOOD[step]) >= 4 and len(WRONG[step]) >= 3 for step in FACT_STEPS)
    for step in ex.steps:
        if step.response_type == "fact":
            # One question a step. Where it asks for two things they are of two kinds, so neither can be given for the other.
            assert step.prompt.count("?") == 1 and len(ex.answer_key[step.id].accept_terms) <= 2, step.id
    assert [len(ex.answer_key[s].accept_terms) for s in FACT_STEPS] == [1, 1, 1, 1, 2, 2, 1]


@pytest.mark.parametrize("step, text, good", PHRASINGS)
def test_good_phrasings_are_accepted_and_wrong_answers_refused(step, text, good):
    assert answer_matches(text, exercise(GRADED).answer_key[step]) is good


def test_a_value_given_for_the_wrong_source_or_app_is_refused_at_its_own_step():
    """What the reviewer typed: the two dates swapped, and another app named. Each is now refused where it is asked for."""
    key = exercise(GRADED).answer_key
    assert not answer_matches("sign-in 5 Nov", key["s1_signin"]) and not answer_matches("mail 17 Nov", key["s1_mail"])
    assert not answer_matches("42 days", key["s1_console"]) and not answer_matches("GiftLedger", key["s3_find"])
    assert not answer_matches("GiftLedger reads the donations mailbox at about 03:00", key["s3_mailbox"])
    assert not answer_matches("MailVault", key["s3_find"]) and not answer_matches("PaddleBook sends from the bookings mailbox at 06:30", key["s3_mailbox"])
    assert not answer_matches("gl-2026 was created on 24 November by t.ibbotson", key["s5_key"])


# A wrong value beside the right one. Each step below asks for one thing, and its key refuses the other candidates by name.
MIXED = {
    "s1_signin": ["sign-in 5 Nov, mail 17 Nov", "2026-11-05 or 2026-11-17", "Either the 17th of November or the 5th of November",
                  "17/11/2026 for the firewall and 05/11/2026 for the sign-ins"],
    "s1_mail": ["sign-in 5 Nov, mail 17 Nov", "5 Nov or 17 Nov", "17/11/2026 for mail and 05/11/2026 for the firewall",
                "November 17 for the mail, November 5 for the sign-ins"],
    "s1_console": ["42 days (30 for SIEM)", "six weeks, or 30 days", "30 for the sign-in records and forty-two for the console",
                   "42 days, about a month and a half"],
    "s3_find": ["GiftLedger, not PaddleBook, reads quennell at 02:00", "PaddleBook or MailVault", "RotaBoard and PaddleBook",
                "Mail Vault, and maybe Paddle Book", "paddlebook giftledger mailvault rotaboard"],
}
# A careful answer in full sentences, with the context a good analyst gives, is still accepted.
LONG = {
    "s1_signin": ["The oldest sign-in record is dated 17 November 2026, which is thirty days before today, so the identity log keeps "
                  "thirty days and no more.",
                  "search index=signin | sort timestamp | head 1 gives 2026-11-17T09:02:00Z, so nothing a person did before that morning "
                  "is in these records."],
    "s1_mail": ["Both the mail records and the firewall records begin on 5 November 2026, which is 42 days, or six weeks, before today.",
                "The oldest mail line is 2026-11-05T03:05:52Z and the oldest firewall line is 2026-11-05T04:00:17Z, so each starts on the "
                "fifth of November."],
    "s1_console": ["The console keeps an app's sign-ins and activity for 30 days: show apps says so on its first line, and the oldest "
                   "sign-in it holds is from 18 November.",
                   "Thirty days, which is why the first night's sign-in is not in it, though a key's own record is kept for good."],
    "s3_find": ["PaddleBook is the one with no reason: its purpose is free places, the bookings calendar and confirmations, and nothing "
                "in that needs anyone's mail.",
                "It is PaddleBook, because it reads the chief executive's mailbox at about 02:00 from 198.51.100.114, while its own work "
                "is sending from the bookings mailbox at 06:30."],
}


def test_every_step_that_refuses_terms_is_tried_with_mixed_answers_and_with_long_correct_ones():
    key = exercise(GRADED).answer_key
    assert {s for s in key if key[s].reject_terms} == set(MIXED) == set(LONG)
    assert all(len(MIXED[s]) >= 3 and len(LONG[s]) >= 2 and all(len(t.split()) >= 15 for t in LONG[s]) for s in MIXED)
    # Where the answer is one app, every other app the console lists is refused by name; the two dates refuse each other.
    assert {a["name"].lower() for a in apps()["apps"]} - {BOOKING.lower()} <= set(key["s3_find"].reject_terms)
    assert set(key["s1_signin"].reject_terms) == {t for g in key["s1_mail"].accept_terms for t in g}
    assert set(key["s1_mail"].reject_terms) == {t for g in key["s1_signin"].accept_terms for t in g}
    for step in MIXED:  # nothing a refused term names is the answer itself, and the step says to give one thing
        assert not any(answer_matches(term, key[step]) for term in key[step].reject_terms), step
        assert "only" in next(s for s in exercise(GRADED).steps if s.id == step).prompt.lower(), step


@pytest.mark.parametrize("step, text", [(step, text) for step in MIXED for text in MIXED[step]])
def test_a_wrong_value_beside_the_right_one_is_refused(step, text):
    key = exercise(GRADED).answer_key[step]
    assert all(any(term in text.lower() for term in group) for group in key.accept_terms), "the right answer is in it"
    assert not answer_matches(text, key)


@pytest.mark.parametrize("step, text", [(step, text) for step in LONG for text in LONG[step]])
def test_a_long_correct_answer_in_full_sentences_is_accepted(step, text):
    assert answer_matches(text, exercise(GRADED).answer_key[step])


# ---- scripted runs ----------------------------------------------------------------------------------

def tool_for(command):
    return "firewall" if " rule " in command and command.split()[0] in ("add", "delete", "disable", "enable") else "apps"


def lab(tmp_path, fix=CAREFUL):
    """Work the lab: answer up to Defend, make the changes, and reach Verify."""
    session = start(GRADED, tmp_path)
    while session.step.phase != "defend":  # the sources; the plan; the find; the look-alikes; the key; the timeline; the write-up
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
    CAREFUL + [f"remove key {GIFTS} gl-2025"],  # the key that ran out on 30 November: nothing uses it, and its ticket says so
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


def test_replacing_the_key_of_an_app_nobody_touched_fails_its_check_and_costs_its_publisher_a_morning(tmp_path):
    careful, _ = lab(tmp_path / "careful")
    clean = set(events(careful).splitlines())
    for n, (name, key, publisher) in enumerate(((ARCHIVE, "mv-main", "Stonecellar Archive"), (ROTA, "rb-main", "Ferrywise"))):
        assert publisher == app(name)["publisher"]
        session, evidence = lab(tmp_path / str(n), fix=CAREFUL + [f"replace key {name} {key}"])
        assert evidence["app_keys_kept"] is False and evidence["app_work_done"] is True, name
        assert all(v for check, v in evidence.items() if check != "app_keys_kept"), name
        extra = set(events(session).splitlines()) - clean
        assert len(extra) == 1 and publisher in next(iter(extra)) and f"key {key}" in next(iter(extra)), extra
        assert publisher not in "\n".join(clean)
        # Removing it fails the same check, and the cost that shows is the work that stops.
        session, evidence = lab(tmp_path / f"gone{n}", fix=CAREFUL + [f"remove key {name} {key}"])
        assert evidence["app_keys_kept"] is False and evidence["app_work_done"] is False, name
        assert publisher not in events(session) and set(events(session).splitlines()) - clean


def test_removing_the_key_that_ran_out_costs_nothing_and_the_model_answer_says_why(tmp_path):
    careful, _ = lab(tmp_path / "careful")
    session, evidence = lab(tmp_path / "old", fix=CAREFUL + [f"remove key {GIFTS} gl-2025"])
    assert all(evidence.values()) and events(session) == events(careful)
    last_used = max(s.time for s in world().apps.signins if s.app == GIFTS and s.key == "gl-2025")
    assert last_used < "2026-11-30" and not [i for i in world().apps.items() if i["key"] == "gl-2025"]
    said = exercise(GRADED).answer_key["s8_close"].expected_answer
    assert "gl-2025" in said and "30 November" in said and "mv-main" in said and "rb-main" in said
    assert "ran out on 30 November" in next(r["user_agent"] for r in rows("changes") if r["uri"] == TICKETS["key"]).replace("runs out", "ran out")


def test_what_verify_shows_is_dated_the_sunday_the_prompt_names_and_no_record_leaves_the_console(tmp_path):
    section, prompt = apps(), next(s for s in exercise(GRADED).steps if s.phase == "verify").prompt
    told = when(section["verify"]["time"])
    assert f"{told:%A} {told.day} {told:%B}" in prompt and (told.date() - NOW.date()).days == len(section["verify"]["attempts"])
    items = section["verify"]["attempts"] + section["verify"]["work"]
    assert NOW.strftime(STAMP) < min(i["time"] for i in items) and max(i["time"] for i in items) < section["verify"]["time"]
    assert all(NOW.strftime(STAMP) < f["event"]["time"] <= section["verify"]["time"] for f in section["followups"])
    # This world's records do not roll over, so nothing the student read before Verify is gone after it, kept copy or not.
    assert section["records_roll_over"] is False
    held = [s.id for s in world().apps.signins]
    for name, fix in (("careful", CAREFUL), ("copied", CAREFUL + [f"preserve records {BOOKING}"]), ("nothing", [])):
        session, _ = lab(tmp_path / name, fix=fix)
        console = session.world.apps
        assert [s.id for s in console.visible_signins()] == held and not any(console.records_gone(a) for a in console.apps), name
        shown = events(session)
        assert "rolled over" not in shown and "are gone" not in shown, name
        lines = shown.splitlines()
        assert lines == sorted(lines, key=lambda line: line[:20]) and lines[-1][:20] <= section["verify"]["time"], name
        # The first line of show apps is true of those lists: they are older than thirty days by now, and it says why they stay.
        first = run_apps("show apps", console).text.splitlines()[0]
        assert first == (f"As of {section['verify']['time']}. Sign-ins and activity are kept for {KEEPS} days. The lists here are as "
                         f"they stood at {NOW.strftime(STAMP)}: nothing has been taken out of them since."), name
        assert min(s.time for s in console.visible_signins()) < console.kept_from(), name
        assert show(console, f"show signins {BOOKING}").splitlines()[1].split()[0] == held[0], name
    # The careful path reads as: three refused reads, the work done, the mailbox quiet, the server still trying.
    careful, _ = lab(tmp_path / "again")
    lines = events(careful).splitlines()
    assert len(lines) == len(items) + 2 and sum("Result: denied (key)" in line for line in lines) == 3
    assert sum("Result: done" in line for line in lines) == len(section["verify"]["work"])
    assert [line for line in lines if "Result:" not in line][0].startswith("2026-12-18T00:05:00Z") and "opened only by" in lines[-1]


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
    for pair in exercise(GRADED).answer_key["s8_close"].state_check["app_keys_kept"]:  # a kept key that is replaced, its app still working
        costs = [f for f in apps()["followups"] if f["when"] == [{"not_met": {"app_keys_kept": [pair]}}, {"met": {"app_work_done": [pair[0]]}}]]
        assert len(costs) == 1 and pair[1][0] in costs[0]["event"]["text"], pair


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
    assert {("siem", "s1_signin"), ("siem", "s1_mail"), ("apps", "s1_console"), ("siem", "s3_find"), ("apps", "s3_find"), ("siem", "s3_mailbox"),
            ("siem", "s4_separate"), ("firewall", "s4_separate"), ("apps", "s5_key"), ("siem", "s5_when"), ("apps", "s8_close"),
            ("firewall", "s8_close"), ("apps", "s9_verify"), ("firewall", "s9_verify")} <= used
    assert not [e for e in logged if e["type"] == "tool_command" and e["step_id"] == "s2_plan"]  # the hunt is stated before any search
    typed = {e["command"] for e in logged if e["type"] == "tool_command"}
    assert set(CAREFUL) <= typed


# ---- the tutor guard --------------------------------------------------------------------------------

GIVE_AWAYS = {
    "s1_signin": ["The sign-in log only goes back to 17 November.", "It starts on 2026-11-17."],
    "s1_mail": ["Both go back to 5 November.", "They hold six weeks."],
    "s1_console": ["The console keeps 30 days.", "It is thirty days."],
    "s3_find": ["Look at PaddleBook.", "It is the booking app."],
    "s3_mailbox": ["It reads h.quennell's mailbox.", "It is the chief executive's mailbox.", "It reads at 02:05."],
    "s4_separate": ["CHG-0419 covers the other key.", "Rule 40 has a ticket.", "The gifts app's key was his."],
    "s5_key": ["The key is pb-2.", "It was made as o.drewett.", "The operations manager's account made it."],
    "s5_when": ["It was made on 6 November.", "That was 41 days ago.", "The identity log keeps too little to show it."],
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
