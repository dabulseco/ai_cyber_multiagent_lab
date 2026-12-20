"""The shipped Chapter 14 lab: a trusted supplier's app signs in from somewhere new, at a family removals firm.

These pin the teaching points on the real files: the console's lines agree with the firm's own records in the
SIEM, the baseline agrees with both, the fix the chapter teaches meets every check, and each wrong turn, driven
through a real session, costs something that `show events` shows.
"""
import csv
import importlib.util
import ipaddress
import json
import re
from datetime import date, datetime, timedelta

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.apps import ACTED_ON, LOCKED, run_apps
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.tutor.agent import TutorAgent

EX, WORLD = "vendor_app_signin", "vendor_app_removals"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
GENERATOR = ROOT / "scripts" / "gen_world_vendor_app_removals.py"
NOW, VERIFY, OLDEST = "2026-12-09T14:00:00Z", "2026-12-10T14:00:00Z", "2026-12-07T14:00:00Z"
DAY = "2026-12-08"  # the Tuesday
SIEM_FROM = "2026-11-23"

VENDOR, LOOKALIKE, UNUSED, WIDE, SCREEN, SIGNING = "JobSlate", "BoxCount", "SurveyKite", "LedgerLink", "VanBeacon", "SignOff"
APPS = [VENDOR, LOOKALIKE, WIDE, SCREEN, SIGNING, UNUSED]
WORKING = [VENDOR, LOOKALIKE, WIDE, SCREEN, SIGNING]
USUAL_KEY, ADDED_KEY = "main", "sync-2"
SUPPLIER_RANGE = "198.51.100.60/30"
SUPPLIER_ADDRESSES = {"198.51.100.62", "198.51.100.63"}
NEW_ADDRESS, LATER_ADDRESS = "203.0.113.86", "203.0.113.87"
OLD_CENTRE, NEW_CENTRE = "192.0.2.54", "192.0.2.74"
HOSTILE, FIRST_MOVED = "S-212", "S-207"
CALENDAR, WRITE, DRIVE = "read the job calendar", "write the job calendar", "read the shared drive"
MAILBOXES, ONE_MAILBOX, SEND, ADD_KEYS = "read every mailbox", "read the accounts mailbox", "send mail as the company", "add keys to itself"
MAILBOX_COUNT, WORDS, PAYROLL_FILES = 9, ("password", "bank"), 14
ATTEMPTS = ["T-1", "T-2", "T-3"]

MARK = [f"mark {HOSTILE} outside 203.0.113.86 is in no earlier week, at 13:50 not 01:00, and it searched mail and added a key"]
PRESERVE = f"preserve records {VENDOR}"
REMOVE_ADDED = f"remove key {VENDOR} {ADDED_KEY}"
REPLACE_USUAL = f"replace key {VENDOR} {USUAL_KEY}"
NARROW = [f"remove permission {VENDOR} {MAILBOXES}", f"remove permission {VENDOR} {ADD_KEYS}"]
RESTRICT = f"restrict app {VENDOR} to {SUPPLIER_RANGE}"
TURN_OFF_UNUSED = f"turn off app {UNUSED}"
NARROW_WIDE = f"remove permission {WIDE} {MAILBOXES}"
CAREFUL = [PRESERVE, REMOVE_ADDED, REPLACE_USUAL] + NARROW + [RESTRICT, TURN_OFF_UNUSED, NARROW_WIDE]

VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "hostile", "thief", "theft",
                 "out of character", "unusual", "unfamiliar", "never used", "not its job", "legitimate", "fake")


def world():
    return World.load(WORLD_DIR)


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def apps():
    return spec()["apps"]


def app(name):
    return next(a for a in apps()["apps"] if a["name"] == name)


def rows():
    with (WORLD_DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def signins(name=None):
    return [s for s in apps()["signins"] if name is None or s["app"] == name]


def activity(signin):
    return [a for a in apps()["activity"] if a["signin"] == signin]


def baseline(name):
    return sorted((b for b in apps()["baseline"] if b["app"] == name), key=lambda b: b["week"])


def key(step):
    return exercise(EX).answer_key[step]


def query(text):
    result = run_query(text, world().events)
    assert result.error is None, (text, result.error)
    return result


def con(session):
    return session.world.apps


def say(session, command):
    return run_apps(command, con(session), changes_allowed=False).text


def printed(command):
    result = run_apps(command, world().apps, changes_allowed=False)
    assert result.ok, (command, result.text)
    return result.text


def week_of(timestamp):
    year, week, _ = datetime.strptime(timestamp[:10], "%Y-%m-%d").isocalendar()
    return f"{year}-W{week:02d}"


# ---- the exercise ------------------------------------------------------------------------------------

def test_the_exercise_loads_fits_its_world_and_is_on_the_cyber_track():
    ex = exercise(EX)
    assert ex.track == "cyber" and ex.tool == "apps" and ex.world == WORLD
    assert exercise_fits_world(ex, world()) is None
    for step in ex.steps:
        k = ex.answer_key[step.id]
        assert k.expected_answer and k.leak_terms, step.id
        if step.response_type == "fact":
            assert k.accept_terms and answer_matches(k.expected_answer, k), step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.objective}", k), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert k.state_check, step.id


def test_the_exercise_is_named_and_tooled_as_the_brief_says():
    ex = exercise(EX)
    assert ex.title == "Vendor App: A Trusted App Signs In From Somewhere New" and ex.mode == "graded"
    assert ex.tools == ["apps", "siem"] and ex.scenario_id == "supply_chain_compromise"
    assert (ROOT / "data" / "incidents" / f"{ex.scenario_id}.json").is_file()
    assert ex.prerequisite == "apps_basics_practice" and ex.prerequisite_required is False
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=("setup", "detect", "investigate", "defend", "verify").index)


def test_graded_steps_all_count_toward_a_criterion_and_carry_no_teaching():
    ex = exercise(EX)
    assert all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
    assert 5 <= len(ex.rubric["criteria"]) <= 6
    assert all(len(c["levels"]) == 4 and [lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] for c in ex.rubric["criteria"])
    assert all(lv["descriptor"].strip() for c in ex.rubric["criteria"] for lv in c["levels"])
    assert not any(step.teach or step.example_command for step in ex.steps)
    raw = json.loads((ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8"))
    assert not any("teach" in s or "example_command" in s for s in raw["steps"])


def test_the_defend_check_is_the_fix_the_chapter_teaches():
    check = key("s8_defend").state_check
    others = sorted(s["id"] for s in signins() if s["id"] != HOSTILE)
    assert check == {
        "signins_marked_outside": [HOSTILE], "signins_not_marked_outside": others,
        "app_records_preserved": [VENDOR],
        "app_keys_removed": [[VENDOR, [ADDED_KEY]]], "app_keys_replaced": [[VENDOR, [USUAL_KEY]]],
        "app_keys_kept": [[name, ["main"]] for name in (LOOKALIKE, WIDE, SCREEN, SIGNING)],
        "app_permissions_removed": [[VENDOR, [MAILBOXES, ADD_KEYS]], [WIDE, [MAILBOXES]]],
        "app_permissions_kept": [[VENDOR, [CALENDAR, WRITE, DRIVE]], [LOOKALIKE, [WRITE, SEND]], [WIDE, [ONE_MAILBOX]],
                                 [SCREEN, [CALENDAR]], [SIGNING, [DRIVE, SEND]]],
        "apps_restricted": [[VENDOR, SUPPLIER_RANGE]],
        "apps_on": WORKING, "apps_off": [UNUSED],
        "app_attempts_stopped": ATTEMPTS, "app_work_done": WORKING,
    }
    assert len(others) == len(signins()) - 1 >= 20  # every sign-in the console holds is judged
    assert key("s3_mark").state_check == {k: check[k] for k in ("signins_marked_outside", "signins_not_marked_outside")}
    assert [s.id for s in exercise(EX).steps if s.response_type == "action"] == ["s3_mark", "s8_defend"]


def test_the_defend_step_does_not_name_the_fix():
    step = next(st for st in exercise(EX).steps if st.id == "s8_defend")
    for word in ("preserve", "copy", "replace key", "remove key", "restrict", "range", "mailbox", "surveykite", "ledgerlink", "jobslate"):
        assert word not in f"{step.objective} {step.prompt}".lower(), word


def test_no_step_or_briefing_says_which_app_or_sign_in_it_is():
    ex = exercise(EX)
    shown = (ex.briefing + " " + " ".join(f"{s.prompt} {s.objective}" for s in ex.steps)).lower()
    for word in (VENDOR, LOOKALIKE, UNUSED, WIDE, "larchmoor", "tamarisk", HOSTILE, NEW_ADDRESS, NEW_CENTRE, "13:50", "payroll", "notice",
                 ADDED_KEY, "198.51.100"):
        assert word.lower() not in shown, word


@pytest.mark.parametrize("step, text", [
    ("s1_setup", "JobSlate from Larchmoor has five permissions. SurveyKite has no sign-ins; its survey closed in September 2025."),
    ("s2_baseline", "jobslate signed in from 203.0.113.86 (S-212) and boxcount from 192.0.2.74 (S-207)"),
    ("s4_reach", "It searched 9 mailboxes for password and bank, then read 14 files in the Payroll folder."),
    ("s4_reach", "the words 'bank' and 'password' in all nine mailboxes; fourteen files from /shared/Payroll/"),
])
def test_correct_answers_typed_naturally_are_accepted(step, text):
    assert answer_matches(text, key(step))


@pytest.mark.parametrize("step, text", [
    ("s1_setup", "JobSlate from Larchmoor has five permissions."),
    ("s2_baseline", "JobSlate signed in from 203.0.113.86"),
    ("s4_reach", "It searched the mail and read the payroll folder."),
])
def test_half_an_answer_is_not_accepted(step, text):
    assert not answer_matches(text, key(step))


# ---- the world: six apps and one story --------------------------------------------------------------

def test_the_world_loads_with_six_apps_and_the_times_the_briefing_gives():
    data = apps()
    assert [a["name"] for a in data["apps"]] == APPS and all(a["state"] == "on" for a in data["apps"])
    assert data["now"] == NOW and data["keeps_days"] == 2 and data["records_roll_over"] is True and data["verify"]["time"] == VERIFY
    assert min(s["time"] for s in data["signins"]) >= OLDEST and max(s["time"] for s in data["signins"]) < NOW  # nothing is dropped at load
    assert len(world().apps.signins) == len(data["signins"]) and len(world().apps.activity) == len(data["activity"])
    assert max(r["timestamp"] for r in rows()) < NOW and min(r["timestamp"] for r in rows()) >= SIEM_FROM
    ids = [s["id"] for s in sorted(data["signins"], key=lambda s: s["time"])]
    assert ids == [f"S-{n}" for n in range(201, 201 + len(ids))]  # an id says when, not which app
    briefing = exercise(EX).briefing
    assert "14:00 on Wednesday 9 December" in briefing and "two days" in briefing and "23 November" in briefing
    assert datetime(2026, 12, 9).strftime("%A") == "Wednesday" and datetime(2026, 12, 8).strftime("%A") == "Tuesday"
    assert sum(len(v) for v in spec()["accounts"].values()) and "seven staff" in briefing and len(spec()["accounts"]) == 7


def test_the_supplier_app_signs_in_at_1350_from_an_address_it_never_used_with_its_usual_key():
    hostile = next(s for s in signins() if s["id"] == HOSTILE)
    assert hostile == {"id": HOSTILE, "time": f"{DAY}T13:50:07Z", "app": VENDOR, "address": NEW_ADDRESS, "key": USUAL_KEY, "result": "accepted"}
    net = ipaddress.ip_network(SUPPLIER_RANGE)
    assert app(VENDOR)["publisher_range"] == SUPPLIER_RANGE and ipaddress.ip_address(NEW_ADDRESS) not in net
    weeks = baseline(VENDOR)
    assert [w["week"] for w in weeks] == [f"2026-W{n}" for n in range(42, 50)]  # eight earlier weeks, not this one
    assert {a for w in weeks for a in w["addresses"]} == SUPPLIER_ADDRESSES and all(ipaddress.ip_address(a) in net for a in SUPPLIER_ADDRESSES)
    assert all(w["hours"] == "01:00-01:20" for w in weeks)
    assert all(set(w["activity"]) == {"read the calendar", "wrote to the calendar", "read files"} for w in weeks)
    mine = signins(VENDOR)
    assert [(s["time"][11:16], s["key"]) for s in mine] == [("01:00", USUAL_KEY), ("13:50", USUAL_KEY), ("01:00", USUAL_KEY)]
    assert {s["address"] for s in mine if s["id"] != HOSTILE} <= SUPPLIER_ADDRESSES
    assert NEW_ADDRESS not in json.dumps([s for s in signins() if s["id"] != HOSTILE]) + json.dumps(apps()["baseline"])


def test_it_searched_every_mailbox_added_a_key_to_itself_and_read_one_folder():
    did = activity(HOSTILE)
    assert [(a["what"], a["permission"], a["count"]) for a in did] == [
        ("searched mail for words", MAILBOXES, MAILBOX_COUNT * len(WORDS)), ("added a key", ADD_KEYS, 1), ("read files", DRIVE, PAYROLL_FILES)]
    assert did[1]["detail"] == f"key {ADDED_KEY}" and did[1]["time"] == f"{DAY}T13:52:40Z"
    keys = {k["name"]: k for k in app(VENDOR)["keys"]}
    assert list(keys) == [USUAL_KEY, ADDED_KEY]
    assert keys[ADDED_KEY] == {"name": ADDED_KEY, "created": f"{DAY}T13:52:40Z", "created_by": "the app"}
    assert keys[USUAL_KEY]["created_by"] == app(VENDOR)["approved_by"] == "r.tolland" and keys[USUAL_KEY]["created"].startswith(app(VENDOR)["approved_on"])
    assert not [s for s in signins() if s["key"] == ADDED_KEY]  # the added key has not been used yet
    # The console says how much, not which words or which folder: those are in the SIEM.
    shown = json.dumps(did).lower()
    assert "payroll" not in shown and not any(w in shown for w in WORDS)
    # The job never used either of the two permissions, in the window or in any earlier week.
    used = {a["permission"] for s in signins(VENDOR) if s["id"] != HOSTILE for a in activity(s["id"])}
    assert used == {CALENDAR, WRITE, DRIVE}
    held = app(VENDOR)
    assert held["asked_for"] == held["permissions"] == [CALENDAR, WRITE, DRIVE, MAILBOXES, ADD_KEYS]


def test_the_look_alike_moved_data_centre_the_same_day_and_kept_doing_its_job():
    mine = signins(LOOKALIKE)
    first = next(s for s in mine if s["address"] == NEW_CENTRE)
    assert first["id"] == FIRST_MOVED and first["time"].startswith(f"{DAY}T08:3")
    assert [s["address"] for s in mine] == [OLD_CENTRE] + [NEW_CENTRE] * (len(mine) - 1) and len(mine) >= 6
    assert {a for w in baseline(LOOKALIKE) for a in w["addresses"]} == {OLD_CENTRE} and len(baseline(LOOKALIKE)) == 8
    assert app(LOOKALIKE)["publisher_range"] is None  # the console has no range to settle it with
    kinds = {k for w in baseline(LOOKALIKE) for k in w["activity"]}
    assert all({a["what"] for a in activity(s["id"])} == kinds == {"wrote to the calendar", "sent mail"} for s in mine)
    assert all("08:00" <= s["time"][11:16] <= "17:00" for s in mine) and all(w["hours"] == "08:00-17:00" for w in baseline(LOOKALIKE))
    assert all(s["key"] == "main" for s in mine)
    # One of its sign-ins from the new address is five to ten minutes before the one that matters.
    assert any(f"{DAY}T13:38" <= s["time"] < f"{DAY}T13:50" for s in mine)


def test_the_publishers_notice_is_in_the_mail_index_and_only_for_the_look_alike():
    notices = [r for r in rows() if r["index"] == "mail" and r["action"] == "receive" and NEW_CENTRE in r["uri"]]
    assert len(notices) == 1
    notice = notices[0]
    assert notice["timestamp"].startswith("2026-12-01T") and notice["user"] == "d.tolland" and "tamarisk-software.example" in notice["uri"]
    assert OLD_CENTRE in notice["uri"] and "8-December" in notice["uri"] and LOOKALIKE in notice["uri"]
    assert not [r for r in rows() if NEW_ADDRESS in r["uri"] or LATER_ADDRESS in " ".join(r.values())]  # nobody announced the other address
    from_supplier = [r for r in rows() if r["index"] == "mail" and "larchmoor-scheduling.example" in r["uri"]]
    assert len(from_supplier) == 1 and "address" not in from_supplier[0]["uri"].lower() and "price" in from_supplier[0]["uri"].lower()


def test_one_app_is_unused_and_one_holds_more_than_its_job_uses():
    assert not signins(UNUSED) and not baseline(UNUSED) and not [r for r in rows() if UNUSED.lower() in " ".join(r.values()).lower()]
    assert "30 September 2025" in app(UNUSED)["purpose"] and app(UNUSED)["approved_on"] == "2025-06-02"
    assert not [i for i in world().apps.items() if i["app"] == UNUSED]  # turning it off costs nothing
    wide = app(WIDE)
    assert wide["permissions"] == [ONE_MAILBOX, MAILBOXES]
    assert {a["permission"] for s in signins(WIDE) for a in activity(s["id"])} == {ONE_MAILBOX}
    assert all(set(w["activity"]) == {"read mail in one mailbox"} for w in baseline(WIDE)) and len(baseline(WIDE)) == 8
    read = [r for r in rows() if r["index"] == "mailaudit" and r["user"] == WIDE]
    assert read and all(r["uri"].startswith("/mailbox/accounts/read?") for r in read)
    for name in (SCREEN, SIGNING):  # the two that are kept as they are hold only what their work uses
        assert {a["permission"] for s in signins(name) for a in activity(s["id"])} == set(app(name)["permissions"]), name
        assert len(baseline(name)) == 8


def test_every_permission_and_approver_named_is_one_the_world_has():
    names = [p["name"] for p in apps()["permissions"]]
    assert names == [CALENDAR, WRITE, DRIVE, MAILBOXES, ONE_MAILBOX, SEND, ADD_KEYS]
    staff = set(spec()["accounts"])
    assert {a["approved_by"] for a in apps()["apps"]} <= staff
    assert {k["created_by"] for a in apps()["apps"] for k in a["keys"]} <= staff | {"the app"}


# ---- the console, the baseline and the SIEM agree ---------------------------------------------------

def _siem(index, user, **more):
    return [r for r in rows() if r["index"] == index and r["user"] == user and all(r[k] == v for k, v in more.items())]


def test_what_the_supplier_app_touched_on_the_tuesday_is_in_the_firms_own_records():
    searches = _siem("mailaudit", VENDOR)
    assert len(searches) == MAILBOX_COUNT * len(WORDS) == activity(HOSTILE)[0]["count"]
    assert {r["src_ip"] for r in searches} == {NEW_ADDRESS} and {r["action"] for r in searches} == {"search"}
    assert searches[0]["timestamp"] == activity(HOSTILE)[0]["time"] == f"{DAY}T13:50:21Z" and searches[-1]["timestamp"] == f"{DAY}T13:51:46Z"
    found = {re.fullmatch(r"/mailbox/([a-z.]+)/search\?q=([a-z]+)", r["uri"]).groups() for r in searches}
    boxes = set(spec()["accounts"]) | {"accounts", "quotes"}
    assert found == {(box, word) for box in boxes for word in WORDS} and len(boxes) == MAILBOX_COUNT
    payroll = _siem("files", VENDOR, src_ip=NEW_ADDRESS)
    assert len(payroll) == PAYROLL_FILES == activity(HOSTILE)[2]["count"] and all(r["uri"].startswith("/shared/Payroll/") for r in payroll)
    assert payroll[0]["timestamp"] == activity(HOSTILE)[2]["time"] == f"{DAY}T13:54:02Z" and payroll[-1]["timestamp"] == f"{DAY}T13:56:25Z"
    assert any("bank-details" in r["uri"] for r in payroll) and any("payslips" in r["uri"] for r in payroll)
    # Before and after that, it read nothing but the job sheets, from the supplier's range, at about 01:00.
    rest = [r for r in _siem("files", VENDOR) if r["src_ip"] != NEW_ADDRESS]
    assert all(r["uri"].startswith("/shared/JobSheets/") and r["src_ip"] in SUPPLIER_ADDRESSES and r["timestamp"][11:16] in ("01:00", "01:01")
               for r in rest) and len(rest) > 200
    # People at the firm do open the payroll folder, from their own desks.
    people = {r["user"] for r in rows() if r["index"] == "files" and r["uri"].startswith("/shared/Payroll/")} - {VENDOR}
    assert people == {"i.kass", "r.tolland"}


def test_every_activity_line_in_the_console_has_its_records_in_the_siem():
    events = rows()
    by_id = {s["id"]: s for s in signins()}
    checked = 0
    for line in apps()["activity"]:
        signin = by_id[line["signin"]]
        assert signin["time"] < line["time"] < (datetime.strptime(signin["time"], "%Y-%m-%dT%H:%M:%SZ") + timedelta(minutes=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert line["permission"] in app(signin["app"])["permissions"], line
        if line["what"] == "read files":
            found = [r for r in events if r["index"] == "files" and r["user"] == signin["app"] and r["src_ip"] == signin["address"]
                     and signin["time"] < r["timestamp"] < signin["time"][:14] + "59:59Z" and r["timestamp"][:13] == signin["time"][:13]]
            found = [r for r in found if line["time"] <= r["timestamp"]]
            assert len(found) >= line["count"] and found[0]["timestamp"] == line["time"], line
        elif line["what"] == "sent mail":
            found = [r for r in events if r["index"] == "mail" and r["action"] == "send" and r["user"] == signin["app"]
                     and r["src_ip"] == signin["address"] and r["timestamp"] == line["time"]]
            assert len(found) == 1, line
        elif line["what"] == "read mail in one mailbox":
            found = [r for r in events if r["index"] == "mailaudit" and r["user"] == signin["app"] and r["timestamp"] == line["time"]]
            assert len(found) == 1 and found[0]["uri"] == f"/mailbox/accounts/read?new={line['count']}" and found[0]["src_ip"] == signin["address"], line
        else:
            continue  # the calendar keeps no records in the SIEM; the mail searches and the key are checked above
        checked += 1
    assert checked >= 12


def test_the_last_two_baseline_weeks_agree_with_the_siem():
    events = rows()
    for week in ("2026-W48", "2026-W49"):
        these = [r for r in events if week_of(r["timestamp"]) == week]
        row = {name: next(b for b in baseline(name) if b["week"] == week) for name in WORKING}
        assert row[VENDOR]["activity"]["read files"] == len([r for r in these if r["index"] == "files" and r["user"] == VENDOR])
        assert set(row[VENDOR]["addresses"]) == {r["src_ip"] for r in these if r["user"] == VENDOR}
        assert row[LOOKALIKE]["activity"]["sent mail"] == len([r for r in these if r["index"] == "mail" and r["user"] == LOOKALIKE])
        assert {r["src_ip"] for r in these if r["user"] == LOOKALIKE} == {OLD_CENTRE}
        assert row[SIGNING]["activity"]["sent mail"] == len([r for r in these if r["index"] == "mail" and r["user"] == SIGNING])
        assert row[SIGNING]["activity"]["read files"] == len([r for r in these if r["index"] == "files" and r["user"] == SIGNING])
        read = [r for r in these if r["index"] == "mailaudit" and r["user"] == WIDE]
        assert row[WIDE]["activity"]["read mail in one mailbox"] == sum(int(r["uri"].rsplit("=", 1)[1]) for r in read) and len(read) == 5
    assert not [r for r in events if r["index"] == "mailaudit" and r["user"] not in (VENDOR, WIDE)]
    assert {r["index"] for r in events} == {"files", "mail", "mailaudit"}
    assert {r["user"] for r in events if r["src_ip"] == NEW_CENTRE} == {LOOKALIKE}


def test_the_invoices_the_bookkeeping_app_reads_are_the_ones_that_came_in():
    events = rows()
    reads = sorted((r for r in events if r["index"] == "mailaudit" and r["user"] == WIDE), key=lambda r: r["timestamp"])
    for before, read in zip(reads, reads[1:]):
        came = [r for r in events if r["index"] == "mail" and r["action"] == "receive" and r["user"] == "accounts"
                and before["timestamp"] < r["timestamp"] < read["timestamp"]]
        assert read["uri"] == f"/mailbox/accounts/read?new={len(came)}", read["timestamp"]


def test_the_searches_the_model_answers_rely_on_return_what_they_say():
    by_address = {r["src_ip"]: r["count"] for r in query(f"search index=files user={VENDOR} | stats count by src_ip").rows}
    assert set(by_address) == SUPPLIER_ADDRESSES | {NEW_ADDRESS} and by_address[NEW_ADDRESS] == PAYROLL_FILES
    audit = query(f"search index=mailaudit user={VENDOR}")
    assert audit.total == 18 and {r["timestamp"][:10] for r in audit.rows} == {DAY}
    words = query(f"search index=mailaudit user={VENDOR} | stats count by uri").rows
    assert len(words) == 18 and all(r["count"] == 1 for r in words)
    payroll = query(f"search index=files user={VENDOR} src_ip={NEW_ADDRESS}")
    assert payroll.total == PAYROLL_FILES and all("/shared/Payroll/" in r["uri"] for r in payroll.rows)
    assert query(f"search index=files user={VENDOR} uri=*Payroll*").total == PAYROLL_FILES
    notice = query(f"search index=mail action=receive {NEW_CENTRE}")
    assert notice.total == 1 and notice.rows[0]["timestamp"] == "2026-12-01T09:20:44Z"
    assert query(f"search {NEW_ADDRESS} | stats count by index").rows == [{"index": "mailaudit", "count": 18}, {"index": "files", "count": 14}]
    assert query(f"search index=mail user={LOOKALIKE} | stats count by src_ip").rows[-1]["src_ip"] == NEW_CENTRE
    assert query(f"search index=mailaudit user={WIDE} | stats count by uri").total >= 1
    assert query(f"search {UNUSED}").total == 0 and query("search index=mail larchmoor").total == 1


def test_each_number_time_and_address_an_expected_answer_states_is_what_a_console_prints():
    console_text = "\n".join(printed(c) for c in ["show apps", "show marks"] + [f"show {what} {name}" for name in APPS
                                                                               for what in ("app", "keys", "signins", "activity", "baseline")])
    siem_text = "\n".join(",".join(r.values()) for r in rows())
    after = world().apps
    after.reveal_followups()
    verify_text = run_apps("show events", after).text
    everything = console_text + "\n" + siem_text + "\n" + verify_text
    stated = 0
    for step in exercise(EX).steps:
        text = key(step.id).expected_answer
        for address in re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d\d)?", text):
            assert address in (console_text + siem_text if step.phase != "verify" else everything), (step.id, address)
            stated += 1
        for clock in re.findall(r"(?<!\d)\d\d:\d\d(?::\d\d)?(?!\d)", text):
            assert clock in (console_text + siem_text if step.phase != "verify" else everything), (step.id, clock)
            stated += 1
        for sid in re.findall(r"\bS-\d{3}\b", text):
            assert sid in console_text, (step.id, sid)
        for item in re.findall(r"\b[TW]-\d\b", text):
            assert step.phase in ("defend", "verify") and item in verify_text, (step.id, item)
    assert stated >= 25
    # The counts the answers lean on.
    assert f"{MAILBOX_COUNT * len(WORDS)} searches" in key("s4_reach").expected_answer and f"{PAYROLL_FILES} files" in key("s4_reach").expected_answer
    lines = printed(f"show activity {VENDOR} {DAY}").splitlines()
    assert any(HOSTILE in ln and " 18 " in ln and "searched mail for words" in ln for ln in lines)
    assert any(HOSTILE in ln and " 14 " in ln and "read files" in ln for ln in lines)
    counts = {name: (len(app(name)["permissions"]), len(app(name)["keys"])) for name in APPS}
    assert counts == {VENDOR: (5, 2), LOOKALIKE: (2, 1), WIDE: (2, 1), SCREEN: (1, 1), SIGNING: (2, 1), UNUSED: (2, 1)}
    assert "five permissions" in key("s1_setup").expected_answer


# ---- names, addresses and wording --------------------------------------------------------------------

ADDRESS_RE = r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])"
DOCS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _values(folder):
    """Every name a world holds that a student types or reads: addresses, accounts, hosts, domains, app and organisation names."""
    data = json.loads((folder / "world.json").read_text(encoding="utf-8"))
    events = []
    events_file = folder / str(data.get("events_file", ""))
    if events_file.is_file():
        with events_file.open(newline="", encoding="utf-8") as f:
            events = list(csv.DictReader(f))
    text = json.dumps(data) + " ".join(" ".join(str(v) for v in r.values()) for r in events)
    section = data.get("apps") if isinstance(data.get("apps"), dict) else {}
    domains = set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example", text.lower()))
    return {
        "address": set(re.findall(ADDRESS_RE, text)),
        "account": ({r.get("user", "") for r in events} | set(data.get("accounts", {}))) - {"-", ""},
        "host": {r.get("host", "") for r in events} - {"-", ""},
        "domain": {".".join(d.split(".")[-2:]) for d in domains},
        "app": {a["name"].lower() for a in section.get("apps", [])},
        "publisher": {a["publisher"].lower() for a in section.get("apps", [])},
    }, text.lower()


def test_nothing_is_shared_with_any_other_world():
    mine, _ = _values(WORLD_DIR)
    assert all(mine[kind] for kind in mine)
    others = [p.parent for p in sorted((ROOT / "data" / "worlds").glob("*/world.json")) if p.parent.name != WORLD]
    assert len(others) >= 37
    used_last, used_second = set(), set()
    for folder in others:
        theirs, text = _values(folder)
        for kind in mine:
            assert not mine[kind] & theirs[kind], (folder.name, kind, sorted(mine[kind] & theirs[kind])[:5])
        for name in ("tolland", "larchmoor", "tamarisk", "pennyroyal", "wayfold", "copperplate", "oddfellow") + tuple(a.lower() for a in APPS):
            assert name not in text, (folder.name, name)
        for address in theirs["address"]:
            first, second, _, last = (int(p) if p.isdigit() and int(p) < 256 else -1 for p in address.split("."))
            if first == 10:
                used_second.add(second)
            elif any(ipaddress.ip_address(address) in net for net in DOCS if -1 not in (first, second, last)):
                used_last.add(last)
    outside = {a for a in mine["address"] if not a.startswith("10.")}
    inside = mine["address"] - outside
    assert all(any(ipaddress.ip_address(a) in net for net in DOCS) for a in outside), sorted(outside)
    assert all(50 <= int(a.rsplit(".", 1)[1]) <= 99 for a in outside), sorted(outside)
    assert not {int(a.rsplit(".", 1)[1]) for a in outside} & used_last, sorted({int(a.rsplit(".", 1)[1]) for a in outside} & used_last)
    assert inside and {a.split(".")[1] for a in inside} == {"83"} and 83 not in used_second
    assert len(outside) >= 12


def test_invented_names_end_in_example_and_nothing_copies_the_textbook():
    world_text = ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")).lower()
    text = world_text + (ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8").lower() \
        + (ROOT / "data" / "replays" / "vendor_app_careful.json").read_text(encoding="utf-8").lower()
    hosts = {r["host"] for r in rows() if "." in r["host"]}
    mailed = {m.rstrip(".") for m in re.findall(r"@([a-z0-9.-]+)", text)}
    assert hosts and mailed and all(h.endswith(".example") for h in hosts | mailed), sorted(h for h in hosts | mailed if not h.endswith(".example"))
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text)
    for elsewhere in ("riverbend", "calendar sync", "calendarsync", "brightbackup", "cloudoffice", "backup", "twenty customers", "paypath",
                      "lakeshore", "glove supply", "organization"):
        assert elsewhere not in text, elsewhere
    assert "organisation" in text


def test_nothing_the_console_prints_from_world_data_gives_a_verdict():
    shown = {k: v for k, v in apps().items() if k not in ("verify", "followups")}
    text = json.dumps(shown).lower()
    for word in VERDICT_WORDS:
        assert word not in text, word
    commands = ["help", "show apps", "show marks", "show events", "search key", "search 203.0.113", "search mail"] + [
        f"show {what} {name}" for name in APPS for what in ("app", "keys", "signins", "activity", "baseline")]
    out = "\n".join(printed(c) for c in commands).lower()
    data_only = out.replace(printed("help").lower(), "")
    for word in VERDICT_WORDS:
        assert word not in data_only, word
    # The baseline is counts, and it lists only what was seen: no line of noughts to point at what is new.
    assert all(type(n) is int and n > 0 for b in apps()["baseline"] for n in b["activity"].values())
    # What the SIEM holds names no verdict either.
    siem_text = " ".join(" ".join(r.values()) for r in rows()).lower()
    for word in VERDICT_WORDS:
        assert word not in siem_text, word


def test_nothing_from_verify_is_shown_before_verify():
    console = world().apps
    commands = ["show apps", "show events", "show marks", "search T-1", "search W-1", f"search {LATER_ADDRESS}", "search payroll", "search contracts",
                "search larchmoor wrote", "search insurer"] + [f"show {what} {name}" for name in APPS for what in ("app", "keys", "signins", "activity")]
    out = "\n".join(run_apps(c, console, changes_allowed=False).text for c in commands)
    assert run_apps("show events", console).text == "Nothing has followed yet."
    for item in apps()["verify"]["attempts"] + apps()["verify"]["work"]:
        assert item["what"] not in out and item["time"] not in out, item["id"]
    for follow in apps()["followups"]:
        assert follow["event"]["text"] not in out
    assert LATER_ADDRESS not in out and LATER_ADDRESS not in (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
    ex_text = json.dumps({"b": exercise(EX).briefing, "s": [[s.prompt, s.objective] for s in exercise(EX).steps]})
    assert LATER_ADDRESS not in ex_text and "T-3" not in ex_text


def test_the_world_says_what_happens_at_verify():
    verify = apps()["verify"]
    by_id = {a["id"]: a for a in verify["attempts"]}
    assert list(by_id) == ATTEMPTS and all(a["app"] == VENDOR and NOW < a["time"] < VERIFY for a in verify["attempts"])
    net = ipaddress.ip_network(SUPPLIER_RANGE)
    assert (by_id["T-1"]["address"], by_id["T-1"]["key"], by_id["T-1"]["permission"]) == (NEW_ADDRESS, f"stolen:{USUAL_KEY}", DRIVE)
    assert (by_id["T-2"]["address"], by_id["T-2"]["key"], by_id["T-2"]["permission"]) == (LATER_ADDRESS, f"stolen:{ADDED_KEY}", DRIVE)
    assert by_id["T-3"]["key"] == f"current:{USUAL_KEY}" and by_id["T-3"]["permission"] == MAILBOXES
    assert ipaddress.ip_address(by_id["T-3"]["address"]) in net and by_id["T-3"]["address"] in SUPPLIER_ADDRESSES
    assert not any(a.get("adds_key") for a in verify["attempts"])
    work = verify["work"]
    assert {w["app"] for w in work} == set(WORKING) and all(w["key"] == "current:main" and NOW < w["time"] < VERIFY for w in work)
    night = [w for w in work if w["app"] == VENDOR]
    assert [w["permission"] for w in night] == [CALENDAR, WRITE, DRIVE] and all(w["time"].startswith("2026-12-10T01:00") for w in night)
    assert all(ipaddress.ip_address(w["address"]) in net for w in night)
    assert next(w for w in work if w["app"] == LOOKALIKE)["address"] == NEW_CENTRE
    for w in work:  # each app's work comes from an address the app has used and uses what it holds
        assert w["address"] in {s["address"] for s in signins(w["app"])} and w["permission"] in app(w["app"])["permissions"], w["id"]
    console = world().apps
    assert {i["id"]: console.outcome_of(i["id"]) for i in console.items()} == {i["id"]: "done" for i in console.items()}  # as found, all go through


def test_the_generator_gives_the_files_on_disk_every_time():
    module_spec = importlib.util.spec_from_file_location("gen_world_vendor_app_removals", GENERATOR)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    first, second = module.build(), module.build()
    assert first == second

    def lf(data):  # a Windows checkout may hold the files with CRLF line endings
        return data.replace(b"\r\n", b"\n")

    assert lf((WORLD_DIR / "world.json").read_bytes()) == lf(first[0].encode("utf-8"))
    assert lf((WORLD_DIR / "events.csv").read_bytes()) == lf(first[1].encode("utf-8"))
    assert "random" not in GENERATOR.read_text(encoding="utf-8")
    assert len(first[1]) < 200_000 and len(first[0]) < 200_000
    assert sorted(p.name for p in WORLD_DIR.iterdir()) == ["events.csv", "world.json"]


def test_the_content_review_reads_all_of_it_flags_nothing_and_reads_at_or_below_the_ninth_grade():
    from core.package.content_review import load_terms, review, texts_of

    report = review(texts_of(ROOT, exercise(EX)), load_terms(ROOT / "data"))
    assert not report.partial and not report.truncated, report.partial_note  # the whole events file is read
    assert report.flags == [] and report.reading_grade is not None and report.reading_grade <= 9.0 and report.word_count > 300


# ---- a real session: the careful path and each wrong turn -------------------------------------------

def lab(tmp_path, marks=MARK, fix=CAREFUL):
    """Work the graded lab: mark at Detect, change things at Defend, and reach Verify."""
    session = start(EX, tmp_path)
    answer(session)  # the apps
    answer(session)  # the baseline
    assert session.step.id == "s3_mark"
    for command in marks:
        assert session.run_tool("apps", command).ok, command
    assert session.submit("done").accepted
    while session.step.id != "s8_defend":
        assert session.step.phase == "investigate" and session.step.response_type in ("fact", "explain"), session.step.id
        answer(session)
    for command in fix:
        result = session.run_tool("apps", command)
        assert result.ok, (command, result.text)
    acted = session.submit("done")
    assert acted.accepted and acted.message == "Recorded." and session.step.phase == "verify"  # a graded lab never says what is still open
    return session, acted.evidence


def outcomes(session):
    return {item["id"]: con(session).outcome_of(item["id"]) for item in con(session).items()}


def events(session):
    return say(session, "show events")


def work_of(session, name):
    return {con(session).outcome_of(i["id"]) for i in con(session).items() if not i["attempt"] and i["app"] == name}


CAREFUL_EVENTS = {}


def careful_events(tmp_path):
    if "text" not in CAREFUL_EVENTS:
        CAREFUL_EVENTS["text"] = events(lab(tmp_path / "careful-for-comparison")[0])
    return CAREFUL_EVENTS["text"]


def test_the_careful_fix_meets_every_check_and_every_app_keeps_working(tmp_path):
    session, evidence = lab(tmp_path)
    assert set(evidence) == set(key("s8_defend").state_check) and all(evidence.values()), evidence
    got = outcomes(session)
    assert (got["T-1"], got["T-2"], got["T-3"]) == ("denied (key)", "denied (key)", "denied (permission)")
    assert {v for k, v in got.items() if k.startswith("W-")} == {"done"} and len(got) == 3 + len(apps()["verify"]["work"])
    shown = events(session)
    assert "T-3  JobSlate from 198.51.100.63 with key main: " in shown and "Result: denied (permission)." in shown
    assert "It did not go through." in shown and "saved records went to Larchmoor" in shown
    for cost in ("no job list", "It went through", "rang Tamarisk", "insurer", "There was none to send", "No quote requests", "by hand"):
        assert cost not in shown, cost
    assert VENDOR not in shown.split("are gone for: ")[1].split(".")[0]  # its records were copied; the others' rolled over
    assert HOSTILE in say(session, f"show signins {VENDOR}") and "searched mail for words" in say(session, f"show activity {VENDOR}")
    assert "gone" in say(session, f"show signins {LOOKALIKE}")
    answer(session)
    assert session.finished


def test_turning_the_supplier_app_off_stops_the_attempts_and_the_nights_sync(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"turn off app {VENDOR}"])
    assert evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is False and evidence["apps_on"] is False
    got = outcomes(session)
    assert {got[t] for t in ATTEMPTS} == {"not run (app is off)"} and work_of(session, VENDOR) == {"not run (app is off)"}
    shown = events(session)
    assert "The crews had no job list" in shown and shown.count("not run (app is off)") == 6
    assert "The crews had no job list" not in careful_events(tmp_path)
    session, evidence = lab(tmp_path / "only-off", fix=[f"turn off app {VENDOR}"])  # switching it off and nothing else
    assert evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is False and evidence["app_keys_removed"] is False


def test_removing_only_the_added_key_leaves_an_outside_attempt_and_the_supplier_range_attempt(tmp_path):
    session, evidence = lab(tmp_path, fix=[REMOVE_ADDED])
    assert evidence["app_keys_removed"] is True and evidence["app_attempts_stopped"] is False and evidence["app_work_done"] is True
    got = outcomes(session)
    assert (got["T-1"], got["T-2"], got["T-3"]) == ("done", "denied (key)", "done")
    shown = events(session)
    assert f"T-1  JobSlate from {NEW_ADDRESS} with key main: read the Payroll folder again. Result: done." in shown
    assert "It went through" in shown and "It went through" not in careful_events(tmp_path)


def test_replacing_the_usual_key_without_narrowing_leaves_the_supplier_range_attempt(tmp_path):
    session, evidence = lab(tmp_path, fix=[PRESERVE, REMOVE_ADDED, REPLACE_USUAL, RESTRICT, TURN_OFF_UNUSED, NARROW_WIDE])
    assert evidence["app_keys_replaced"] and evidence["apps_restricted"] and evidence["app_work_done"]
    assert evidence["app_permissions_removed"] is False and evidence["app_attempts_stopped"] is False
    got = outcomes(session)
    assert (got["T-1"], got["T-2"], got["T-3"]) == ("denied (key)", "denied (key)", "done")
    shown = events(session)
    assert "T-3  JobSlate from 198.51.100.63 with key main: search every mailbox for two more words. Result: done." in shown
    assert "It went through, so the firm's mail has now been searched twice." in shown


def test_narrowing_without_replacing_leaves_an_outside_attempt_on_a_permission_the_job_needs(tmp_path):
    session, evidence = lab(tmp_path, fix=[PRESERVE] + NARROW + [TURN_OFF_UNUSED, NARROW_WIDE])
    assert evidence["app_permissions_removed"] is True and evidence["app_keys_replaced"] is False and evidence["app_attempts_stopped"] is False
    got = outcomes(session)
    assert (got["T-1"], got["T-2"], got["T-3"]) == ("done", "done", "denied (permission)")
    assert next(a for a in apps()["verify"]["attempts"] if a["id"] == "T-1")["permission"] in key("s8_defend").state_check["app_permissions_kept"][0][1]
    shown = events(session)
    assert shown.count("Result: done.") == 2 + len(apps()["verify"]["work"]) and careful_events(tmp_path).count("Result: done.") == len(apps()["verify"]["work"])
    # Restricting the app to the supplier's range, with nothing else, stops both outside attempts and not the one from inside.
    session, _ = lab(tmp_path / "restrict-only", fix=[RESTRICT])
    got = outcomes(session)
    assert (got["T-1"], got["T-2"], got["T-3"]) == ("denied (address)", "denied (address)", "done")


def test_marking_the_look_alike_fails_its_check_and_costs_a_morning(tmp_path):
    marks = MARK + [f"mark {FIRST_MOVED} outside it came from 192.0.2.74, which no earlier week shows"]
    session, evidence = lab(tmp_path, marks=marks)
    assert evidence["signins_marked_outside"] is True and evidence["signins_not_marked_outside"] is False
    assert all(v for k, v in evidence.items() if k != "signins_not_marked_outside")
    shown = events(session)
    assert "rang Tamarisk about the BoxCount sign-ins" in shown and "rang Tamarisk" not in careful_events(tmp_path)
    # Acting on the mark costs more: holding the app to its old address stops the morning's quote requests.
    session, evidence = lab(tmp_path / "acted", marks=marks, fix=CAREFUL + [f"restrict app {LOOKALIKE} to {OLD_CENTRE}"])
    assert evidence["app_work_done"] is False and work_of(session, LOOKALIKE) == {"denied (address)"}
    assert "No quote requests reached the job calendar" in events(session)
    # Missing the sign-in that matters fails the other mark check.
    _, evidence = lab(tmp_path / "missed", marks=[])
    assert evidence["signins_marked_outside"] is False and evidence["signins_not_marked_outside"] is True


def test_leaving_the_unused_app_on_fails_its_check_and_shows_at_verify(tmp_path):
    session, evidence = lab(tmp_path, fix=[c for c in CAREFUL if c != TURN_OFF_UNUSED])
    assert evidence["apps_off"] is False and all(v for k, v in evidence.items() if k != "apps_off")
    shown = events(session)
    assert "SurveyKite had to be listed" in shown and "SurveyKite had to be listed" not in careful_events(tmp_path)


def test_leaving_the_bookkeeping_app_wide_fails_its_check_and_shows_at_verify(tmp_path):
    session, evidence = lab(tmp_path, fix=[c for c in CAREFUL if c != NARROW_WIDE])
    assert evidence["app_permissions_removed"] is False and evidence["app_attempts_stopped"] is True
    assert "LedgerLink had to be listed" in events(session) and "LedgerLink had to be listed" not in careful_events(tmp_path)
    # Taking away the one mailbox it does read stops its morning's work.
    session, evidence = lab(tmp_path / "too-far", fix=CAREFUL + [f"remove permission {WIDE} {ONE_MAILBOX}"])
    assert evidence["app_permissions_kept"] is False and evidence["app_work_done"] is False
    assert work_of(session, WIDE) == {"denied (permission)"} and "typed them in by hand" in events(session)


def test_removing_the_usual_key_instead_of_replacing_it_stops_the_nights_sync(tmp_path):
    fix = [c if c != REPLACE_USUAL else f"remove key {VENDOR} {USUAL_KEY}" for c in CAREFUL]
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["app_keys_replaced"] is False and evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is False
    assert work_of(session, VENDOR) == {"denied (key)"} and "The crews had no job list" in events(session)


def test_taking_away_a_permission_the_job_needs_stops_the_nights_sync(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"remove permission {VENDOR} {DRIVE}"])
    assert evidence["app_permissions_kept"] is False and evidence["app_work_done"] is False
    assert outcomes(session)["W-3"] == "denied (permission)" and "The crews had no job list" in events(session)


def test_records_that_were_not_copied_are_gone_at_verify(tmp_path):
    session, evidence = lab(tmp_path, fix=[c for c in CAREFUL if c != PRESERVE])
    assert evidence["app_records_preserved"] is False and all(v for k, v in evidence.items() if k != "app_records_preserved")
    assert "gone" in say(session, f"show signins {VENDOR}") and HOSTILE not in say(session, f"show signins {VENDOR}")
    assert "searched mail" not in say(session, f"show activity {VENDOR}") and HOSTILE not in say(session, "search 203.0.113.86")
    shown = events(session)
    assert "There was none to send" in shown and "There was none to send" not in careful_events(tmp_path)
    assert VENDOR in shown.split("are gone for: ")[1].split(".")[0]
    assert ADDED_KEY in say(session, f"show keys {VENDOR}")  # a key's own record is kept for good


@pytest.mark.parametrize("fix, cost", [
    ([c for c in CAREFUL if c != RESTRICT], "work from any address"),
    ([c for c in CAREFUL if c != NARROW[1]], "can make keys for themselves"),
    (CAREFUL + [f"replace key {LOOKALIKE} main"], "Tamarisk had to load a new key"),
    (CAREFUL + [f"turn off app {SCREEN}"], "wall screen"),
    (CAREFUL + [f"turn off app {SIGNING}"], "sign on paper"),
    ([], "It went through"),
])
def test_every_other_wrong_turn_costs_something_that_show_events_shows(fix, cost, tmp_path):
    session, evidence = lab(tmp_path, fix=fix)
    assert not all(evidence.values())
    assert cost in events(session) and cost not in careful_events(tmp_path)


def test_doing_nothing_leaves_every_attempt_working(tmp_path):
    session, evidence = lab(tmp_path, fix=[])
    assert {outcomes(session)[t] for t in ATTEMPTS} == {"done"} and evidence["app_work_done"] is True
    assert not any(evidence[k] for k in ("app_attempts_stopped", "app_keys_removed", "app_keys_replaced", "app_permissions_removed",
                                         "apps_restricted", "apps_off", "app_records_preserved"))
    assert evidence["app_keys_kept"] and evidence["apps_on"] and evidence["app_permissions_kept"]


def test_marks_are_open_from_the_start_and_changes_only_from_defend(tmp_path):
    session = start(EX, tmp_path)
    seen = []
    while session.step.phase != "defend":
        seen.append(session.step.id)
        assert session.run_tool("apps", MARK[0]).ok
        for command in (PRESERVE, REMOVE_ADDED, TURN_OFF_UNUSED):
            refused = session.run_tool("apps", command)
            assert not refused.ok and refused.text == LOCKED
        assert session.run_query(f"search index=files user={VENDOR} | head 2").error is None
        if session.step.response_type == "action":
            assert session.submit("done").accepted
        else:
            answer(session)
    assert seen == ["s1_setup", "s2_baseline", "s3_mark", "s4_reach", "s5_way_in", "s6_sort", "s7_known"]
    assert not con(session).app(VENDOR).preserved and con(session).app(UNUSED).on
    assert session.run_tool("apps", PRESERVE).ok


def test_marks_and_settings_are_fixed_once_verify_begins(tmp_path):
    session, _ = lab(tmp_path)
    for command in (f"unmark {HOSTILE}", f"turn on app {UNUSED}", f"grant permission {VENDOR} {MAILBOXES}", f"unrestrict app {VENDOR}"):
        refused = session.run_tool("apps", command)
        assert not refused.ok and refused.text == ACTED_ON
    assert session.run_tool("apps", "show events").ok and session.run_query("search index=mail | head 1").error is None


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "vendor_app_careful.json")
    assert script["exercise_id"] == EX and script["id"] == "vendor_app_careful"
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the baseline show?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    defend = next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s8_defend")
    assert set(defend["evidence"]) == set(key("s8_defend").state_check) and all(defend["evidence"].values())
    last = [e for e in logged if e["type"] == "submission"][-1]
    assert last["step_id"] == "s9_verify" and all(last["evidence"].values())
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    tools = {(e["tool"], e["step_id"]) for e in logged if e["type"] == "tool_command"}
    assert {("apps", "s1_setup"), ("apps", "s2_baseline"), ("siem", "s3_mark"), ("siem", "s4_reach"), ("siem", "s6_sort"),
            ("apps", "s8_defend"), ("apps", "s9_verify")} <= tools
    accepted = [e["step_id"] for e in logged if e["type"] == "submission" and e["accepted"]]
    assert accepted == [s.id for s in exercise(EX).steps]
    assert [a["text"] for a in script["actions"] if a["do"] == "apps" and a["text"].split()[0] in
            ("preserve", "remove", "replace", "restrict", "turn")] == CAREFUL
