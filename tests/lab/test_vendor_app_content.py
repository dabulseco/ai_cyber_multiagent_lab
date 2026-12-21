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
NOW, VERIFY, OLDEST = "2026-12-14T14:00:00Z", "2026-12-15T14:00:00Z", "2026-12-07T14:00:00Z"
KEEPS_DAYS = 7
KEPT_FROM_AT_VERIFY = "2026-12-08T14:00:00Z"
DAY = "2026-12-08"  # the Tuesday
SIEM_FROM = "2026-11-23"

VENDOR, LOOKALIKE, UNUSED, WIDE, SCREEN, SIGNING = "JobSlate", "BoxCount", "SurveyKite", "LedgerLink", "VanBeacon", "SignOff"
APPS = [VENDOR, LOOKALIKE, WIDE, SCREEN, SIGNING, UNUSED]
WORKING = [VENDOR, LOOKALIKE, WIDE, SCREEN, SIGNING]
USUAL_KEY, ADDED_KEY = "main", "sync-2"
SUPPLIER_RANGE = "198.51.100.60/30"
SUPPLIER_ADDRESSES = {"198.51.100.62", "198.51.100.63"}
NEW_ADDRESS, LATER_ADDRESS, THIRD_ADDRESS = "203.0.113.86", "203.0.113.87", "203.0.113.89"
OLD_CENTRE, NEW_CENTRE = "192.0.2.54", "192.0.2.74"
HOSTILE, FIRST_MOVED = "S-212", "S-207"
CALENDAR, WRITE, DRIVE = "read the job calendar", "write the job calendar", "read the shared drive"
MAILBOXES, ONE_MAILBOX, SEND, ADD_KEYS = "read every mailbox", "read the accounts mailbox", "send mail as the company", "add keys to itself"
MAILBOX_COUNT, WORDS, PAYROLL_FILES = 9, ("password", "bank"), 14
ATTEMPTS = ["T-1", "T-2", "T-3", "T-4", "T-5", "T-6"]
FROM_INSIDE = ["T-2", "T-3", "T-5"]  # from the supplier's own range
MADE_KEY = "sync-3"  # the key T-3 makes if it runs

MARK = [f"mark {HOSTILE} outside 203.0.113.86 is in no earlier week, at 13:50 not 01:00, and it searched mail and added a key"]
FACT_STEPS = ["s1_setup", "s1_unused", "s2_baseline", "s4_words", "s4_mailboxes", "s4_folder"]
STEPS = ["s1_setup", "s1_unused", "s2_baseline", "s3_mark", "s4_words", "s4_mailboxes", "s4_folder", "s5_way_in", "s6_sort", "s7_known",
         "s8_defend", "s9_verify"]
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


GOOD = {
    "s1_setup": ["JobSlate, published by Larchmoor Scheduling Ltd", "jobslate (larchmoor)", "It is JOBSLATE. Larchmoor Scheduling publishes it.",
                 "Larchmoor's app, JobSlate, with five permissions"],
    "s1_unused": ["SurveyKite. Its purpose names 30 September 2025.", "surveykite, 30/09/2025", "SURVEYKITE 2025-09-30",
                  "SurveyKite: the survey closed on 30 Sept 2025", "SurveyKite, 30.09.2025", "surveykite - 30th of September, 2025"],
    "s2_baseline": ["S-212 and S-207", "s-207, s-212", "JobSlate: S-212 from 203.0.113.86. BoxCount: S-207 from 192.0.2.74.", "S212 and S207",
                    "The first from each new address were s-207 (08:35) and s-212 (13:50)."],
    "s4_words": ["password and bank", "'bank' and 'password'", "Bank, Password", "q=password and q=bank",
                 "It looked for the words password & bank in every mailbox."],
    "s4_mailboxes": ["9", "nine", "all 9 mailboxes", "Nine: the seven staff, accounts and quotes.", "18 searches over 9 mailboxes"],
    "s4_folder": ["Payroll, 14 files", "/shared/Payroll/ - fourteen", "14 files in the payroll folder", "PAYROLL (14)",
                  "It read fourteen files, all in Payroll, from 13:54:02."],
}
WRONG = {
    "s1_setup": ["SurveyKite holds the most, by Larchmoor.", "JobSlate, published by Tamarisk Software", "Larchmoor Scheduling Ltd",
                 "BoxCount from Tamarisk Software"],
    "s1_unused": ["JobSlate has no sign-in, ended 2025", "SurveyKite, approved on 2025-06-02", "SurveyKite, 30 September 2026",
                  "SurveyKite has none", "BoxCount, 30 September 2025"],
    "s2_baseline": ["S-212", "S-207", "S-204 and S-216", "S-2120 and S-2070", "JobSlate and BoxCount"],
    "s4_words": ["password", "bank", "invoice and password", "payroll and bank details"],
    "s4_mailboxes": ["searched 14 mailboxes", "18", "seven", "19 mailboxes", "every mailbox"],
    "s4_folder": ["read 9 payroll files", "Payroll", "JobSheets, 14 files", "Payroll, 18 files", "14"],
}

# A wrong value beside the right one: another app, or a count given to the wrong noun. The key refuses these by name.
MIXED = {
    "s1_setup": ["JobSlate or BoxCount, by Larchmoor", "LedgerLink and JobSlate; Larchmoor and Pennyroyal",
                 "JobSlate, published by Tamarisk Software, not Larchmoor", "SurveyKite, though JobSlate from Larchmoor is close",
                 "jobslate boxcount ledgerlink vanbeacon signoff surveykite larchmoor"],
    "s1_unused": ["JobSlate or SurveyKite, 30 September 2025", "SurveyKite and VanBeacon, 30/09/2025", "BoxCount, not SurveyKite: 30 Sept 2025",
                  "Sign Off and SurveyKite 2025-09-30", "LedgerLink; SurveyKite; 30 September 2025"],
    "s4_mailboxes": ["18 mailboxes, 9 words", "9 or 18", "14 mailboxes and 9 searches", "seven mailboxes, with 9 searches in each",
                     "eighteen or nine", "18, 9", "18 and 9", "18/9", "eighteen, nine"],
    "s4_folder": ["JobSheets and Payroll, 14 files", "9 payroll files and 14 job sheets", "Payroll: 18 files, in 14 mailboxes",
                  "the JobSheets folder, 14 files, not Payroll", "Payroll, nine files, 14 searches",
                  "Payroll, 18, 14", "payroll 9, 14", "Payroll: 14, 18", "payroll 14 and 9"],
}
# A careful answer in full sentences, with the context a good analyst gives, is still accepted.
LONG = {
    "s1_setup": ["JobSlate holds the most, with five permissions and two keys, and it is published by Larchmoor Scheduling Ltd, which "
                 "says it signs in from 198.51.100.60/30.",
                 "The app with the most permissions is JobSlate: it can read and write the job calendar, read the shared drive, read "
                 "every mailbox and add keys to itself, and its publisher is Larchmoor."],
    "s1_unused": ["SurveyKite has no sign-in on record: show apps gives a dash for its last sign-in, and its purpose names 30 September "
                  "2025, the day its survey closed.",
                  "The app is SurveyKite, which is still on with a working key although its survey closed on 30 September 2025 and it "
                  "has not signed in during the seven days the service keeps."],
    "s4_mailboxes": ["It looked in 9 mailboxes: the seven staff, accounts and quotes, and each of the two words was looked for in every "
                     "one, which makes the 18 searches.",
                     "Nine mailboxes, because search index=mailaudit user=JobSlate | stats count by uri gives nine lines of two searches "
                     "each, and 9 times 2 is the 18 the console counts."],
    "s4_folder": ["It read the Payroll folder, 14 files between 13:54:02 and 13:56:25, among them the payslips and staff-bank-details.xlsx.",
                  "Fourteen files, all in /shared/Payroll/, which is not where its nightly work reads: every other file it read is a job "
                  "sheet in /shared/JobSheets/ at about 01:00."],
}


def test_every_step_that_refuses_terms_is_tried_with_mixed_answers_and_with_long_correct_ones():
    keys = exercise(EX).answer_key
    assert {s for s in keys if keys[s].reject_terms} == set(MIXED) == set(LONG)
    assert all(len(MIXED[s]) >= 3 and len(LONG[s]) >= 2 and all(len(t.split()) >= 15 for t in LONG[s]) for s in MIXED)
    # Where the answer is one app, every other app the console lists is refused by name, and so is every other publisher.
    for step, answer in (("s1_setup", VENDOR), ("s1_unused", UNUSED)):
        assert {a.lower() for a in APPS} - {answer.lower()} <= set(keys[step].reject_terms), step
    assert {a["publisher"].split()[0].lower() for a in apps()["apps"] if a["name"] != VENDOR} <= set(keys["s1_setup"].reject_terms)
    # A count is refused beside the wrong noun, not on its own: the searches may be given beside the mailboxes.
    assert f"{MAILBOX_COUNT * len(WORDS)} mailboxes" in keys["s4_mailboxes"].reject_terms
    assert str(MAILBOX_COUNT * len(WORDS)) not in keys["s4_mailboxes"].reject_terms
    assert f"{MAILBOX_COUNT * len(WORDS)} files" in keys["s4_folder"].reject_terms and f"{MAILBOX_COUNT} files" in keys["s4_folder"].reject_terms
    for step in MIXED:
        assert not any(answer_matches(term, keys[step]) for term in keys[step].reject_terms), step


@pytest.mark.parametrize("step, text", [(step, text) for step in MIXED for text in MIXED[step]])
def test_a_wrong_value_beside_the_right_one_is_refused(step, text):
    k = key(step)
    assert all(any(term in text.lower() for term in group) for group in k.accept_terms), "the right answer is in it"
    assert not answer_matches(text, k)


@pytest.mark.parametrize("step, text", [(step, text) for step in LONG for text in LONG[step]])
def test_a_long_correct_answer_in_full_sentences_is_accepted(step, text):
    assert answer_matches(text, key(step))


def test_every_fact_step_has_its_good_and_wrong_answers_listed():
    facts = [s.id for s in exercise(EX).steps if s.response_type == "fact"]
    assert facts == FACT_STEPS == list(GOOD) == list(WRONG)
    assert all(len(GOOD[step]) >= 4 and len(WRONG[step]) >= 3 for step in facts)


@pytest.mark.parametrize("step, text", [(step, text) for step in GOOD for text in GOOD[step]])
def test_correct_answers_typed_naturally_are_accepted(step, text):
    assert answer_matches(text, key(step))


@pytest.mark.parametrize("step, text", [(step, text) for step in WRONG for text in WRONG[step]])
def test_a_wrong_or_half_answer_is_not_accepted(step, text):
    assert not answer_matches(text, key(step))


def test_a_fact_step_asks_for_one_thing_so_no_two_parts_can_be_swapped():
    """Matching cannot bind a number to its noun or a name to its role, so no step asks for two things of one kind."""
    for step in FACT_STEPS:
        groups = key(step).accept_terms
        numbers = [g for g in groups if any(t.isdigit() for t in g)]
        apps_named = [g for g in groups if any(t in (a.lower() for a in APPS) for t in g)]
        assert len(apps_named) <= 1, step  # one app at most: two apps could change places
        if step != "s1_unused":  # its three numbers are the parts of one date
            assert len(numbers) <= 1, step  # one count at most: two counts could change places
    # Each number or name an answer needs is one the console or the SIEM prints for that question.
    assert key("s1_setup").accept_terms == [["jobslate"], ["larchmoor"]]
    assert max(apps()["apps"], key=lambda a: len(a["permissions"]))["name"] == VENDOR and "Larchmoor" in app(VENDOR)["publisher"]
    assert sorted(len(a["permissions"]) for a in apps()["apps"])[-2] < len(app(VENDOR)["permissions"])  # no tie
    assert [a["name"] for a in apps()["apps"] if not signins(a["name"])] == [UNUSED] and "30 September 2025" in app(UNUSED)["purpose"]
    assert {t for g in key("s2_baseline").accept_terms for t in g} >= {HOSTILE.lower(), FIRST_MOVED.lower()}
    assert [g[0] for g in key("s4_words").accept_terms] == list(WORDS)
    assert key("s4_mailboxes").accept_terms == [[str(MAILBOX_COUNT), "nine"]]
    assert key("s4_folder").accept_terms == [["payroll"], [str(PAYROLL_FILES), "fourteen"]]


def test_the_first_sign_in_from_each_new_address_is_the_pair_the_baseline_step_asks_for():
    seen = {name: {a for w in baseline(name) for a in w["addresses"]} for name in WORKING}
    first = {}
    for s in sorted(signins(), key=lambda s: s["time"]):
        if s["address"] not in seen[s["app"]]:
            first.setdefault((s["app"], s["address"]), s["id"])
    assert first == {(VENDOR, NEW_ADDRESS): HOSTILE, (LOOKALIKE, NEW_CENTRE): FIRST_MOVED}


# ---- the world: six apps and one story --------------------------------------------------------------

def test_the_world_loads_with_six_apps_and_the_times_the_briefing_gives():
    data = apps()
    assert [a["name"] for a in data["apps"]] == APPS and all(a["state"] == "on" for a in data["apps"])
    assert data["now"] == NOW and data["keeps_days"] == KEEPS_DAYS and data["records_roll_over"] is True and data["verify"]["time"] == VERIFY
    assert min(s["time"] for s in data["signins"]) >= OLDEST and max(s["time"] for s in data["signins"]) < NOW  # nothing is dropped at load
    assert len(world().apps.signins) == len(data["signins"]) and len(world().apps.activity) == len(data["activity"])
    assert max(r["timestamp"] for r in rows()) < NOW and min(r["timestamp"] for r in rows()) >= SIEM_FROM
    ids = [s["id"] for s in sorted(data["signins"], key=lambda s: s["time"])]
    assert ids == [f"S-{n}" for n in range(201, 201 + len(ids))]  # an id says when, not which app
    briefing = exercise(EX).briefing
    assert "14:00 on Monday 14 December" in briefing and "seven days" in briefing and "23 November" in briefing
    assert datetime(2026, 12, 14).strftime("%A") == "Monday" and datetime(2026, 12, 8).strftime("%A") == "Tuesday"
    verify = next(s for s in exercise(EX).steps if s.id == "s9_verify").prompt
    assert "14:00 on Tuesday 15 December" in verify and datetime(2026, 12, 15).strftime("%A") == "Tuesday"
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
    assert [(s["time"][11:16], s["key"]) for s in mine] == [("01:00", USUAL_KEY), ("13:50", USUAL_KEY)] + [("01:00", USUAL_KEY)] * 6
    assert [s["time"][:10] for s in mine if s["id"] != HOSTILE] == [f"2026-12-{n:02d}" for n in range(8, 15)]  # one sync a night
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
    assert audit.total == 18 == MAILBOX_COUNT * len(WORDS) and {r["timestamp"][:10] for r in audit.rows} == {DAY}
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


NUMBER_WORDS = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
                "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20}
ADDRESS_OR_RANGE = r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d\d)?"
CLOCK = r"(?<!\d)\d\d:\d\d(?::\d\d)?(?!\d)"
MONTHS = "January|February|March|April|May|June|July|August|September|October|November|December"


def _console_text():
    return "\n".join(printed(c) for c in ["show apps", "show marks"] + [f"show {what} {name}" for name in APPS
                                                                        for what in ("app", "keys", "signins", "activity", "baseline")])


def _verify_text(fix=()):
    after = world().apps
    for command in fix:
        assert run_apps(command, after).ok, command
    after.reveal_followups()
    return run_apps("show events", after).text + "\n" + run_apps("show apps", after).text


def _counts():
    """Every count a text may state, worked out here from the world: the number, and what it counts."""
    data, staff = apps(), spec()["accounts"]
    vendor = app(VENDOR)
    used = {a["permission"] for s in signins(VENDOR) if s["id"] != HOSTILE for a in activity(s["id"])}
    did = activity(HOSTILE)
    return {
        len(data["apps"]): "apps", len(staff): "staff", data["keeps_days"]: "days kept", len(baseline(VENDOR)): "earlier weeks",
        len(vendor["permissions"]): "permissions of the supplier's app", len(vendor["keys"]): "its keys", len(used): "permissions its job uses",
        len(vendor["permissions"]) - len(used): "permissions its job does not use", len(WORDS): "words", did[0]["count"]: "searches",
        len(staff) + 2: "mailboxes", did[2]["count"]: "files", len(data["verify"]["attempts"]): "attempts", len(data["verify"]["work"]): "pieces of work",
        len([a for a in data["verify"]["attempts"] if a["id"] in FROM_INSIDE]): "attempts from the supplier's range",
        len(WORKING): "working apps", len(WORKING) - 1: "the other working apps", len(did): "lines of activity after the sign-in", 1: "one",
    }


def _dates():
    """Every day a text may name, written out, and every year."""
    notice = next(r for r in rows() if r["index"] == "mail" and NEW_CENTRE in r["uri"])["timestamp"]
    moments = [NOW, VERIFY, f"{DAY}T00:00:00Z", f"{SIEM_FROM}T00:00:00Z", OLDEST, notice, app(VENDOR)["approved_on"], app(UNUSED)["approved_on"]]
    days = {datetime.strptime(m[:10], "%Y-%m-%d") for m in moments}
    closed = re.search(rf"\b(\d{{1,2}} (?:{MONTHS})) (\d{{4}})\b", app(UNUSED)["purpose"])
    return {f"{d.day} {d:%B}" for d in days} | {closed.group(1)}, {d.year for d in days} | {int(closed.group(2))}


def _unexplained_numbers(text, allowed_text, counts, where):
    """The numbers in a text that are not an address, a time, an id, a date the world gives, or a count worked out from the world."""
    named_days, years = _dates()
    rest = text
    for pattern in (ADDRESS_OR_RANGE, CLOCK, r"\d{4}-\d\d-\d\d", r"\bS-\d{3}\b", r"\b[TW]-\d\b"):
        for found in re.findall(pattern, rest):
            assert found in allowed_text, (where, found)
        rest = re.sub(pattern, " ", rest)
    rest = re.sub(r"sync-\d", " ", rest)
    for day in re.findall(rf"\b\d{{1,2}} (?:{MONTHS})\b", rest):
        assert day in named_days, (where, day)
        rest = rest.replace(day, " ")
    left = [n for n in re.findall(r"(?<![\w.-])\d+(?![\w-])", rest) if int(n) not in counts and int(n) not in years]
    left += [w for w in re.findall(r"[a-z]+", rest.lower()) if w in NUMBER_WORDS and NUMBER_WORDS[w] not in counts]
    return left


def test_each_number_time_and_address_in_what_students_and_graders_read_comes_from_the_world():
    console_text = _console_text()
    siem_text = "\n".join(",".join(r.values()) for r in rows())
    before, after = console_text + "\n" + siem_text, console_text + "\n" + siem_text + "\n" + _verify_text(CAREFUL)
    counts = _counts()
    assert len(counts) >= 10
    ex = exercise(EX)
    raw = json.loads((ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8"))
    texts = [("briefing", ex.briefing, before)]
    for step in ex.steps:
        texts.append((f"{step.id} prompt", f"{step.prompt} {step.objective}", after if step.phase == "verify" else before))
        texts.append((f"{step.id} answer", key(step.id).expected_answer, after if step.phase in ("defend", "verify") else before))
    for criterion in raw["rubric"]["criteria"]:
        texts += [(f"{criterion['id']} level {lv['score']}", f"{criterion['description']} {lv['descriptor']}", after) for lv in criterion["levels"]]
    for where, text, allowed in texts:
        assert _unexplained_numbers(text, allowed, counts, where) == [], where
    # A text that states a count states the right one beside its noun.
    reach = " ".join(key(s).expected_answer for s in ("s4_words", "s4_mailboxes", "s4_folder"))
    assert f"{MAILBOX_COUNT * len(WORDS)} searches" in reach and f"{PAYROLL_FILES} files" in reach and f"{MAILBOX_COUNT} mailboxes" in reach
    lines = printed(f"show activity {VENDOR} {DAY}").splitlines()
    assert any(HOSTILE in ln and f" {MAILBOX_COUNT * len(WORDS)} " in ln and "searched mail for words" in ln for ln in lines)
    assert any(HOSTILE in ln and f" {PAYROLL_FILES} " in ln and "read files" in ln for ln in lines)
    held = {name: (len(app(name)["permissions"]), len(app(name)["keys"])) for name in APPS}
    assert held == {VENDOR: (5, 2), LOOKALIKE: (2, 1), WIDE: (2, 1), SCREEN: (1, 1), SIGNING: (2, 1), UNUSED: (2, 1)}
    assert "five permissions" in key("s1_setup").expected_answer and "five permissions" not in ex.briefing
    # Each sign-in an answer names beside an app belongs to that app.
    by_id = {s["id"]: s for s in signins()}
    named = 0
    for step in ex.steps:
        for name, sid in re.findall(r"\b(JobSlate|BoxCount|LedgerLink|VanBeacon|SignOff): (?:sign-in )?(S-\d{3})\b", key(step.id).expected_answer):
            assert by_id[sid]["app"] == name, (step.id, name, sid)
            named += 1
    assert named >= 2


def test_each_number_and_time_in_a_follow_up_is_worked_out_from_the_world():
    data = apps()
    hostile = next(s for s in signins() if s["id"] == HOSTILE)["time"]
    sync = next(w for w in data["verify"]["work"] if w["id"] == "W-1")["time"]
    named_days, years = _dates()
    counts = {len(FROM_INSIDE): "attempts from inside"}
    for follow in data["followups"]:
        text, time = follow["event"]["text"], follow["event"]["time"]
        assert NOW < time <= "2026-12-15T14:05:00Z", text
        assert all(c in (time[11:16], hostile[11:16], sync[11:16]) for c in re.findall(CLOCK, text)), text
        rest = re.sub(CLOCK, " ", text)
        for day in re.findall(rf"\b\d{{1,2}} (?:{MONTHS})\b", rest):
            assert day in named_days, text
            rest = rest.replace(day, " ")
        assert [n for n in re.findall(r"(?<![\w-])\d+", rest) if int(n) not in years] == [], text
        assert [w for w in re.findall(r"[a-z]+", rest.lower()) if w in NUMBER_WORDS and NUMBER_WORDS[w] not in counts] == [], text
        assert not re.search(ADDRESS_OR_RANGE, text), text
    assert 15 <= len(data["followups"]) <= 20


VERDICTS_IN_A_PROMPT = ("intruder", "attacker", "stolen", "thief", "theft", "hostile", "malicious", "harm", "broken into", "break-in", "copied",
                        "breach", "hacker", "victim", "attack", "criminal", "fraud", "took", "taken")


def test_no_prompt_states_a_verdict_or_hands_over_a_rubric_point():
    ex = exercise(EX)
    shown = {s.id: f"{s.prompt} {s.objective}".lower() for s in ex.steps}
    shown["briefing"] = ex.briefing.lower()
    for where, text in shown.items():
        for word in VERDICTS_IN_A_PROMPT:
            assert word not in text, (where, word)
    early = " ".join(text for where, text in shown.items() if where != "s9_verify")
    # What the rubric gives marks for finding is not in any prompt before Verify.
    for point in ("added", "second key", "new key", "never used", "not used", "unused", "password", "bank", "payroll", "every mailbox", "nine", "fourteen",
                  "notice", "data centre", "supplier's range", "publisher's range", "survey", "accounts mailbox", "attempt", "its own range"):
        assert point not in early, point
    assert "attempt" not in shown["s9_verify"]  # the events show what was tried; the prompt does not name it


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
    commands = ["show apps", "show events", "show marks", "search T-1", "search W-1", f"search {LATER_ADDRESS}", f"search {THIRD_ADDRESS}",
                f"search {MADE_KEY}", "search payroll", "search contracts",
                "search larchmoor wrote", "search insurer"] + [f"show {what} {name}" for name in APPS for what in ("app", "keys", "signins", "activity")]
    out = "\n".join(run_apps(c, console, changes_allowed=False).text for c in commands)
    assert run_apps("show events", console).text == "Nothing has followed yet."
    for item in apps()["verify"]["attempts"] + apps()["verify"]["work"]:
        assert item["what"] not in out and item["time"] not in out, item["id"]
    for follow in apps()["followups"]:
        assert follow["event"]["text"] not in out
    siem_text = (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
    ex_text = json.dumps({"b": exercise(EX).briefing, "s": [[s.prompt, s.objective] for s in exercise(EX).steps]})
    for hidden in (LATER_ADDRESS, THIRD_ADDRESS, MADE_KEY):
        assert hidden not in out and hidden not in siem_text and hidden not in ex_text, hidden
    assert not re.search(r"\bT-\d", ex_text)


def test_the_world_says_what_happens_at_verify():
    verify = apps()["verify"]
    by_id = {a["id"]: a for a in verify["attempts"]}
    assert list(by_id) == ATTEMPTS and all(a["app"] == VENDOR and NOW < a["time"] < VERIFY for a in verify["attempts"])
    assert [a["time"] for a in verify["attempts"]] == sorted(a["time"] for a in verify["attempts"])
    net = ipaddress.ip_network(SUPPLIER_RANGE)
    shape = {tid: (ipaddress.ip_address(a["address"]) in net, a["key"], a["permission"], a.get("adds_key")) for tid, a in by_id.items()}
    assert shape == {
        "T-1": (False, f"stolen:{USUAL_KEY}", DRIVE, None),         # replacing main stops it, and so does the range
        "T-2": (True, f"stolen:{ADDED_KEY}", DRIVE, None),          # only removing sync-2 stops it
        "T-3": (True, f"current:{USUAL_KEY}", ADD_KEYS, MADE_KEY),  # only taking away 'add keys to itself' stops it
        "T-4": (False, f"stolen:{MADE_KEY}", DRIVE, None),          # if T-3 ran, only the range stops it
        "T-5": (True, f"current:{USUAL_KEY}", MAILBOXES, None),     # only taking away 'read every mailbox' stops it
        "T-6": (False, f"current:{USUAL_KEY}", DRIVE, None),        # only the range stops it
    }
    assert [tid for tid, a in by_id.items() if ipaddress.ip_address(a["address"]) in net] == FROM_INSIDE
    assert all(by_id[t]["address"] in SUPPLIER_ADDRESSES for t in FROM_INSIDE)
    assert (by_id["T-1"]["address"], by_id["T-4"]["address"], by_id["T-6"]["address"]) == (NEW_ADDRESS, LATER_ADDRESS, THIRD_ADDRESS)
    assert MADE_KEY not in [k["name"] for k in app(VENDOR)["keys"]]
    job = key("s8_defend").state_check["app_permissions_kept"][0]
    assert job[0] == VENDOR and all(by_id[t]["permission"] in job[1] for t in ("T-1", "T-2", "T-4", "T-6"))  # no narrowing may stop these
    work = verify["work"]
    assert {w["app"] for w in work} == set(WORKING) and all(w["key"] == "current:main" and NOW < w["time"] < VERIFY for w in work)
    night = [w for w in work if w["app"] == VENDOR]
    assert [w["permission"] for w in night] == [CALENDAR, WRITE, DRIVE] and all(w["time"].startswith("2026-12-15T01:00") for w in night)
    assert all(ipaddress.ip_address(w["address"]) in net for w in night)
    assert next(w for w in work if w["app"] == LOOKALIKE)["address"] == NEW_CENTRE
    for w in work:  # each app's work comes from an address the app has used and uses what it holds
        assert w["address"] in {s["address"] for s in signins(w["app"])} and w["permission"] in app(w["app"])["permissions"], w["id"]
    console = world().apps
    assert {i["id"]: console.outcome_of(i["id"]) for i in console.items()} == {i["id"]: "done" for i in console.items()}  # as found, all go through


def test_the_console_keeps_a_week_and_the_tuesday_sign_in_rolls_off_ten_minutes_before_verify():
    console = world().apps
    assert console.keeps_days == KEEPS_DAYS and console.kept_from() == KEPT_FROM_AT_VERIFY
    hostile = next(s for s in signins() if s["id"] == HOSTILE)
    assert OLDEST < hostile["time"] < KEPT_FROM_AT_VERIFY
    gap = datetime.strptime(KEPT_FROM_AT_VERIFY, "%Y-%m-%dT%H:%M:%SZ") - datetime.strptime(hostile["time"], "%Y-%m-%dT%H:%M:%SZ")
    assert timedelta(0) < gap < timedelta(minutes=15)
    assert max(a["time"] for a in activity(HOSTILE)) < KEPT_FROM_AT_VERIFY
    assert f"kept for {KEEPS_DAYS} days" in printed("show apps")
    # The console holds a week of each working app, so a day rolling off leaves most of it.
    for name in WORKING:
        assert len({s["time"][:10] for s in signins(name)}) >= 5, name  # an app that rests at the weekend shows five days of the seven
        assert len({s["time"][:10] for s in signins(name) if s["time"] >= KEPT_FROM_AT_VERIFY}) >= 4, name
    console.reveal_followups()
    for name in WORKING:
        assert "SIGN-IN" in run_apps(f"show signins {name}", console).text, name  # nobody's list reads as empty
    assert HOSTILE not in run_apps(f"show signins {VENDOR}", console).text
    briefing = exercise(EX).briefing
    assert "more than seven days old" in briefing and "clears" not in briefing and "cleared" not in " ".join(s.prompt for s in exercise(EX).steps)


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
    while session.step.id != "s3_mark":
        assert session.step.phase in ("setup", "detect") and session.step.response_type == "fact", session.step.id
        answer(session)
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


COSTS = ("no job list", "wall screen", "by hand", "No quote requests", "sign on paper", "rang Tamarisk", "rang Larchmoor", "rang a publisher",
         "had to be rung", "At least one went through", "insurer", "had to be listed", "There was none to send", "It added the key")
STOPPED = {"T-1": "denied (key)", "T-2": "denied (key)", "T-3": "denied (permission)", "T-4": "denied (key)", "T-5": "denied (permission)",
           "T-6": "denied (address)"}


def attempts(session):
    got = outcomes(session)
    return {t: got[t] for t in ATTEMPTS}


def test_the_careful_fix_meets_every_check_and_every_app_keeps_working(tmp_path):
    session, evidence = lab(tmp_path)
    assert set(evidence) == set(key("s8_defend").state_check) and all(evidence.values()), evidence
    got = outcomes(session)
    assert attempts(session) == STOPPED
    assert {v for k, v in got.items() if k.startswith("W-")} == {"done"} and len(got) == len(ATTEMPTS) + len(apps()["verify"]["work"])
    shown = events(session)
    assert "T-5  JobSlate from 198.51.100.63 with key main: " in shown and "Result: denied (permission)." in shown
    assert f"T-6  JobSlate from {THIRD_ADDRESS} with key main: " in shown and "Result: denied (address)." in shown
    assert "None of them went through." in shown and "saved records went to Larchmoor" in shown
    for cost in COSTS:
        assert cost not in shown, cost
    # Every line is an attempt that was stopped, a piece of work that was done, the day that rolled off, or one of two letters.
    lines = shown.splitlines()
    assert len(lines) == len(ATTEMPTS) + len(apps()["verify"]["work"]) + 3
    assert sum("Result: denied" in ln for ln in lines) == len(ATTEMPTS) and sum("Result: done." in ln for ln in lines) == len(apps()["verify"]["work"])
    rolled = next(ln for ln in lines if "The service keeps" in ln)
    assert f"keeps sign-ins and activity for {KEEPS_DAYS} days" in rolled and f"the oldest it lists is {KEPT_FROM_AT_VERIFY}." in rolled
    # Ordinary retention, with no blame: the four working apps are in one list, and the app whose records were copied in the other.
    assert rolled.split("no longer listed for: ")[1].split(".")[0] == ", ".join(
        a["name"] for a in apps()["apps"] if a["name"] in (LOOKALIKE, WIDE, SCREEN, SIGNING))
    assert rolled.endswith(f"Older ones are still listed, because a copy was preserved, for: {VENDOR}.")
    for blame in ("rolled over", "are gone", "o copy", "had been kept"):
        assert blame not in shown, blame
    assert HOSTILE in say(session, f"show signins {VENDOR}") and "searched mail for words" in say(session, f"show activity {VENDOR}")
    for name in (LOOKALIKE, WIDE, SCREEN, SIGNING):  # a week was held, so each still shows most of it
        assert "SIGN-IN" in say(session, f"show signins {name}") and "gone" not in say(session, f"show signins {name}"), name
    assert f"As of {VERIFY}" in say(session, "show apps")
    answer(session)
    assert session.finished


JOBSLATE_FIXES = {
    "remove sync-2": (REMOVE_ADDED, "app_keys_removed", {"T-2": "done"}, None),
    "replace main": (REPLACE_USUAL, "app_keys_replaced", {"T-1": "denied (address)"}, "JobSlate's key main had to be listed as not changed"),
    "remove read every mailbox": (NARROW[0], "app_permissions_removed", {"T-5": "done"}, "At least one went through"),
    "remove add keys to itself": (NARROW[1], "app_permissions_removed", {"T-3": "done", "T-4": "denied (address)"}, "It added the key sync-3"),
    "restrict to the supplier's range": (RESTRICT, "apps_restricted", {"T-6": "done"}, None),
}


@pytest.mark.parametrize("name", sorted(JOBSLATE_FIXES))
def test_the_careful_fix_less_any_one_of_the_five_supplier_app_fixes_costs_something_show_events_shows(name, tmp_path):
    left_out, check, changed, line = JOBSLATE_FIXES[name]
    assert left_out in CAREFUL
    session, evidence = lab(tmp_path, fix=[c for c in CAREFUL if c != left_out])
    assert evidence[check] is False, name
    assert attempts(session) == dict(STOPPED, **changed)
    shown = events(session)
    went_through = [ln for ln in shown.splitlines() if re.match(r"\S+  T-\d  ", ln) and "Result: done." in ln]
    assert went_through or line, name  # an attempt went through, or a line says what it cost
    assert len(went_through) == sum(v == "done" for v in changed.values())
    assert evidence["app_attempts_stopped"] is (not went_through)
    if line:
        assert line in shown and line not in careful_events(tmp_path)
    assert evidence["app_work_done"] is True and work_of(session, VENDOR) == {"done"}  # leaving a fix out never stops the work
    assert shown != careful_events(tmp_path)


def test_the_five_supplier_app_fixes_are_all_of_the_careful_fix_for_that_app():
    assert sorted(c for c in CAREFUL if VENDOR in c and not c.startswith("preserve")) == sorted(v[0] for v in JOBSLATE_FIXES.values())


def test_a_half_fix_with_the_range_and_the_permissions_but_neither_key_does_not_read_as_clean(tmp_path):
    """What the reviewer drove: everything but the two key changes. The added key still works from the supplier's range."""
    half = [PRESERVE] + NARROW + [RESTRICT, TURN_OFF_UNUSED, NARROW_WIDE]
    session, evidence = lab(tmp_path, fix=half)
    assert evidence["app_keys_removed"] is False and evidence["app_keys_replaced"] is False and evidence["app_attempts_stopped"] is False
    assert attempts(session) == dict(STOPPED, **{"T-1": "denied (address)", "T-2": "done"})
    shown = events(session)
    assert "with key sync-2: " in shown and shown.count("Result: done.") == 1 + len(apps()["verify"]["work"])
    assert "JobSlate's key main had to be listed as not changed" in shown and "At least one went through" in shown


def test_turning_the_supplier_app_off_stops_the_attempts_and_the_nights_sync(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"turn off app {VENDOR}"])
    assert evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is False and evidence["apps_on"] is False
    assert set(attempts(session).values()) == {"not run (app is off)"} and work_of(session, VENDOR) == {"not run (app is off)"}
    shown = events(session)
    assert "The crews had no job list" in shown and shown.count("not run (app is off)") == len(ATTEMPTS) + 3
    assert "The crews had no job list" not in careful_events(tmp_path)
    session, evidence = lab(tmp_path / "only-off", fix=[f"turn off app {VENDOR}"])  # switching it off and nothing else
    assert evidence["app_attempts_stopped"] is True and evidence["app_work_done"] is False and evidence["app_keys_removed"] is False


def test_removing_only_the_added_key_leaves_an_outside_attempt_and_the_supplier_range_attempts(tmp_path):
    session, evidence = lab(tmp_path, fix=[REMOVE_ADDED])
    assert evidence["app_keys_removed"] is True and evidence["app_attempts_stopped"] is False and evidence["app_work_done"] is True
    assert attempts(session) == {"T-1": "done", "T-2": "denied (key)", "T-3": "done", "T-4": "done", "T-5": "done", "T-6": "done"}
    shown = events(session)
    assert f"T-1  JobSlate from {NEW_ADDRESS} with key main: read the Payroll folder again. Result: done." in shown
    assert f"T-4  JobSlate from {LATER_ADDRESS} with key {MADE_KEY}: " in shown and "It added the key sync-3." in shown
    assert "At least one went through" in shown and "At least one went through" not in careful_events(tmp_path)
    assert MADE_KEY in say(session, f"show keys {VENDOR}")  # after Verify the console shows the key that was made


def test_replacing_the_usual_key_without_narrowing_leaves_the_supplier_range_attempts(tmp_path):
    session, evidence = lab(tmp_path, fix=[PRESERVE, REMOVE_ADDED, REPLACE_USUAL, RESTRICT, TURN_OFF_UNUSED, NARROW_WIDE])
    assert evidence["app_keys_replaced"] and evidence["apps_restricted"] and evidence["app_work_done"]
    assert evidence["app_permissions_removed"] is False and evidence["app_attempts_stopped"] is False
    assert attempts(session) == dict(STOPPED, **{"T-3": "done", "T-4": "denied (address)", "T-5": "done"})
    shown = events(session)
    assert "T-5  JobSlate from 198.51.100.63 with key main: search every mailbox for two more words. Result: done." in shown
    assert "At least one went through." in shown


def test_narrowing_without_replacing_leaves_an_outside_attempt_on_a_permission_the_job_needs(tmp_path):
    session, evidence = lab(tmp_path, fix=[PRESERVE] + NARROW + [TURN_OFF_UNUSED, NARROW_WIDE])
    assert evidence["app_permissions_removed"] is True and evidence["app_keys_replaced"] is False and evidence["app_attempts_stopped"] is False
    assert attempts(session) == dict(STOPPED, **{"T-1": "done", "T-2": "done", "T-6": "done"})
    assert next(a for a in apps()["verify"]["attempts"] if a["id"] == "T-1")["permission"] in key("s8_defend").state_check["app_permissions_kept"][0][1]
    shown = events(session)
    assert shown.count("Result: done.") == 3 + len(apps()["verify"]["work"]) and careful_events(tmp_path).count("Result: done.") == len(apps()["verify"]["work"])
    # Restricting the app to the supplier's range, with nothing else, stops the outside attempts and none from inside.
    session, _ = lab(tmp_path / "restrict-only", fix=[RESTRICT])
    assert attempts(session) == {"T-1": "denied (address)", "T-2": "done", "T-3": "done", "T-4": "denied (address)", "T-5": "done",
                                 "T-6": "denied (address)"}


def test_marking_the_look_alike_fails_its_check_and_costs_a_morning(tmp_path):
    marks = MARK + [f"mark {FIRST_MOVED} outside it came from 192.0.2.74, which no earlier week shows"]
    session, evidence = lab(tmp_path, marks=marks)
    assert evidence["signins_marked_outside"] is True and evidence["signins_not_marked_outside"] is False
    assert all(v for k, v in evidence.items() if k != "signins_not_marked_outside")
    shown = events(session)
    assert "rang Tamarisk about the BoxCount sign-ins" in shown and "rang Tamarisk" not in careful_events(tmp_path)
    assert "the notice it sent on 1 December" in shown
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
    listed = say(session, f"show signins {VENDOR}")
    assert HOSTILE not in listed and "S-204" not in listed and "2026-12-09T01:00" in listed  # a day went, and the rest of the week is there
    assert "searched mail" not in say(session, f"show activity {VENDOR}") and HOSTILE not in say(session, "search 203.0.113.86")
    shown = events(session)
    assert "There was none to send" in shown and "There was none to send" not in careful_events(tmp_path)
    assert VENDOR in shown.split("no longer listed for: ")[1].split(".")[0] and "still listed" not in shown
    assert ADDED_KEY in say(session, f"show keys {VENDOR}")  # a key's own record is kept for good
    assert HOSTILE in printed(f"show signins {VENDOR}")  # before Verify the same sign-in is there to be read


@pytest.mark.parametrize("fix, cost", [
    (CAREFUL + [f"replace key {LOOKALIKE} main"], "Tamarisk Software had to be rung"),
    (CAREFUL + [f"replace key {WIDE} main"], "Pennyroyal Books had to be rung"),
    (CAREFUL + [f"replace key {SCREEN} main"], "Wayfold Telematics had to be rung"),
    (CAREFUL + [f"replace key {SIGNING} main"], "Copperplate Signing Ltd had to be rung"),
])
def test_replacing_a_key_nobody_else_holds_fails_its_check_and_costs_an_afternoon(fix, cost, tmp_path):
    name = fix[-1].split()[2]
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["app_keys_kept"] is False and all(v for k, v in evidence.items() if k != "app_keys_kept")
    shown = events(session)
    assert cost in shown and "had to be rung" not in careful_events(tmp_path)
    assert shown.count("had to be rung") == 1 and name in next(ln for ln in shown.splitlines() if cost in ln)
    assert app(name)["publisher"] in cost
    assert attempts(session) == STOPPED and work_of(session, name) == {"done"}  # the app still works: the cost is the call


def test_marking_any_ordinary_sign_in_fails_the_mark_check_and_costs_a_call(tmp_path):
    """Every sign-in but the one at 13:50, marked outside, puts a line in the events: none is free."""
    cost = {VENDOR: "rang Larchmoor about the JobSlate sign-ins", LOOKALIKE: "rang Tamarisk about the BoxCount sign-ins",
            WIDE: "rang a publisher", SCREEN: "rang a publisher", SIGNING: "rang a publisher"}
    careful = careful_events(tmp_path)
    assert not any(text in careful for text in cost.values())
    others = key("s8_defend").state_check["signins_not_marked_outside"]
    assert sorted(others) == sorted(s["id"] for s in signins() if s["id"] != HOSTILE)
    for s in signins():
        if s["id"] == HOSTILE:
            continue
        console = world().apps
        for command in MARK + [f"mark {s['id']} outside it looked odd to me"] + CAREFUL:
            assert run_apps(command, console).ok, command
        assert console.check("signins_not_marked_outside", others) is False
        console.reveal_followups()
        shown = run_apps("show events", console).text
        assert cost[s["app"]] in shown, s["id"]
        assert sum(text in shown for text in set(cost.values())) == 1, s["id"]
    # The two the reviewer tried, through a session.
    for sid, text in (("S-216", cost[VENDOR]), ("S-205", cost[SCREEN])):
        session, evidence = lab(tmp_path / sid, marks=MARK + [f"mark {sid} outside it looked odd to me"])
        assert evidence["signins_not_marked_outside"] is False and all(v for k, v in evidence.items() if k != "signins_not_marked_outside")
        assert text in events(session)


@pytest.mark.parametrize("fix, cost", [
    ([c for c in CAREFUL if c != RESTRICT], "with key main: read the Quotes folder. Result: done."),
    ([c for c in CAREFUL if c != NARROW[1]], "It added the key sync-3."),
    (CAREFUL + [f"turn off app {SCREEN}"], "wall screen"),
    (CAREFUL + [f"turn off app {SIGNING}"], "sign on paper"),
    ([], "At least one went through"),
])
def test_every_other_wrong_turn_costs_something_that_show_events_shows(fix, cost, tmp_path):
    session, evidence = lab(tmp_path, fix=fix)
    assert not all(evidence.values())
    assert cost in events(session) and cost not in careful_events(tmp_path)


def test_doing_nothing_leaves_every_attempt_working(tmp_path):
    session, evidence = lab(tmp_path, fix=[])
    assert set(attempts(session).values()) == {"done"} and evidence["app_work_done"] is True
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
    assert seen == STEPS[:STEPS.index("s8_defend")] and [s.id for s in exercise(EX).steps] == STEPS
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
    assert {("apps", "s1_setup"), ("apps", "s2_baseline"), ("siem", "s3_mark"), ("siem", "s4_words"), ("siem", "s4_folder"), ("siem", "s6_sort"),
            ("apps", "s8_defend"), ("apps", "s9_verify")} <= tools
    accepted = [e["step_id"] for e in logged if e["type"] == "submission" and e["accepted"]]
    assert accepted == [s.id for s in exercise(EX).steps]
    assert [a["text"] for a in script["actions"] if a["do"] == "apps" and a["text"].split()[0] in
            ("preserve", "remove", "replace", "restrict", "turn")] == CAREFUL
