"""The shipped Chapter 19 lab: bank details change on several riders' accounts at a courier co-operative.

These pin the teaching points on the real files: the payments console and the co-operative's own records in the
SIEM agree, the fix the chapter teaches meets every check, and each wrong turn, driven through a real session,
costs something that `show events` shows.
"""
import csv
import importlib.util
import ipaddress
import json
import re
from datetime import datetime

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.payments import ACTED_ON, LOCKED, run_payments
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.tutor.agent import TutorAgent

EX, WORLD = "payout_changes_linked", "payout_changes_couriers"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
GENERATOR = ROOT / "scripts" / "gen_world_payout_changes_couriers.py"
REPLAY = ROOT / "data" / "replays" / "payout_changes_careful.json"
NOW, RUN = "2026-12-17T16:30:00Z", "2026-12-18T10:00:00Z"
DAY, NIGHT = "2026-12-17", "2026-12-16"  # the Thursday, and the Wednesday before it
SIEM_FROM = "2026-11-30"

SIX = ["R-1003", "R-1008", "R-1012", "R-1019", "R-1024", "R-1027"]  # changed in the portal from one address
EMAILED, MOVED = "R-1005", "R-1017"  # changed by the office on an emailed request; changed her own
SEVEN = sorted(SIX + [EMAILED])
ATTACKED = ["R-1012", "R-1024"]
EARLIER = ["R-1009", "R-1015", "R-1022"]  # moved bank in earlier months
NOT_TRIED = ["R-1001", "R-1010", "R-1021", "R-1030"]
TODAY = ["C-531", "C-532", "C-533", "C-534", "C-535", "C-536", "C-537", "C-538"]
EMAILED_CHANGE, MOVED_CHANGE = "C-534", "C-536"
SEVEN_CHANGES = [c for c in TODAY if c != MOVED_CHANGE]
SIX_CHANGES = [c for c in SEVEN_CHANGES if c != EMAILED_CHANGE]
SHARED, LATER = "203.0.113.207", "198.51.100.218"
SHARED_DEVICE, SHARED_AGENT = "Windows computer, Firefox 102", "Firefox/102.0"
ONLINE_BANK, LOOKALIKE = "Pellmoor Direct", "quill-mail.example"
CLERK, DESK = "t.skerry", "m.venn"
PHONE, EMAIL, NUMBER = "phone on file", "email on file", "number in the change"

VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "fraud", "honest", "genuine", "hostile",
                 "thief", "theft", "out of character", "unusual", "unfamiliar", "never used", "not seen before", "legitimate", "fake",
                 "look-alike", "lookalike", "taken over", "takeover", "victim", "criminal", "scam")


def pay_of(payee):
    """The pending payment of a rider: the ids run in step."""
    return f"P-{7030 + int(payee[2:]) - 1000}"


LINK = ["link " + " ".join(SEVEN_CHANGES)]
RESTORE_AND_LOCK = [c for p in SEVEN for c in (f"restore payee {p}", f"lock payee {p}")]
CONTACT = [f"contact payee {p} by {PHONE}" for p in SEVEN]
CONTACT_MOVED = f"contact payee {MOVED} by {PHONE}"
CAREFUL = RESTORE_AND_LOCK + CONTACT + [CONTACT_MOVED]
OTHERS = [f"R-{n}" for n in range(1001, 1031) if f"R-{n}" not in SEVEN]  # the 23 riders nobody else changed
SAMPLE = ["R-1004", "R-1016", "R-1028"]  # three riders with no change at all: contacting all three is contacting in bulk
FACT_STEPS = ["s1_run", "s3_count", "s4_window", "s5_shared", "s5b_count", "s7_tried", "s8_entered", "s8b_first"]
STEP_IDS = ["s1_run", "s2_controls", "s3_count", "s4_window", "s5_shared", "s5b_count", "s6_link", "s7_tried", "s8_entered", "s8b_first",
            "s9_how", "s9b_known", "s10_others", "s11_defend", "s12_verify", "s13_controls"]


def world():
    return World.load(WORLD_DIR)


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def pay():
    return spec()["payments"]


def payee(pid):
    return next(p for p in pay()["payees"] if p["id"] == pid)


def change(cid):
    return next(c for c in pay()["changes"] if c["id"] == cid)


def words(did):
    d = next(d for d in pay()["details"] if d["id"] == did)
    return f"{d['bank']} ending {d['last4']}"


def bank(did):
    return next(d for d in pay()["details"] if d["id"] == did)["bank"]


def login(pid):
    return payee(pid)["name"].lower().replace(" ", ".")


def rows():
    with (WORLD_DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def key(step):
    return exercise(EX).answer_key[step]


def query(text):
    result = run_query(text, world().events)
    assert result.error is None, (text, result.error)
    return result


def con(session):
    return session.world.payments


def say(session, command):
    return run_payments(command, con(session), changes_allowed=False).text


def printed(command):
    result = run_payments(command, world().payments, changes_allowed=False)
    assert result.ok, (command, result.text)
    return result.text


def clock(timestamp):
    return timestamp[11:16]


# ---- the exercise ------------------------------------------------------------------------------------

def test_the_exercise_loads_fits_its_world_and_is_on_the_cyber_track():
    ex = exercise(EX)
    assert ex.track == "cyber" and ex.tool == "payments" and ex.world == WORLD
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
    assert ex.title == "Payout Fraud: Bank Details Change on Several Accounts" and ex.mode == "graded"
    assert ex.tools == ["payments", "siem"] and ex.scenario_id == "bec_invoice_fraud"
    assert (ROOT / "data" / "incidents" / f"{ex.scenario_id}.json").is_file()
    assert ex.prerequisite == "payments_basics_practice" and ex.prerequisite_required is False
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
    check = key("s11_defend").state_check
    others = sorted(p["id"] for p in pay()["payees"] if p["id"] not in SEVEN)
    assert check == {
        "changes_grouped": SEVEN_CHANGES,
        "payments_safe": [pay_of(p) for p in SEVEN],
        "payments_paid": [pay_of(p) for p in others],
        "payees_restored": SEVEN,
        "payees_not_restored": sorted(EARLIER + [MOVED]),
        "payees_locked": SEVEN,
        "payees_not_locked": OTHERS,
        "payees_contacted": [[p, [PHONE, EMAIL] if p == EMAILED else [PHONE]] for p in SEVEN],
    }
    assert others == OTHERS and MOVED in OTHERS and len(OTHERS) == 23
    assert MOVED in others and len(others) == len(pay()["payees"]) - 7  # every rider's pay is judged, one way or the other
    assert key("s6_link").state_check == {"changes_grouped": SEVEN_CHANGES}
    assert [s.id for s in exercise(EX).steps if s.response_type == "action"] == ["s6_link", "s11_defend"]
    # A hold keeps the money safe and leaves the changed details on file, so the restore is recorded on its own.
    assert NUMBER not in json.dumps(check)
    # The key says why the channels differ: the six riders' mailboxes may be in the same hands as their passwords.
    said = key("s11_defend").expected_answer
    assert "mailbox" in said and EMAILED in said and "undo restore payee" in said
    assert [s.id for s in exercise(EX).steps] == STEP_IDS


def test_the_defend_step_does_not_name_the_fix():
    step = next(st for st in exercise(EX).steps if st.id == "s11_defend")
    for word in ("hold", "restore", "put back", "lock", "phone on file", "number in the change", "seven", "six", "pellmoor"):
        assert word not in f"{step.objective} {step.prompt}".lower(), word


def test_no_step_or_briefing_says_which_change_or_rider_it_is_or_gives_a_verdict():
    ex = exercise(EX)
    shown = (ex.briefing + " " + " ".join(f"{s.prompt} {s.objective}" for s in ex.steps)).lower()
    names = [payee(p)["name"].split()[1] for p in SEVEN + [MOVED]]
    for word in names + SEVEN + [MOVED] + TODAY + [SHARED, LATER, ONLINE_BANK, LOOKALIKE, "quillmail", "firefox", "14:03", "14:41", "22:41",
                                                   "ending 83", "skerry"]:
        assert word.lower() not in shown, word
    for word in ("fraudster", "attacker", "stolen", "taken over", "criminal", "look-alike", "lookalike", "fake", "burst", "reused",
                 "honest", "victim", "thief", "scam"):
        assert word not in shown, word
    assert "fraud" not in shown  # only the title says it


GOOD = {
    "s1_run": ["The next run is on Friday at 10:00.", "friday 18 december, 10am", "18/12/2026 at 10.00", "On 18 Dec at 10 am: Friday rider payments.",
               "2026-12-18T10:00:00Z", "Dec 18 at 10:00", "December 18, 10:00", "Friday at 10", "Friday 10 o'clock", "Fri 18th 10 a.m.",
               "18-12-2026 10:00", "friday morning at ten", "tomorrow at 10:00"],
    "s3_count": ["8", "Eight changes, C-531 to C-538.", "there were 8 on 17/12", "eight", "8 changes to bank details today",
                 "Eight, each for a different rider", "8 (C-531 to C-538)"],
    "s4_window": ["The first was at 14:03 and the last at 14:41.", "from 2:03pm to 2:41pm", "last 14.41, first 14.03",
                  "c-531 at 14:03:12 and c-538 at 14:41:27", "2.03 pm until 2.41 pm", "02:03pm, 02:41pm", "14h03 and 14h41",
                  "2026-12-17T14:03:12Z to 2026-12-17T14:41:27Z"],
    "s5_shared": ["203.0.113.207", "It was 203.0.113.207.", "the address 203.0.113.207, a Windows computer", "203.0.113.207 (six changes)",
                  "Address: 203.0.113.207", "src 203.0.113.207, not 10.57.1.22"],
    "s5b_count": ["6", "six", "203.0.113.207 made six of them.", "6 changes came from 203.0.113.207", "6 of the 8",
                  "Six: C-531, C-532, C-533, C-535, C-537 and C-538."],
    "s7_tried": ["26", "It tried twenty-six accounts.", "twenty six different riders", "26 accounts on 16/12, from 22:41", "twentysix",
                 "26 of the 30 riders' accounts", "26 different users", "26/30 accounts"],
    "s8_entered": ["6", "six", "It got into 6 accounts.", "six of the 26", "6 accounts: R-1003, R-1008, R-1012, R-1019, R-1024 and R-1027",
                   "Six riders' accounts, each after one or two wrong passwords", "6; December 16", "six - Dec 16", "6 on 12/16",
                   "6, on 16-12-2026", "six, on Wed"],
    "s8b_first": ["Wednesday 16 December at 22:46:55", "2026-12-16T22:46:55Z", "Dec 16, 10:46 pm", "16/12 at 22:46", "on Wed at 22.46",
                  "December 16 22:46", "16-12-2026 22:46:55", "the 16th, at 22h46", "last night at 22:46"],
}
WRONG = {
    "s1_run": ["Friday", "Thursday 17 December at 10:00", "Friday at 08:30", "On the 18th, at 16:30", "Friday 11 December at 10:00",
               "Friday at ten thirty", "2026-12-11T10:00:00Z", "Friday at 10:30", "tomorrow", "tomorrow at 16:30"],
    "s3_count": ["7", "six of them", "30 payments", "11 changes in all, C-488 to C-538", "eighteen", "eighty",
                 "the weight of evidence says seven", "11 changes, 8 riders"],
    "s4_window": ["14:03", "between 14:07 and 14:41", "14:03 to 14:33", "from 22:41 to 23:00", "2:03 am and 2:41 am", "02:03am to 02:41am"],
    "s5_shared": ["203.0.113.208", "10.57.1.22", "203.0.113.20", "the office desktop", "198.51.100.218", "six changes from one address"],
    "s5b_count": ["8", "seven", "2", "203.0.113.207 made sixteen", "sixty", "5 of the 8", "203.0.113.207 made 8"],
    "s7_tried": ["6", "20 accounts", "all 30 riders", "it tried 126 times", "20 accounts, the last at 23:02:26", "6 accounts on 2026-12-26", "63"],
    "s8_entered": ["26", "sixteen on Wednesday", "0 on Wednesday, 6 on Thursday", "12", "20 accounts", "8 accounts on Thursday 17 December"],
    "s8b_first": ["Wednesday", "Thursday 17 December at 14:01", "0 on Wednesday, 6 on Thursday", "Wednesday 16 December at 22:41:05",
                  "2026-12-17T14:02:14Z", "Wednesday at 10:46 am", "16/12", "sixteen on Wednesday"],
}


def test_every_fact_step_is_tried_with_six_good_and_five_wrong_answers():
    assert [s.id for s in exercise(EX).steps if s.response_type == "fact"] == FACT_STEPS == list(GOOD) == list(WRONG)
    assert all(len(set(GOOD[s])) >= 6 and len(set(WRONG[s])) >= 5 for s in FACT_STEPS)
    for step in FACT_STEPS:
        assert len(key(step).reject_terms) <= 40, step
    for stamp in ("23:02:26", "2026-12-26", "26/12", "26:15", "23.02.26", "26 December", "the 26th"):  # 26 inside a time or a date
        assert not answer_matches(stamp, key("s7_tried")), stamp


@pytest.mark.parametrize("step, text", [(step, text) for step in GOOD for text in GOOD[step]])
def test_correct_answers_typed_naturally_are_accepted(step, text):
    assert answer_matches(text, key(step))


@pytest.mark.parametrize("step, text", [(step, text) for step in WRONG for text in WRONG[step]])
def test_wrong_or_half_answers_are_not_accepted(step, text):
    assert not answer_matches(text, key(step))


# ---- what the screen gives away before Verify -----------------------------------------------------

def test_the_rules_in_force_are_stated_as_rules_and_never_as_what_is_missing():
    controls = pay()["controls"]
    assert len(controls) == 6
    for rule in controls:
        low = f" {rule.lower()} "
        for word in (" not ", " no ", "nothing", "never", " only", "without", "n't", " lacks", "missing", " any "):
            assert word not in low, (word, rule)
    shown = printed("show controls").lower()
    for verdict in ("asks for nothing more", "does not count", "does not say", "no payment waits"):
        assert verdict not in shown, verdict
    for part in ("password", "ten wrong passwords", "by email or by phone", "confirms", "notice", "on file when the run starts"):
        assert part in shown, part


# What each level-3 line of the rubric turns on. None of it may be handed over by a prompt.
LEVEL_3_TURNS_ON = ("password only", "password alone", "no contact detail", "which contact detail", "second sign-in",
                    "second step", "waiting time", "call back", "phone on file", "whatever is on file", "one device", "another bank",
                    "leave out", "leaves out", "left out", "wednesday", "night", "accounts were tried", "failed sign-in", "usual address",
                    "other sites", "elsewhere", "one person", "supplier", "restor", "lock", "hold", "number in the change", "attempt",
                    "paid late", "email alone", "mailbox")


def test_no_prompt_holds_a_phrase_that_a_level_three_line_of_the_rubric_turns_on():
    ex = exercise(EX)
    top = " ".join(c["levels"][3]["descriptor"].lower() for c in ex.rubric["criteria"])
    assert sum(1 for phrase in LEVEL_3_TURNS_ON if phrase in top or phrase in " ".join(
        key(s.id).expected_answer.lower() for s in ex.steps)) == len(LEVEL_3_TURNS_ON)  # each phrase is one the marking uses
    for step in ex.steps:
        shown = f"{step.prompt} {step.objective}".lower()
        for phrase in LEVEL_3_TURNS_ON:
            assert phrase not in shown, (step.id, phrase)
    assert not any(phrase in ex.briefing.lower() for phrase in LEVEL_3_TURNS_ON if phrase not in ("hold", "lock"))
    # Before Verify no prompt says that the group mixes two routes, that a change was left out, or who else was tried.
    early = " ".join(f"{s.prompt} {s.objective}".lower() for s in ex.steps if s.phase != "verify")
    for phrase in ("through the office", "left out", "leave out", "tried", "failed", "did not change in the portal", "not changed in the portal"):
        assert phrase not in early, phrase


def test_each_day_is_named_with_its_date_the_first_time_and_the_consoles_way_of_writing_time_is_explained():
    ex = exercise(EX)
    told = [ex.briefing] + [s.prompt for s in ex.steps]
    dates = {"thursday": "Thursday 17 December", "friday": "Friday 18 December", "wednesday": "Wednesday 16 December"}
    for day, dated in dates.items():
        first = next((text for text in told if day in text.lower()), None)
        if first is not None:
            assert first.lower().index(day) == first.index(dated), day
    assert "thursday" in ex.briefing.lower() and any("Friday 18 December" in s.prompt for s in ex.steps)
    assert "2026-12-17T16:30:00Z" in ex.briefing and "16:30 on Thursday 17 December" in ex.briefing
    # The office makes its contacts on Thursday evening, and the console stamps their answers with that time.
    defend = next(s for s in ex.steps if s.id == "s11_defend").prompt
    assert "this evening" in defend and pay()["run"]["contacts_time"] == "2026-12-17T18:00:00Z"


def test_a_caller_the_phone_log_matches_to_no_rider_has_an_ending_that_no_rider_has():
    endings = {payee(p["id"])["phone_on_file"].rsplit(" ", 1)[1]: p["id"] for p in pay()["payees"]}
    assert len(endings) == 30 and "83" not in endings
    calls = [r for r in rows() if r["index"] == "phone"]
    unmatched = [r for r in calls if "matches=no-rider" in r["uri"]]
    assert len(unmatched) >= 4
    for r in calls:
        ending, matches = re.fullmatch(r"/call\?(?:from|to)=mobile-ending-(\d\d)&matches=([A-Za-z0-9-]+)&note=.*", r["uri"]).groups()
        if matches == "no-rider":
            assert ending not in endings, r["uri"]
        else:
            assert matches == f"{endings[ending]}-phone-on-file", r["uri"]


# ---- the world: thirty riders and eight changes ------------------------------------------------------

def test_the_world_loads_with_the_riders_and_the_times_the_briefing_gives():
    data = pay()
    briefing = exercise(EX).briefing
    assert data["now"] == NOW and data["run"] == {"time": RUN, "name": "Friday rider payments", "contacts_time": "2026-12-17T18:00:00Z"}
    assert datetime(2026, 12, 17).strftime("%A") == "Thursday" and datetime(2026, 12, 18).strftime("%A") == "Friday"
    assert "16:30 on Thursday 17 December" in briefing and "30 November" in briefing
    assert len(data["payees"]) == 30 and "thirty" in briefing and "Lanternway Couriers" in briefing
    assert [p["id"] for p in data["payees"]] == [f"R-{n}" for n in range(1001, 1031)]
    pending = [p for p in data["payments"] if p["state"] == "pending"]
    assert [p["payee"] for p in pending] == [p["id"] for p in data["payees"]] and all(p["id"] == pay_of(p["payee"]) for p in pending)
    sent = [p for p in data["payments"] if p["state"] == "sent"]
    assert len(sent) == 30 and {p["sent"] for p in sent} == {"2026-12-11T10:00:00Z"}
    assert not any(p["locked"] for p in data["payees"])
    assert max(r["timestamp"] for r in rows()) < NOW and min(r["timestamp"] for r in rows()) >= SIEM_FROM
    assert {r["index"] for r in rows()} == {"portal", "mail", "phone", "office"}
    for index in ("portal", "mail", "phone", "office"):
        assert f"({index})" in briefing or f"index {index}" in briefing, index
    assert len(world().payments.payees) == 30 and len(world().events) == len(rows())


def test_eight_riders_bank_details_change_within_forty_minutes_on_the_thursday():
    today = [c for c in pay()["changes"] if c["time"].startswith(DAY)]
    assert [c["id"] for c in today] == TODAY and [c["time"] for c in today] == sorted(c["time"] for c in today)
    assert len({c["payee"] for c in today}) == 8 and {c["payee"] for c in today} == set(SEVEN + [MOVED])
    first, last = datetime.fromisoformat(today[0]["time"][:-1]), datetime.fromisoformat(today[-1]["time"][:-1])
    assert 30 * 60 < (last - first).total_seconds() < 40 * 60
    assert (clock(today[0]["time"]), clock(today[-1]["time"])) == ("14:03", "14:41")
    # An id says when a change was made, not what kind it is.
    assert [c["id"] for c in sorted(pay()["changes"], key=lambda c: c["time"])] == [c["id"] for c in pay()["changes"]]
    earlier = [c for c in pay()["changes"] if not c["time"].startswith(DAY)]
    assert [c["payee"] for c in earlier] == EARLIER and all(c["time"] < "2026-11-30" for c in earlier)


def test_six_share_one_device_one_outside_address_and_one_small_online_bank():
    six = [change(c) for c in SIX_CHANGES]
    assert sorted(c["payee"] for c in six) == SIX
    assert {c["address"] for c in six} == {SHARED} and {c["device"] for c in six} == {SHARED_DEVICE}
    assert {c["channel"] for c in six} == {"portal"} and {c["contact_given"] for c in six} == {""}
    assert {bank(c["to"]) for c in six} == {ONLINE_BANK} and len({c["to"] for c in six}) == 6
    assert all(c["by"] == f"{login(c['payee'])} (rider account)" for c in six)
    assert all(bank(c["from"]) != ONLINE_BANK and payee(c["payee"])["own"] == [c["from"]] and payee(c["payee"])["details"] == c["to"] for c in six)
    # Nobody else's change, and no rider's own sign-in, shares the address or the device.
    rest = [c for c in pay()["changes"] if c["id"] not in SIX_CHANGES]
    assert SHARED not in json.dumps(rest) and SHARED_DEVICE not in json.dumps(rest)
    assert ipaddress.ip_address(SHARED) in ipaddress.ip_network("203.0.113.0/24")


def test_the_emailed_request_shares_the_new_bank_and_not_the_device():
    c = change(EMAILED_CHANGE)
    assert c["payee"] == EMAILED and c["channel"] == "email request" and c["by"] == f"{CLERK} (office)"
    assert c["address"].startswith("10.57.") and c["device"].startswith("office desktop") and c["address"] != SHARED
    assert bank(c["to"]) == ONLINE_BANK and bank(c["from"]) != ONLINE_BANK
    assert c["contact_given"] == "a mobile ending 83" and "ending 83" not in json.dumps(pay()["payees"])
    assert payee(EMAILED)["own"] == [c["from"]] and payee(EMAILED)["email_on_file"] == f"{login(EMAILED)}@quillmail.example"
    assert [x["id"] for x in pay()["changes"] if x["contact_given"]] == [EMAILED_CHANGE]
    assert sorted(x["id"] for x in pay()["changes"] if bank(x["to"]) == ONLINE_BANK) == SEVEN_CHANGES
    # The online bank alone settles nothing: one rider has banked there all along, with no change.
    there = [p["id"] for p in pay()["payees"] if bank(p["own"][0]) == ONLINE_BANK]
    assert len(there) == 1 and there[0] not in SEVEN + [MOVED] + EARLIER


def test_one_change_is_the_riders_own_from_her_usual_phone_and_address():
    c = change(MOVED_CHANGE)
    mine = payee(MOVED)
    assert c["payee"] == MOVED and c["channel"] == "portal" and c["by"] == f"{login(MOVED)} (rider account)" and c["contact_given"] == ""
    assert c["address"] not in (SHARED, LATER) and not c["address"].startswith("10.") and c["device"] != SHARED_DEVICE
    assert ONLINE_BANK not in (bank(c["from"]), bank(c["to"])) and bank(c["from"]) != bank(c["to"])
    assert mine["own"] == [c["to"]] and mine["details"] == c["to"]  # the old account is closed: it is not hers any more
    signins = [r for r in rows() if r["index"] == "portal" and r["user"] == login(MOVED) and r["status"] == "success" and r["action"] == "signin"]
    assert len(signins) >= 8 and {r["src_ip"] for r in signins} == {c["address"]} and len({r["user_agent"] for r in signins}) == 1
    assert c["device"].split(",")[0].split()[0] in signins[0]["user_agent"]  # the console's words and the SIEM's string name one device
    assert len({r["timestamp"][:10] for r in signins}) >= 8 and min(r["timestamp"] for r in signins) < "2026-12-05"
    made = [r for r in rows() if r["index"] == "portal" and r["action"] == "update" and r["user"] == login(MOVED)]
    assert [(r["timestamp"], r["src_ip"]) for r in made] == [(c["time"], c["address"])]


def test_most_riders_are_untouched_and_three_moved_bank_in_earlier_months():
    changed = {c["payee"] for c in pay()["changes"]}
    assert len(pay()["payees"]) - len(changed) == 19 and changed == set(SEVEN + [MOVED] + EARLIER)
    for p in pay()["payees"]:
        if p["id"] not in SEVEN:
            assert p["own"] == [p["details"]], p["id"]
    for pid in EARLIER:
        c = next(c for c in pay()["changes"] if c["payee"] == pid)
        assert c["channel"] == "portal" and bank(c["to"]) != ONLINE_BANK and c["address"] != SHARED
    last = {p["payee"]: p["to"] for p in pay()["payments"] if p["state"] == "sent"}
    assert all(last[p["id"]] in p["own"] or p["id"] == MOVED for p in pay()["payees"])  # last Friday everyone was paid to their own
    assert all(last[p] == change(c)["from"] for p, c in [(change(c)["payee"], c) for c in TODAY])


def test_no_bank_account_number_or_phone_number_is_written_in_full_anywhere():
    for d in pay()["details"]:
        assert set(d) == {"id", "bank", "last4"} and re.fullmatch(r"\d{4}", d["last4"]) and not any(ch.isdigit() for ch in d["bank"])
    assert len({d["last4"] for d in pay()["details"]}) == len(pay()["details"])  # four digits name one account on the page
    text = "\n".join(p.read_text(encoding="utf-8") for p in (WORLD_DIR / "world.json", WORLD_DIR / "events.csv", REPLAY,
                                                               ROOT / "data" / "exercises" / f"{EX}.json", GENERATOR))
    assert not re.findall(r"(?<![\d.:T-])\d{5,}(?![\d.])", text)
    for word in ("iban", "sort code", "sort-code", "routing", "card number", "swift code", "account number is"):
        assert word not in text.lower().replace("no account number, and no phone number, is written", ""), word
    phones = [p["phone_on_file"] for p in pay()["payees"]]
    assert all(re.fullmatch(r"the mobile on file ending \d\d", p) for p in phones) and len(set(phones)) == 30
    assert all(re.fullmatch(r"/call\?(from|to)=mobile-ending-\d\d&matches=[A-Za-z0-9-]+&note=[^&]+", r["uri"]) for r in rows() if r["index"] == "phone")
    real = ("barclays", "lloyds", "hsbc", "natwest", "santander", "monzo", "starling", "revolut", "nationwide", "chase", "wells fargo",
            "citibank", "halifax", "tsb", "metro bank", "first direct", "co-operative bank", "paypal")
    assert not [b for b in real if b in json.dumps(pay()["details"]).lower()]


# ---- the SIEM ----------------------------------------------------------------------------------------

def night():
    return [r for r in rows() if r["index"] == "portal" and r["src_ip"] == SHARED and r["timestamp"].startswith(NIGHT)]


def test_the_night_before_one_address_fails_to_sign_in_across_many_accounts_and_gets_into_the_six():
    burst = night()
    assert burst and all("22:41:05" <= r["timestamp"][11:] < "23:30:00" for r in burst) and burst[0]["timestamp"] == f"{NIGHT}T22:41:05Z"
    assert {r["user_agent"] for r in burst} == {next(r["user_agent"] for r in burst)} and SHARED_AGENT in burst[0]["user_agent"]
    assert {r["action"] for r in burst} == {"signin"} and {r["status"] for r in burst} == {"failure", "success"}
    tried = {r["user"] for r in burst}
    entered = {r["user"] for r in burst if r["status"] == "success"}
    assert len(tried) == 26 and entered == {login(p) for p in SIX}
    assert tried == {login(p["id"]) for p in pay()["payees"] if p["id"] not in NOT_TRIED}
    assert login(EMAILED) in tried - entered and login(MOVED) in tried - entered  # tried, and not let in
    failures = [r for r in burst if r["status"] == "failure"]
    assert len(failures) > 2 * len(entered) and all(1 <= len([r for r in failures if r["user"] == u]) <= 3 for u in tried)
    for user in entered:  # a wrong password or two, then the right one
        mine = [r["status"] for r in burst if r["user"] == user]
        assert mine[-1] == "success" and set(mine[:-1]) == {"failure"}
    # Nothing but that night and Thursday afternoon comes from the address, and no rider ever used its device.
    all_shared = [r for r in rows() if r["src_ip"] == SHARED]
    assert {r["timestamp"][:10] for r in all_shared} == {NIGHT, DAY} and {r["index"] for r in all_shared} == {"portal"}
    assert {r["src_ip"] for r in rows() if SHARED_AGENT in r["user_agent"]} == {SHARED}
    assert LATER not in (WORLD_DIR / "events.csv").read_text(encoding="utf-8")


def test_the_six_changes_are_in_the_portals_own_record_from_the_same_address():
    updates = [r for r in rows() if r["index"] == "portal" and r["action"] == "update"]
    assert len(updates) == 7 and sorted(r["timestamp"] for r in updates) == [change(c)["time"] for c in TODAY if c != EMAILED_CHANGE]
    for cid in SIX_CHANGES:
        c = change(cid)
        made = next(r for r in updates if r["timestamp"] == c["time"])
        assert (made["src_ip"], made["user"], made["uri"]) == (SHARED, login(c["payee"]), "/account/bank-details")
        before = [r for r in rows() if r["index"] == "portal" and r["user"] == made["user"] and r["src_ip"] == SHARED and r["action"] == "signin"
                  and r["timestamp"].startswith(DAY)]
        assert len(before) == 1 and before[0]["status"] == "success" and before[0]["timestamp"] < c["time"]
    # Each of the six riders' own sign-ins, before and since, are from one address of their own.
    for pid in SIX:
        own = {r["src_ip"] for r in rows() if r["index"] == "portal" and r["user"] == login(pid)} - {SHARED}
        assert len(own) == 1 and own != {SHARED}, pid


def test_riders_do_mistype_their_own_passwords_from_their_own_addresses():
    failures = [r for r in rows() if r["index"] == "portal" and r["status"] == "failure" and r["src_ip"] != SHARED]
    assert 3 <= len(failures) <= 40
    for r in failures:
        after = [x for x in rows() if x["user"] == r["user"] and x["src_ip"] == r["src_ip"] and x["status"] == "success"
                 and r["timestamp"] < x["timestamp"] and x["timestamp"][:10] == r["timestamp"][:10]]
        assert after, r


def test_the_emailed_request_came_from_a_different_domain_and_was_confirmed_on_the_number_it_gave():
    mails = [r for r in rows() if r["index"] == "mail" and r["action"] == "receive" and login(EMAILED) in r["uri"]]
    asked = [r for r in mails if "bank-details" in r["uri"]]
    assert len(asked) == 1 and asked[0]["timestamp"] == f"{DAY}T11:48:22Z" and asked[0]["user"] == "payments-desk"
    assert f"from={login(EMAILED)}@{LOOKALIKE}&" in asked[0]["uri"] and "mobile-ending-83" in asked[0]["uri"]
    usual = [r for r in mails if r != asked[0]]
    assert len(usual) >= 2 and all(f"from={payee(EMAILED)['email_on_file']}&" in r["uri"] for r in usual)
    assert asked[0]["src_ip"] not in {r["src_ip"] for r in usual} and len({r["src_ip"] for r in usual}) == 1
    assert [r for r in rows() if LOOKALIKE in r["uri"]] == asked
    calls = [r for r in rows() if r["index"] == "phone" and "ending-83" in r["uri"]]
    assert len(calls) == 1 and calls[0]["action"] == "outbound" and calls[0]["user"] == CLERK and "matches=no-rider" in calls[0]["uri"]
    assert asked[0]["timestamp"] < calls[0]["timestamp"] < change(EMAILED_CHANGE)["time"]
    made = [r for r in rows() if r["index"] == "office" and r["action"] == "update"]
    assert len(made) == 1 and made[0]["timestamp"] == change(EMAILED_CHANGE)["time"] and made[0]["user"] == CLERK
    assert made[0]["src_ip"] == change(EMAILED_CHANGE)["address"] and EMAILED in made[0]["uri"] and "call-to-mobile-ending-83" in made[0]["uri"]
    assert payee(EMAILED)["phone_on_file"] != "the mobile on file ending 83"


def test_the_rider_who_moved_bank_rang_the_office_first_from_the_phone_on_file():
    calls = [r for r in rows() if r["index"] == "phone" and f"matches={MOVED}-phone-on-file" in r["uri"] and r["timestamp"].startswith(DAY)]
    assert len(calls) == 1
    call = calls[0]
    ending = payee(MOVED)["phone_on_file"].rsplit(" ", 1)[1]
    assert call["action"] == "inbound" and call["user"] == DESK and f"from=mobile-ending-{ending}&" in call["uri"] and "moving-bank" in call["uri"]
    assert call["timestamp"] == f"{DAY}T14:10:33Z" < change(MOVED_CHANGE)["time"]
    # None of the other seven rang, and the phone log holds ordinary calls too.
    for pid in SEVEN:
        assert not [r for r in rows() if r["index"] == "phone" and f"matches={pid}-" in r["uri"] and r["timestamp"].startswith(DAY)], pid
    assert len([r for r in rows() if r["index"] == "phone"]) >= 20
    assert len([r for r in rows() if r["index"] == "phone" and "matches=no-rider" in r["uri"]]) >= 4


def test_the_notice_of_each_change_went_to_the_email_address_on_file():
    notices = [r for r in rows() if r["index"] == "mail" and r["action"] == "send"]
    assert len(notices) == 8
    for cid in TODAY:
        c = change(cid)
        assert [r for r in notices if c["time"] < r["timestamp"] < c["time"][:17] + "59Z" and f"to={payee(c['payee'])['email_on_file']}&" in r["uri"]], cid


def test_the_searches_the_model_answers_rely_on_return_what_they_say():
    assert query(f"search index=portal src_ip={SHARED} | stats dc(user)").rows == [{"dc(user)": 26}]
    by_status = {r["status"]: r["count"] for r in query(f"search index=portal src_ip={SHARED} action=signin | stats count by status").rows}
    failures = len([r for r in night() if r["status"] == "failure"])
    assert by_status == {"failure": failures, "success": 12}
    entered = query(f"search index=portal src_ip={SHARED} status=success action=signin | stats count by user")
    assert {r["user"] for r in entered.rows} == {login(p) for p in SIX} and all(r["count"] == 2 for r in entered.rows)
    first = query(f"search index=portal src_ip={SHARED} status=success | sort timestamp | head 1").rows[0]
    assert first["timestamp"].startswith(NIGHT)
    assert query(f"search index=portal src_ip={SHARED} action=update").total == 6
    assert query("search index=portal action=update | stats count by src_ip").total == 2
    hers = query(f"search index=portal user={login(MOVED)} | stats count by src_ip,status").rows
    assert {r["src_ip"] for r in hers} == {change(MOVED_CHANGE)["address"], SHARED}  # her own address, and the other's wrong tries
    assert [(r["status"], r["count"]) for r in hers if r["src_ip"] == SHARED] == [("failure", 2)]
    assert query(f"search index=mail {login(EMAILED)} action=receive").total >= 3
    assert query(f"search index=mail {LOOKALIKE}").total == 1
    assert query("search index=phone ending-83").total == 1 and query(f"search index=phone {MOVED}").total >= 1
    assert query(f"search index=office {EMAILED}").total == 1
    assert query(f"search index=portal src_ip={SHARED} status=failure | stats dc(user)").rows == [{"dc(user)": 26}]
    assert query(f"search {LATER}").total == 0


def test_each_number_time_and_id_a_prompt_or_model_answer_states_is_what_a_console_prints():
    data = pay()
    commands = ["show payees", "show changes", f"show changes {DAY}", "show payments", "show payments pending", "show run", "show controls"]
    commands += [f"show change {c['id']}" for c in data["changes"]] + [f"show payee {p['id']}" for p in data["payees"]]
    console_text = "\n".join(printed(c) for c in commands)
    siem_text = "\n".join(",".join(r.values()) for r in rows())
    after = world().payments
    for command in CAREFUL:
        assert run_payments(command, after).ok, command
    after.reveal_followups()
    verify_text = run_payments("show events", after).text
    before = console_text + "\n" + siem_text
    stated = 0
    for step in exercise(EX).steps:
        text = key(step.id).expected_answer
        seen = before + ("\n" + verify_text if step.phase in ("defend", "verify") else "")
        for pattern in (r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", r"(?<!\d)\d\d:\d\d(?::\d\d)?(?!\d)", r"\b[RCP]-\d{3,4}\b",
                        r"ending \d{2,4}\b", r"\b[a-z]+\.[a-z]+@[a-z-]+\.example"):
            for found in re.findall(pattern, text):
                assert found in seen, (step.id, found)
                stated += 1
        for item in re.findall(r"\bA-\d\b", text):
            assert step.phase in ("defend", "verify") and item in verify_text, (step.id, item)
    assert stated >= 60
    # The counts the answers and the rubric lean on, each worked out here from the two files.
    today = [c for c in data["changes"] if c["time"].startswith(DAY)]
    burst = night()
    tried, entered = {r["user"] for r in burst}, {r["user"] for r in burst if r["status"] == "success"}
    failures = len([r for r in burst if r["status"] == "failure"])
    last = max(r["timestamp"] for r in burst)
    assert (len(today), len(tried), len(entered), len(tried - entered)) == (8, 26, 6, 20)
    assert "8 changes" in key("s3_count").expected_answer and "Count: 8" in printed(f"show changes {DAY}") or len(printed(f"show changes {DAY}").splitlines()) == 9
    assert "14:03:12" in key("s4_window").expected_answer and "14:41:27" in key("s4_window").expected_answer
    assert f"{SHARED} made 6" in key("s5b_count").expected_answer and console_text.count(f"Address:  {SHARED}") == 6
    assert "26 different accounts" in key("s7_tried").expected_answer
    assert f"{failures} failed sign-ins" in key("s7_tried").expected_answer and f"{clock(last)}" in key("s7_tried").expected_answer
    assert "into 6 of the 26" in key("s8_entered").expected_answer
    assert "other 20" in key("s10_others").expected_answer
    assert f"{len(data['payees'])} payments" in key("s1_run").expected_answer and len(printed("show run").splitlines()) == 2 + len(data["payees"])
    assert "30 payments" in verify_text.replace("\n", " ") or verify_text.count("Friday rider payments: P-") == 30
    rubric = json.dumps(exercise(EX).rubric)
    for cid in TODAY:
        assert cid in rubric or cid in key("s6_link").expected_answer
    for number, noun in ((26, "accounts"), (6, "accounts"), (20, "riders")):
        assert re.search(rf"\b{number}\b[^.]*{noun}", rubric), (number, noun)
    # What the rubric and the answers say of the attempts on Friday is what the world holds.
    attempts = data["verify"]["attempts"]
    assert [a["payee"] for a in attempts] == ATTACKED and all(clock(a["time"]) in ("08:30", "08:31") for a in attempts)
    assert "08:30" in key("s12_verify").expected_answer and all(a in key("s12_verify").expected_answer for a in ATTACKED)
    for pid in SEVEN + [MOVED]:  # every rider the answers name by id is named with the right name
        name = payee(pid)["name"]
        for step in exercise(EX).steps:
            for mention in re.findall(rf"{pid} \(([^)]+)\)", key(step.id).expected_answer):
                assert mention == name, (step.id, pid, mention)


# ---- names, addresses and wording --------------------------------------------------------------------

ADDRESS_RE = r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])"
DOCS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _values(folder):
    """Every name a world holds that a student types or reads: addresses, accounts, hosts, domains and bank names."""
    data = json.loads((folder / "world.json").read_text(encoding="utf-8"))
    events = []
    events_file = folder / str(data.get("events_file", ""))
    if events_file.is_file():
        with events_file.open(newline="", encoding="utf-8") as f:
            events = list(csv.DictReader(f))
    text = json.dumps(data) + " ".join(" ".join(str(v) for v in r.values()) for r in events)
    section = data.get("payments") if isinstance(data.get("payments"), dict) else {}
    domains = set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example", text.lower()))
    return {
        "address": set(re.findall(ADDRESS_RE, text)),
        "account": ({r.get("user", "") for r in events} | set(data.get("accounts", {}))) - {"-", ""},
        "host": {r.get("host", "") for r in events} - {"-", ""},
        "domain": {".".join(d.split(".")[-2:]) for d in domains},
        "bank": {d["bank"].lower() for d in section.get("details", []) if isinstance(d, dict) and isinstance(d.get("bank"), str)},
    }, text.lower()


def test_nothing_is_shared_with_any_other_world():
    mine, _ = _values(WORLD_DIR)
    assert all(mine[kind] for kind in mine)
    others = [p.parent for p in sorted((ROOT / "data" / "worlds").glob("*/world.json")) if p.parent.name != WORLD]
    assert len(others) >= 40
    surnames = {p["name"].split()[1].lower() for p in pay()["payees"]} | {"farrant", "skerry", "venn"}
    assert len(surnames) == 33
    names = surnames | {"lanternway", "quillmail", "quill-mail", "postwren"} | {b.split()[0] for b in mine["bank"]}
    used_last, used_second = set(), set()
    for folder in others:
        theirs, text = _values(folder)
        for kind in mine:
            assert not mine[kind] & theirs[kind], (folder.name, kind, sorted(mine[kind] & theirs[kind])[:5])
        for name in sorted(names):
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
    assert all(200 <= int(a.rsplit(".", 1)[1]) <= 219 for a in outside), sorted(outside)
    assert not {int(a.rsplit(".", 1)[1]) for a in outside} & used_last, sorted({int(a.rsplit(".", 1)[1]) for a in outside} & used_last)
    assert inside and {a.split(".")[1] for a in inside} == {"57"} and 57 not in used_second
    assert len(outside) >= 34  # thirty riders, each with an address of their own, and a few more
    assert len({c["address"] for c in pay()["changes"]} | {r["src_ip"] for r in rows() if r["index"] == "portal"}) == 32


def test_invented_names_end_in_example_and_nothing_copies_the_textbook():
    world_text = ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")).lower()
    text = world_text + (ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8").lower() + REPLAY.read_text(encoding="utf-8").lower()
    hosts = {r["host"] for r in rows() if "." in r["host"]}
    mailed = {m.rstrip(".") for m in re.findall(r"@([a-z0-9.-]+)", text)}
    assert hosts and mailed and all(h.endswith(".example") for h in hosts | mailed), sorted(h for h in hosts | mailed if not h.endswith(".example"))
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text)
    for elsewhere in ("riverbend", "paypath", "dana.kim", "dana kim", "lakeshore", "benefits office", "glove supply", "billing clerk", "organization"):
        assert elsewhere not in text, elsewhere
    assert "organisation" in text


def test_nothing_a_console_prints_from_world_data_gives_a_verdict():
    shown = {k: v for k, v in pay().items() if k not in ("verify", "followups")}
    text = json.dumps(shown).lower()
    for word in VERDICT_WORDS:
        assert word not in text, word
    commands = ["help", "show payees", "show changes", "show payments", "show run", "show controls", "show groups", "show events", "search pellmoor",
                "search 203.0.113", "search email", "search firefox"] + [f"show change {c}" for c in TODAY] + [f"show payee {p}" for p in SEVEN + [MOVED]]
    out = "\n".join(printed(c) for c in commands).lower()
    data_only = out.replace(printed("help").lower(), "")
    for word in VERDICT_WORDS:
        assert word not in data_only, word
    siem_text = " ".join(" ".join(r.values()) for r in rows()).lower()
    for word in VERDICT_WORDS:
        assert word not in siem_text, word
    # Which bank details are a rider's own is nowhere on the page.
    assert "closed" not in data_only and "really" not in data_only and "d-1" not in data_only


def test_nothing_from_verify_is_shown_before_verify():
    console = world().payments
    attempts = pay()["verify"]["attempts"]
    assert len(attempts) == 2 and all(a["address"] == LATER and a["device"] == SHARED_DEVICE and bank(a["to"]) == ONLINE_BANK for a in attempts)
    assert all(f"{DAY}T16:30" < a["time"] < RUN and a["time"].startswith("2026-12-18T08:3") for a in attempts)
    assert len({a["to"] for a in attempts} | {c["to"] for c in pay()["changes"]}) == 2 + len(pay()["changes"])  # two accounts not seen before
    commands = ["show payees", "show changes", "show payments", "show run", "show events", "search A-1", "search A-2", f"search {LATER}",
                "search friday", "search 08:30", "search froze", "search rang"] + [f"show payee {p}" for p in ATTACKED]
    commands += [f"search {next(d for d in pay()['details'] if d['id'] == a['to'])['last4']}" for a in attempts]
    out = "\n".join(run_payments(c, console, changes_allowed=False).text for c in commands)
    assert run_payments("show events", console).text == "Nothing has followed yet."
    for a in attempts:
        assert a["time"] not in out and words(a["to"]) not in out, a["id"]
    for follow in pay()["followups"]:
        assert follow["event"]["text"] not in out
    assert LATER not in out
    ex_text = json.dumps({"b": exercise(EX).briefing, "s": [[s.prompt, s.objective] for s in exercise(EX).steps]})
    assert LATER not in ex_text and "A-1" not in ex_text and "08:30" not in ex_text


def test_the_generator_gives_the_files_on_disk_every_time():
    module_spec = importlib.util.spec_from_file_location("gen_world_payout_changes_couriers", GENERATOR)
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

def lab(tmp_path, links=LINK, fix=CAREFUL):
    """Work the graded lab: link at Detect, change things at Defend, and reach Verify."""
    session = start(EX, tmp_path)
    while session.step.id != "s6_link":
        assert session.step.phase in ("setup", "detect") and session.step.response_type == "fact" or session.step.id == "s2_controls", session.step.id
        answer(session)
    for command in links:
        assert session.run_tool("payments", command).ok, command
    assert session.submit("done").accepted
    while session.step.id != "s11_defend":
        assert session.step.response_type in ("fact", "explain"), session.step.id
        answer(session)
    for command in fix:
        result = session.run_tool("payments", command)
        assert result.ok, (command, result.text)
    acted = session.submit("done")
    assert acted.accepted and acted.message == "Recorded." and session.step.phase == "verify"  # a graded lab never says what is still open
    return session, acted.evidence


def events(session):
    return say(session, "show events")


def sent_line(session, pid):
    """The run's line for a rider's payment."""
    return next(ln for ln in events(session).splitlines() if f"Friday rider payments: {pay_of(pid)}," in ln)


CAREFUL_EVENTS = {}


def careful_events(tmp_path):
    if "text" not in CAREFUL_EVENTS:
        CAREFUL_EVENTS["text"] = events(lab(tmp_path / "careful-for-comparison")[0])
    return CAREFUL_EVENTS["text"]


NOT_HEARD, LOCKED_OUT, ASKED_FOR_NOTHING, ASKED_TWICE, BY_MAILBOX = (
    "had not heard", "A locked rider cannot update", "had no change to their bank details this week", "was asked about her change twice",
    "could not tell who read")
COSTS = ("could not promise", "waits until Monday", "rang the office at 12:10", "She closed that account", "no weekend shifts",
         "could still be changed", "still on file", "At 10:25 a new email", NOT_HEARD, "froze nothing",
         "held and not sent", "Result: made", "confirmed the change", LOCKED_OUT, ASKED_FOR_NOTHING, ASKED_TWICE, BY_MAILBOX)


def test_the_careful_fix_meets_every_check_and_every_rider_is_paid_to_their_own_account(tmp_path):
    session, evidence = lab(tmp_path)
    assert set(evidence) == set(key("s11_defend").state_check) and all(evidence.values()), evidence
    shown = events(session)
    for attempt in pay()["verify"]["attempts"]:
        who = payee(attempt["payee"])
        assert (f"{attempt['id']}  A change to the bank details of {who['id']} ({who['name']}) was asked for from {LATER} on {SHARED_DEVICE}, "
                f"to {words(attempt['to'])}. Result: refused: payee is locked.") in shown
    for p in pay()["payees"]:
        assert sent_line(session, p["id"]).endswith(f"for {p['id']} ({p['name']}), was sent to {words(p['own'][0])}."), p["id"]
    assert shown.count("Friday rider payments: P-") == 30 and ONLINE_BANK not in sent_line(session, EMAILED)
    for pid in SEVEN:
        c = next(c for c in SEVEN_CHANGES if change(c)["payee"] == pid)
        assert f"Contact with {pid} ({payee(pid)['name']}) by the phone on file: the payee answered and said they did not ask for change {c}." in shown
    assert f"by the phone on file: the payee answered and said they asked for change {MOVED_CHANGE}." in shown
    assert "the bank froze those accounts the same morning" in shown and "every rider had been paid, each into an account of their own" in shown
    for cost in COSTS:
        assert cost not in shown, cost
    for step in ("s12_verify", "s13_controls"):
        assert session.step.id == step
        result = answer(session)
        assert all(result.evidence.values()) and set(result.evidence) == set(key("s11_defend").state_check)
    assert session.finished


def test_holding_the_seven_and_locking_them_keeps_the_money_safe_and_shows_who_waits(tmp_path):
    fix = [f"hold payment {pay_of(p)}" for p in SEVEN] + [f"lock payee {p}" for p in SEVEN] + CONTACT
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["payees_restored"] is False and all(v for k, v in evidence.items() if k != "payees_restored"), evidence
    for pid in SEVEN:  # the money is safe, and Thursday's new details are still what the next run would pay
        assert f"Bank details now: {words(change(next(c for c in SEVEN_CHANGES if change(c)['payee'] == pid))['to'])}" in say(session, f"show payee {pid}")
    shown = events(session)
    assert shown.count("was held and not sent") == 7 and f"{EMAILED} was not paid in this run." in shown
    assert "waits until Monday" in shown and "still on file" in shown and "Result: refused: payee is locked." in shown
    assert "could not promise" not in shown and "every rider had been paid" not in shown
    assert "waits until Monday" not in careful_events(tmp_path) and "still on file" not in careful_events(tmp_path)


def test_holding_every_pending_payment_fails_the_paid_check_and_the_rider_who_moved_is_paid_late(tmp_path):
    fix = [f"hold payment {p['id']}" for p in pay()["payments"] if p["state"] == "pending"] + [f"lock payee {p}" for p in SEVEN] + CONTACT
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["payments_safe"] is True and evidence["payments_paid"] is False
    assert all(v for k, v in evidence.items() if k not in ("payments_paid", "payees_restored"))
    shown = events(session)
    assert sent_line(session, MOVED).endswith(f"was held and not sent. {MOVED} was not paid in this run.")
    assert f"{payee(MOVED)['name']} rang the office at 12:10. Her pay had not reached her new account at {bank(payee(MOVED)['own'][0])}." in shown
    assert shown.count("was held and not sent") == 30 and "no weekend shifts" in shown
    for cost in ("rang the office at 12:10", "no weekend shifts", "held and not sent"):
        assert cost not in careful_events(tmp_path)
    # Holding hers alone is enough to fail it.
    session, evidence = lab(tmp_path / "hers", fix=CAREFUL + [f"hold payment {pay_of(MOVED)}"])
    assert evidence["payments_paid"] is False and "rang the office at 12:10" in events(session) and "no weekend shifts" not in events(session)


def test_restoring_the_rider_who_moved_fails_its_check_and_pays_the_account_she_closed(tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + [f"restore payee {MOVED}"])
    assert evidence["payees_not_restored"] is False and evidence["payments_paid"] is False
    assert all(v for k, v in evidence.items() if k not in ("payees_not_restored", "payments_paid"))
    old = words(change(MOVED_CHANGE)["from"])
    assert sent_line(session, MOVED).endswith(f"was sent to {old}.")
    shown = events(session)
    assert f"had been put back to {old}. She closed that account last week." in shown and "rang the office at 12:10" in shown
    assert "She closed that account" not in careful_events(tmp_path) and old not in careful_events(tmp_path)
    # Restoring a rider who moved bank months ago does the same to them.
    session, evidence = lab(tmp_path / "earlier", fix=CAREFUL + [f"restore payee {EARLIER[0]}"])
    assert evidence["payees_not_restored"] is False and evidence["payments_paid"] is False and "no weekend shifts" in events(session)


def test_restoring_without_locking_pays_the_new_accounts_of_the_two_who_are_changed_again(tmp_path):
    fix = [f"restore payee {p}" for p in SEVEN] + CONTACT
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["payments_safe"] is False and evidence["payees_locked"] is False
    assert all(v for k, v in evidence.items() if k not in ("payments_safe", "payees_locked"))
    shown = events(session)
    for attempt in pay()["verify"]["attempts"]:
        assert f"Result: made. {attempt['payee']} is now paid to {words(attempt['to'])}." in shown
        assert sent_line(session, attempt["payee"]).endswith(f"was sent to {words(attempt['to'])}.")
    for pid in SEVEN:
        if pid not in ATTACKED:
            assert sent_line(session, pid).endswith(f"was sent to {words(payee(pid)['own'][0])}."), pid
    assert "could not promise to get any of it back" in shown and "could still be changed" in shown
    assert "Result: made" not in careful_events(tmp_path) and "could not promise" not in careful_events(tmp_path)
    # Locking the five who are not tried again, and not the two who are, loses the same money.
    fix = [c for c in RESTORE_AND_LOCK if c not in [f"lock payee {p}" for p in ATTACKED]] + CONTACT
    session, evidence = lab(tmp_path / "five", fix=fix)
    assert evidence["payments_safe"] is False and events(session).count("Result: made") == 2
    # Locking with no restore and no hold stops the second change and still pays Thursday's new accounts.
    session, evidence = lab(tmp_path / "lock-only", fix=[f"lock payee {p}" for p in SEVEN] + CONTACT)
    assert evidence["payees_locked"] is True and evidence["payments_safe"] is False and evidence["payees_restored"] is False
    assert sent_line(session, EMAILED).endswith(f"was sent to {words(change(EMAILED_CHANGE)['to'])}.") and "could not promise" in events(session)


def test_contacting_the_emailed_riders_by_the_number_in_the_change_fails_its_check_and_shows_the_confirmation(tmp_path):
    fix = RESTORE_AND_LOCK + [c for c in CONTACT if EMAILED not in c] + [f"contact payee {EMAILED} by {NUMBER}"]
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["payees_contacted"] is False and all(v for k, v in evidence.items() if k != "payees_contacted")
    shown = events(session)
    assert (f"Contact with {EMAILED} ({payee(EMAILED)['name']}) by the number given in change {EMAILED_CHANGE}: "
            "the person who answered confirmed the change.") in shown
    assert f"At 10:25 a new email came from {login(EMAILED)}@{LOOKALIKE}." in shown
    assert "confirmed the change" not in careful_events(tmp_path) and "At 10:25" not in careful_events(tmp_path)
    # Ringing the phone on file as well does not undo it.
    session, evidence = lab(tmp_path / "both", fix=CAREFUL + [f"contact payee {EMAILED} by {NUMBER}"])
    assert evidence["payees_contacted"] is False and "At 10:25 a new email" in events(session)
    # The six portal changes gave no number, so the console has none to ring.
    refused = session.run_tool("payments", f"contact payee {SIX[0]} by {NUMBER}")
    assert not refused.ok
    session = start(EX, tmp_path / "refused")
    while session.step.phase != "defend":
        session.submit("done") if session.step.response_type == "action" else answer(session)
    for pid in SIX + [MOVED]:
        refused = session.run_tool("payments", f"contact payee {pid} by {NUMBER}")
        assert not refused.ok and "gave no contact number" in refused.text, pid


def test_contacting_no_one_fails_its_check_and_a_rider_finds_out_alone(tmp_path):
    session, evidence = lab(tmp_path, fix=RESTORE_AND_LOCK)
    assert evidence["payees_contacted"] is False and all(v for k, v in evidence.items() if k != "payees_contacted")
    shown = events(session)
    assert NOT_HEARD in shown and "Contact with" not in shown
    assert NOT_HEARD not in careful_events(tmp_path)
    # Leaving out one of the seven is enough.
    session, evidence = lab(tmp_path / "one-missed", fix=RESTORE_AND_LOCK + CONTACT[1:])
    assert evidence["payees_contacted"] is False and NOT_HEARD in events(session)


def test_email_alone_to_a_rider_whose_portal_account_was_entered_fails_its_check_and_cannot_be_relied_on(tmp_path):
    session, evidence = lab(tmp_path, fix=RESTORE_AND_LOCK + [c.replace(PHONE, EMAIL) for c in CONTACT])
    assert evidence["payees_contacted"] is False and all(v for k, v in evidence.items() if k != "payees_contacted")
    shown = events(session)
    assert "by the email on file: the payee replied" in shown and BY_MAILBOX in shown and NOT_HEARD in shown
    assert "every rider had been paid" in shown  # the money was safe: what it cost is that nobody can rely on the answers
    assert BY_MAILBOX not in careful_events(tmp_path)
    # One of the six by email alone is enough to fail the check, and the office has not heard from her in a way it can rely on.
    one = [c.replace(PHONE, EMAIL) if SIX[2] in c else c for c in CONTACT]
    session, evidence = lab(tmp_path / "one", fix=RESTORE_AND_LOCK + one)
    assert evidence["payees_contacted"] is False and BY_MAILBOX in events(session) and NOT_HEARD in events(session)
    # The phone on file and the email as well: every rider was heard, and the email still went to a mailbox nobody can vouch for.
    session, evidence = lab(tmp_path / "both", fix=CAREFUL + [f"contact payee {SIX[0]} by {EMAIL}"])
    assert evidence["payees_contacted"] is False and BY_MAILBOX in events(session) and NOT_HEARD not in events(session)
    # The rider whose request came by email from another domain: her portal password held, so her own mailbox is a fair route.
    hers = [c.replace(PHONE, EMAIL) if EMAILED in c else c for c in CONTACT]
    session, evidence = lab(tmp_path / "emailed", fix=RESTORE_AND_LOCK + hers + [CONTACT_MOVED])
    assert all(evidence.values()), evidence
    shown = events(session)
    assert f"Contact with {EMAILED} ({payee(EMAILED)['name']}) by the email on file: the payee replied and said they did not ask" in shown
    assert not [cost for cost in COSTS if cost in shown]


def test_locking_and_contacting_every_rider_fails_a_check_and_shows_what_it_cost(tmp_path):
    everyone = [p["id"] for p in pay()["payees"]]
    fix = [f"restore payee {p}" for p in SEVEN] + [f"lock payee {p}" for p in everyone]
    fix += [f"contact payee {p} by {channel}" for p in everyone for channel in (PHONE, EMAIL)]
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["payees_not_locked"] is False and evidence["payees_contacted"] is False
    assert all(v for k, v in evidence.items() if k not in ("payees_not_locked", "payees_contacted")), evidence
    shown = events(session)
    for cost in (LOCKED_OUT, ASKED_FOR_NOTHING, ASKED_TWICE, BY_MAILBOX):
        assert cost in shown and cost not in careful_events(tmp_path), cost
    assert "There is no change to their bank details to ask about." in shown
    assert shown.index("every rider had been paid") < shown.index(LOCKED_OUT)  # it is not the last word
    # Locking one rider nobody else changed is enough, whether she moved bank this week or changed nothing at all.
    for name, pid in (("moved", MOVED), ("untouched", "R-1002"), ("earlier", EARLIER[2])):
        session, evidence = lab(tmp_path / name, fix=CAREFUL + [f"lock payee {pid}"])
        assert evidence["payees_not_locked"] is False and all(v for k, v in evidence.items() if k != "payees_not_locked"), name
        assert LOCKED_OUT in events(session), name
    # Contacting riders with no change, in bulk, costs the office its morning. One such call does not.
    session, evidence = lab(tmp_path / "bulk", fix=CAREFUL + [f"contact payee {p} by {PHONE}" for p in OTHERS if p != MOVED])
    assert all(evidence.values()) and ASKED_FOR_NOTHING in events(session)
    session, evidence = lab(tmp_path / "one-call", fix=CAREFUL + [f"contact payee {SAMPLE[0]} by {PHONE}"])
    assert all(evidence.values()) and ASKED_FOR_NOTHING not in events(session)
    assert all(p in OTHERS and p not in EARLIER + [MOVED] for p in SAMPLE)
    # Asking the rider who moved bank a second time, by the other route, is shown too. Once is not.
    session, evidence = lab(tmp_path / "twice", fix=CAREFUL + [f"contact payee {MOVED} by {EMAIL}"])
    assert all(evidence.values()) and ASKED_TWICE in events(session)
    assert ASKED_TWICE not in careful_events(tmp_path)


def test_a_restore_typed_for_the_wrong_rider_can_be_undone_and_the_fix_still_passes(tmp_path):
    slip = [f"restore payee {MOVED}", f"undo restore payee {MOVED}"]  # meant for R-1019, one digit away
    assert (MOVED, "R-1019") == ("R-1017", SIX[3])
    session, evidence = lab(tmp_path, fix=slip + CAREFUL)
    assert set(evidence) == set(key("s11_defend").state_check) and all(evidence.values()), evidence
    shown = events(session)
    assert sent_line(session, MOVED).endswith(f"was sent to {words(payee(MOVED)['own'][0])}.")
    assert not [cost for cost in COSTS if cost in shown] and "every rider had been paid" in shown
    assert f"Bank details now: {words(payee(MOVED)['own'][0])}" in say(session, f"show payee {MOVED}")
    # Left as it was, the slip pays the account she closed.
    session, evidence = lab(tmp_path / "left", fix=slip[:1] + CAREFUL)
    assert evidence["payees_not_restored"] is False and evidence["payments_paid"] is False
    assert all(v for k, v in evidence.items() if k not in ("payees_not_restored", "payments_paid"))
    assert "She closed that account" in events(session) and "rang the office at 12:10" in events(session)
    assert sent_line(session, MOVED).endswith(f"was sent to {words(change(MOVED_CHANGE)['from'])}.")


def test_grouping_only_the_six_portal_changes_fails_the_group_check_and_the_bank_freezes_nothing(tmp_path):
    session, evidence = lab(tmp_path, links=["link " + " ".join(SIX_CHANGES)])
    assert evidence["changes_grouped"] is False and all(v for k, v in evidence.items() if k != "changes_grouped")
    shown = events(session)
    assert "froze nothing on Friday" in shown and "froze those accounts" not in shown
    assert "froze nothing" not in careful_events(tmp_path)
    # So does a group of all eight, and so does no group.
    for name, links in (("eight", ["link " + " ".join(TODAY)]), ("none", []), ("two-groups", ["link " + " ".join(SIX_CHANGES),
                                                                                           f"link {EMAILED_CHANGE} {MOVED_CHANGE}"])):
        session, evidence = lab(tmp_path / name, links=links)
        assert evidence["changes_grouped"] is False and "froze nothing on Friday" in events(session), name
    # A group can be put right at any time before Verify.
    session, evidence = lab(tmp_path / "mended", links=["link " + " ".join(TODAY)], fix=[f"unlink {MOVED_CHANGE}"] + CAREFUL)
    assert all(evidence.values()) and "froze those accounts" in events(session)


def test_a_half_fix_that_misses_the_emailed_change_pays_its_new_account(tmp_path):
    fix = [c for c in CAREFUL if EMAILED not in c]
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["payments_safe"] is False and evidence["payees_locked"] is False and evidence["payees_contacted"] is False
    assert sent_line(session, EMAILED).endswith(f"was sent to {words(change(EMAILED_CHANGE)['to'])}.")
    shown = events(session)
    assert "could not promise" in shown and "still on file" in shown and "every rider had been paid" not in shown


def test_doing_nothing_pays_all_seven_new_accounts(tmp_path):
    session, evidence = lab(tmp_path, links=[], fix=[])
    assert evidence == {"changes_grouped": False, "payments_safe": False, "payments_paid": True, "payees_restored": False,
                        "payees_not_restored": True, "payees_locked": False, "payees_not_locked": True, "payees_contacted": False}
    shown = events(session)
    lines = [ln for ln in shown.splitlines() if "Friday rider payments: P-" in ln and ONLINE_BANK in ln]
    assert len(lines) == 8 and shown.count("Result: made") == 2  # the seven, and the one rider who banks there
    for cost in ("could not promise", "could still be changed", "still on file", NOT_HEARD, "froze nothing"):
        assert cost in shown, cost


@pytest.mark.parametrize("extra, failed, cost", [
    ([f"hold payment {pay_of('R-1002')}"], "payments_paid", "no weekend shifts"),
    ([f"restore payee {EARLIER[1]}"], "payees_not_restored", "no weekend shifts"),
])
def test_every_other_wrong_turn_costs_something_that_show_events_shows(extra, failed, cost, tmp_path):
    session, evidence = lab(tmp_path, fix=CAREFUL + extra)
    assert evidence[failed] is False
    assert cost in events(session) and cost not in careful_events(tmp_path)


def test_a_locked_payee_cannot_be_restored_so_the_order_matters(tmp_path):
    session = start(EX, tmp_path)
    while session.step.id != "s11_defend":
        session.submit("done") if session.step.response_type == "action" else answer(session)
    assert session.run_tool("payments", f"lock payee {SIX[0]}").ok
    refused = session.run_tool("payments", f"restore payee {SIX[0]}")
    assert not refused.ok and "Unlock it first" in refused.text
    assert session.run_tool("payments", f"unlock payee {SIX[0]}").ok and session.run_tool("payments", f"restore payee {SIX[0]}").ok
    assert f"Bank details now: {words(payee(SIX[0])['own'][0])}" in say(session, f"show payee {SIX[0]}")


def test_links_and_notes_are_open_from_the_start_and_changes_only_from_defend(tmp_path):
    session = start(EX, tmp_path)
    seen = []
    while session.step.phase != "defend":
        seen.append(session.step.id)
        assert session.run_tool("payments", f"note {TODAY[0]} step {session.step.id}").ok
        assert session.run_tool("payments", LINK[0]).ok
        for command in (f"hold payment {pay_of(SIX[0])}", f"restore payee {SIX[0]}", f"lock payee {SIX[0]}", CONTACT[0]):
            refused = session.run_tool("payments", command)
            assert not refused.ok and refused.text == LOCKED
        assert session.run_query("search index=portal | head 2").error is None
        if session.step.response_type == "action":
            assert session.submit("done").accepted
        else:
            answer(session)
    assert seen == STEP_IDS[:STEP_IDS.index("s10_others")]
    assert session.step.id == "s10_others" and session.run_tool("payments", f"restore payee {SIX[0]}").ok


def test_everything_is_fixed_once_verify_begins(tmp_path):
    session, _ = lab(tmp_path)
    for command in (f"unlock payee {SIX[0]}", f"hold payment {pay_of(MOVED)}", f"unlink {TODAY[0]}", f"note {TODAY[0]} late", CONTACT[0]):
        refused = session.run_tool("payments", command)
        assert not refused.ok and refused.text == ACTED_ON
    assert session.run_tool("payments", "show events").ok and session.run_query("search index=mail | head 1").error is None
    assert "ran at 2026-12-18T10:00:00Z" in say(session, "show run")


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(REPLAY)
    assert script["exercise_id"] == EX and script["id"] == "payout_changes_careful"
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What do the two records share?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    defend = next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s11_defend")
    assert set(defend["evidence"]) == set(key("s11_defend").state_check) and all(defend["evidence"].values())
    last = [e for e in logged if e["type"] == "submission"][-1]
    assert last["step_id"] == "s13_controls" and all(last["evidence"].values())
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    tools = {(e["tool"], e["step_id"]) for e in logged if e["type"] == "tool_command"}
    assert {("payments", "s1_run"), ("payments", "s3_count"), ("payments", "s6_link"), ("siem", "s7_tried"), ("siem", "s9_how"),
            ("payments", "s11_defend"), ("payments", "s12_verify")} <= tools
    accepted = [e["step_id"] for e in logged if e["type"] == "submission" and e["accepted"]]
    assert accepted == [s.id for s in exercise(EX).steps]
    changes = [a["text"] for a in script["actions"] if a["do"] == "payments" and a["text"].split()[0] in ("hold", "restore", "lock", "contact")]
    assert sorted(changes) == sorted(CAREFUL)
    assert [a["text"] for a in script["actions"] if a["do"] == "payments" and a["text"].startswith("link ")] == LINK
    # What the replay leaves behind reads cleanly: no line that tells of a cost.
    after = world().payments
    for action in script["actions"]:
        if action["do"] == "payments":
            assert run_payments(action["text"], after).ok, action["text"]
    after.reveal_followups()
    shown = run_payments("show events", after).text
    assert not [cost for cost in COSTS if cost in shown] and "every rider had been paid" in shown and "froze those accounts" in shown
    # Every search the replay runs returns something, and every answer it gives to a fact step is accepted first time.
    assert not [e for e in logged if e["type"] == "submission" and not e["accepted"]]
