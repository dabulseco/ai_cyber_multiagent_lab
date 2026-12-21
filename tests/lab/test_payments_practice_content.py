"""The shipped practice for the payments console: the village hall committee and its six suppliers.

These pin the teaching points on the real files: the two emailed requests share the new bank details and the
contact number and the phoned one shares neither, a hold stops the money and also keeps a supplier waiting, a
restore without a lock is undone by the next try, a contact by the number in the request is answered by whoever
wrote the request, and the walk-through's own commands finish it with every change made in the Defend phase.
"""
import importlib.util
import ipaddress
import json
import re

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.lab.exercise import answer_matches, command_matches, exercise_fits_world, phases_used
from core.lab.payments import ACTED_ON, LOCKED, PaymentsConsole, run_payments
from core.lab.session import STATE_CHECK_LABELS
from core.lab.session_log import read_session
from core.lab.world import World

PRACTICE, WORLD = "payments_basics_practice", "payments_practice_hall"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
PHONE, EMAIL, NUMBER = "phone on file", "email on file", "number in the change"
OIL, CATERER, GROUNDS = "S-02", "S-03", "S-04"  # the two the letters named, and the one that moved bank itself
LETTERS, OWN_CHANGE = ["C-31", "C-32"], "C-30"
AT_RISK, GROUNDS_PAYMENT, OTHERS = ["P-402", "P-403"], "P-404", ["P-401", "P-405", "P-406"]
EVERY_PAYMENT = ["P-401", "P-402", "P-403", "P-404", "P-405", "P-406"]
ATTEMPTS = ["A-1", "A-2"]
LINK = "link C-31 C-32"
HOLDS = ["hold payment P-402", "hold payment P-403"]
RESTORES = [f"restore payee {OIL}", f"restore payee {CATERER}"]
LOCKS = [f"lock payee {OIL}", f"lock payee {CATERER}"]
RELEASES = ["release payment P-402", "release payment P-403"]
CONTACTS = [f"contact payee {OIL} by phone on file", f"contact payee {CATERER} by phone on file",
            f"contact payee {GROUNDS} by email on file"]
ACTIONS = {
    "p11_link": [LINK],
    "p13_hold": HOLDS,
    "p14_restore": RESTORES,
    "p15_lock": LOCKS,
    "p16_release": RELEASES,
    "p17_contact": CONTACTS,
}
CHANGES = [command for step_id, commands in ACTIONS.items() if step_id != "p11_link" for command in commands]
RUNS = ["show payees", f"show payee {OIL}", "show changes", "show change C-31", "show run", "show change C-32", "show events"]
READS = ("help", "show payees", "show payee S-01", f"show payee {OIL}", f"show payee {CATERER}", f"show payee {GROUNDS}",
         "show payee S-05", "show payee S-06", "show changes", "show changes 2026-10-22", "show change C-30", "show change C-31",
         "show change C-32", "show payments", "show payments pending", "show payments sent", "show payments held",
         "show payment P-402", "show payment P-301", "show run", "show controls", "show groups", "show group G-1", "show events",
         "search quaymoor", "search mobile", "search 2026", "search a-1", "search webmail", "search own", "search d-91",
         "show change A-1", "show attempts", "show own", "show details")
VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "fraud", "honest", "genuine")
ADDRESS = r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])"
ACCOUNT = r"\b[a-z]\.[a-z]{3,}\b"
BANKS = {"Wrenfield Mutual", "Dewpond Savings", "Oxlip Building Society", "Quaymoor Direct"}
REAL_BANK_WORDS = ("barclays", "lloyds", "hsbc", "natwest", "santander", "halifax", "nationwide", "monzo", "starling", "revolut",
                   "chase", "wells fargo", "citibank", "tsb", "co-operative", "metro bank", "first direct", "virgin money",
                   "bank of", "royal bank", "capital one", "td bank", "pnc", "us bank", "ing", "rabobank", "wise")
# Every name this world invents. None may turn up in another world or another exercise.
UNDO = f"undo restore payee {GROUNDS}"
ON_FILE = [PHONE, EMAIL]
REACHED = [[OIL, ON_FILE], [CATERER, ON_FILE], [GROUNDS, ON_FILE]]
CAN_CHANGE = "can be changed again before the run"  # said in the first step whose check reads what comes later
COST = ("says nobody there took a call from the hall on a mobile ending 58. That number came with the letter, so whoever wrote "
        "the letter answered it.")
OWN_NAMES = ("nettlewick", "pennywort", "sallowfield", "cobnut", "marlpit", "yarrowby", "hobbin", "wrenfield", "dewpond", "oxlip",
             "quaymoor", "garside", "tolhurst")


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def payments():
    return spec()["payments"]


def console():
    return PaymentsConsole.from_spec(payments())


def after(*commands):
    con = console()
    for command in commands:
        result = run_payments(command, con)
        assert result.ok, (command, result.text)
    return con


def steps():
    return {s.id: s for s in exercise(PRACTICE).steps}


def key(step_id):
    return exercise(PRACTICE).answer_key[step_id]


def exercise_text():
    return (ROOT / "data" / "exercises" / f"{PRACTICE}.json").read_text(encoding="utf-8")


def all_text():
    return ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
            + exercise_text())


def events(con):
    con.reveal_followups()
    return run_payments("show events", con).text


def went_to(con, payment):
    state, detail = con.read()["payments"][payment]
    return state, (con.words(detail) if detail else "")


# ---- shape ----------------------------------------------------------------------------------------

def test_the_practice_loads_fits_its_world_and_is_named_as_the_brief_says():
    ex = exercise(PRACTICE)
    assert ex.title == "Practice: Payments Console Basics" and ex.mode == "practice" and ex.track == "cyber"
    assert ex.tool == "payments" and ex.tools == ["payments"] and ex.world == WORLD
    assert exercise_fits_world(ex, World.load(WORLD_DIR)) is None
    assert 15 <= len(ex.steps) <= 20
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert not any(s.criterion_id for s in ex.steps) and ex.rubric["criteria"] == []
    assert "village hall" in ex.briefing.lower() and "supplier" in ex.briefing.lower() and "not graded" in ex.briefing


def test_every_step_can_be_answered_and_no_screen_gives_its_answer_away():
    ex, con = exercise(PRACTICE), console()
    for step in ex.steps:
        k = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert k.accept_terms and answer_matches(k.expected_answer, k), step.id
            assert k.feedback, step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", k), f"{step.id}: the screen gives the answer away"
            assert not answer_matches("I do not know", k) and not answer_matches("", k), step.id
        if step.response_type == "action":
            assert k.state_check and step.teach, step.id
            assert all(con.valid_check(name, value) for name, value in k.state_check.items()), step.id
        if step.response_type == "run":
            assert step.example_command and step.teach, step.id
            assert command_matches(step.example_command, k), step.id
            assert k.expected_answer != step.example_command, step.id
            if step.phase != "verify":
                result = run_payments(step.example_command, con, changes_allowed=False)
                assert result.ok and result.count > 0 and not result.text.startswith("Error:"), (step.id, result.text)
    con.reveal_followups()
    shown = run_payments("show events", con)  # the one run step of the Verify phase
    assert shown.ok and shown.count > 0


def test_the_steps_teach_in_the_order_the_plan_gives():
    ex = exercise(PRACTICE)
    assert [s.example_command for s in ex.steps if s.response_type == "run"] == RUNS
    assert [s.id for s in ex.steps if s.response_type == "action"] == list(ACTIONS)
    phase = {s.id: s.phase for s in ex.steps}
    assert phase["p11_link"] == "investigate"  # a group is the student's own record, so it comes before Defend
    assert all(phase[step_id] == "defend" for step_id in ACTIONS if step_id != "p11_link")
    assert [s.phase for s in ex.steps if s.example_command == "show events"] == ["verify"]
    assert ex.steps[-1].phase == "verify" and ex.steps[-1].response_type == "fact"
    # The plan's order: payees, details on file, the history, one change, the run, the pattern, what changes share, linking,
    # holding, restoring, locking, confirming, Verify.
    order = [s.id for s in ex.steps]
    assert order == ["p01_payees", "p02_payee", "p03_on_file", "p04_changes", "p05_change", "p06_read", "p07_run", "p08_pattern",
                     "p09_second", "p10_share", "p11_link", "p12_own", "p13_hold", "p14_restore", "p15_lock", "p16_release",
                     "p17_contact", "p18_events", "p19_held"]
    by = steps()
    assert "on file" in by["p02_payee"].teach and "change-then-pay" in by["p07_run"].teach
    assert "Who made it" in by["p05_change"].teach and "From where" in by["p05_change"].teach and "channel" in by["p05_change"].teach
    # A change is named only where it can be made: no earlier step tells the student to type one.
    verbs = ("hold payment", "release payment", "restore payee", "lock payee", "contact payee")
    for step in ex.steps:
        if step.phase in ("setup", "detect", "investigate"):
            assert not any(verb in f"{step.teach} {step.prompt} {step.example_command}" for verb in verbs), step.id
    assert not any(verb in ex.briefing for verb in verbs)


def test_each_change_is_shown_first_then_shared_then_left_to_the_student():
    by = steps()
    assert "Watch first" in by["p01_payees"].teach and "together" in by["p07_run"].teach and "Your turn" in by["p11_link"].teach
    assert HOLDS[0] in by["p13_hold"].teach and HOLDS[1] not in by["p13_hold"].teach + by["p13_hold"].prompt  # I do, then one more
    assert "Watch first" in by["p13_hold"].teach and "together" in by["p14_restore"].teach and "Your turn" in by["p15_lock"].teach
    for step_id, pattern in (("p14_restore", "restore payee <id>"), ("p15_lock", "lock payee <id>"), ("p16_release", "release payment <id>")):
        assert pattern in by[step_id].teach, step_id
        for command in ACTIONS[step_id]:  # we do, you do: the student builds the command
            assert command not in by[step_id].teach and command not in by[step_id].prompt, command
    assert LINK not in by["p11_link"].teach + by["p11_link"].prompt and "link <change> <change>" in by["p11_link"].teach
    assert CONTACTS[0] in by["p17_contact"].teach  # the longest command is shown once in full
    for step_id, commands in ACTIONS.items():
        assert key(step_id).expected_answer.startswith(commands[0]), step_id


def test_the_action_checks_are_the_ones_the_commands_meet():
    assert key("p11_link").state_check == {"changes_grouped": LETTERS}
    assert key("p13_hold").state_check == {"payments_safe": AT_RISK, "payments_paid": ["P-401", GROUNDS_PAYMENT, "P-405", "P-406"]}
    assert key("p14_restore").state_check == {"payees_restored": [OIL, CATERER], "payees_not_restored": [GROUNDS]}
    assert key("p15_lock").state_check == {"payees_locked": [OIL, CATERER]}
    assert key("p16_release").state_check == {"payments_paid": EVERY_PAYMENT}
    # A right call mends a wrong one, so the contact step asks that each was reached, not that no other channel was used.
    assert key("p17_contact").state_check == {"payees_reached": REACHED, "payments_paid": EVERY_PAYMENT}
    assert "payees_contacted" not in exercise_text()
    con = after(LINK, *CHANGES)
    for step_id in ACTIONS:
        for name, value in key(step_id).state_check.items():
            if step_id != "p13_hold":  # the holds are released again two steps later, on purpose
                assert con.check(name, value) is True, (step_id, name)
    assert con.check("payments_safe", EVERY_PAYMENT) is True and con.check("payments_paid", EVERY_PAYMENT) is True
    assert con.check("payees_not_restored", [GROUNDS]) is True


def test_no_check_reads_what_comes_later_until_the_student_has_been_told_details_can_change_again():
    ex = exercise(PRACTICE)
    order = [s.id for s in ex.steps]
    told = None
    for step in ex.steps:
        if told is None and CAN_CHANGE in step.teach:
            told = step.id
        outcome = [n for n in (ex.answer_key[step.id].state_check or {}) if n in ("payments_safe", "payments_paid")]
        if outcome:  # these two are worked out with the later tries, which no screen shows before Verify
            assert told is not None and order.index(told) <= order.index(step.id), step.id
    assert told == "p13_hold"
    hold = steps()["p13_hold"].teach
    assert "Whoever sent the two letters can send another" in hold and "may not be what is on file on Friday" in hold
    assert hold.index(HOLDS[0]) < hold.index(CAN_CHANGE)
    # The step that teaches restoring reads only what the student did: nothing in it depends on the later tries.
    assert set(key("p14_restore").state_check) == {"payees_restored", "payees_not_restored"}
    assert "A restore alone does not stop" in steps()["p15_lock"].teach


FACTS = {
    "p03_on_file": (["Quaymoor Direct ending 7306, and the phone was confirmed on 2025-11-04",
                     "it is paid at quaymoor direct, 7306. phone last confirmed 4 Nov 2025",
                     "last confirmed 04/11/2025; the bank now is Quaymoor (7306)",
                     "4th of November 2025. Bank: quaymoor direct ending 7306",
                     "November 4, 2025 - Quaymoor 7306",
                     "Quaymoor Direct 7306, 4.11.25",
                     "Quaymoor Direct 7306, 04-11-25",
                     "quaymoor direct ending 7306; 4-Nov-2025",
                     "Quaymoor 7306. November the fourth",
                     "7306 at Quaymoor Direct, confirmed on the fourth of November 2025",
                     "Quaymoor Direct ending 7306. Phone 2025-11-04, email 2026-03-19."],
                    ["Dewpond Savings ending 6042, confirmed 2025-11-04",
                     "Quaymoor Direct ending 7306, confirmed 2026-03-19",  # the date on the email line, not the phone line
                     "Quaymoor Direct ending 7306, confirmed 19 March 2026",
                     "Quaymoor Direct 7306, confirmed 14 Nov 2025",
                     "Quaymoor Direct 7306, 24/11/2025",
                     "Quaymoor Direct ending 6042, 4 Nov 2025",
                     "Quaymoor Direct ending 7306"]),
    "p06_read": (["e.tolhurst made it, by email request, and the request gave a mobile ending 58",
                  "The hall clerk. It came as an emailed letter. A mobile ending fifty-eight.",
                  "channel: email request; contact: mobile ending 58; made by E.Tolhurst",
                  "Tolhurst, e-mail, 58",
                  "the clerk typed it in from a letter, and the number given was a mobile ending in 58",
                  "E TOLHURST / EMAIL REQUEST / A MOBILE ENDING FIVE EIGHT"],
                 ["h.garside by phone, no number", "e.tolhurst by email request, a mobile ending 14", "the clerk, by email",
                  "the treasurer h.garside, by email request, a mobile ending 58",
                  "the clerk, by phone, a mobile ending 58",
                  "e.tolhurst, by email request, the landline ending 14, not 58"]),
    "p08_pattern": (["P-402 and P-403", "p-403, p-402", "payments P-403 and P-402", "P-402 (S-02) and P-403 (S-03)",
                     "P402 and P403", "402 and 403", "p403 & p402", "four hundred and two and four hundred and three"],
                    ["P-402", "P-404 and P-403", "S-02 and S-03", "P-4020 and P-4030", "P-402, P-403 and P-404",
                     "all six: P-401, P-402, P-403, P-404, P-405 and P-406", "P-302, P-402 and P-403"]),
    "p10_share": (["both go to Quaymoor Direct ending 7306 and both gave a mobile ending 58",
                   "the same contact number, a mobile ending 58, and the same new account, 7306",
                   "a mobile ending fifty-eight; quaymoor direct",
                   "QUAYMOOR DIRECT ENDING 7306 / MOBILE ENDING 58",
                   "58 and 7306",
                   "Quaymoor, and the mobile that ends in five eight"],
                  ["both came by email request", "Quaymoor Direct ending 7306", "a mobile ending 58", "7306 and a mobile ending 14",
                   "Dewpond Savings ending 6042 and a mobile ending 58"]),
    "p12_own": (["by phone, and the treasurer rang back the landline on file first",
                 "Phone. h.garside rang the supplier back on the landline on file.",
                 "the treasurer called back on the number on file; channel phone",
                 "it was a phone request and she rang the landline on file",
                 "she called them back",
                 "she phoned back",
                 "By telephone. She rang them back first."],
                ["by email request, from a letter", "phone", "the clerk made it from a letter",
                 "It came by email request. During the week the treasurer checked the details on file.",
                 "By portal. She called back on the landline.",
                 "By phone. The clerk typed it in from a letter and looked at the details on file.",
                 "By phone. During the week she looked at what was on file.",
                 "During the week she did nothing"]),
    "p19_held": (["both were refused because the payee is locked. P-402 went to Dewpond Savings ending 6042. S-04 said they asked for change C-30",
                  "A-1 and A-2: refused. P-402: dewpond savings 6042. S-04 said it asked for the change",
                  "The payees were locked so both tries failed; sent to Dewpond 6042; Marlpit said they asked for it",
                  "refused: payee is locked / 6042 / they asked for change C-30",
                  "Both refused. Dewpond Savings 6042. S-04 said it was their change",
                  "both turned down, P-402 to Dewpond, and S-04 said the change was its own"],
                 ["they all went through", "both were made and P-402 went to Quaymoor Direct ending 1184",
                  "refused, and P-402 went to Dewpond 6042",
                  "The payees were not locked, so both were made. Dewpond 6042. S-04 never asked for it",
                  "Both refused. P-402 went to Dewpond 6042. S-04 never asked for it",
                  "Both refused. Dewpond 6042. S-04 said it was not their change",
                  "Both refused. P-402 went to Quaymoor Direct ending 7306. S-04 asked for it."]),
}
# Words a student may well type that hold a short word inside them. No accept term may be found in one.
TRAPS = ("during", "bring", "bringing", "spring", "string", "arrange", "arranged", "strange", "orange", "recall", "recalled",
         "typically", "basically", "locally", "unlocked", "unasked", "task", "basked", "remade", "homemade")


@pytest.mark.parametrize("step_id", sorted(FACTS))
def test_a_fact_step_takes_the_ways_a_student_would_write_its_answer_and_no_wrong_one(step_id):
    accepted, refused = FACTS[step_id]
    assert steps()[step_id].response_type == "fact"
    assert len(accepted) >= 5 and len(refused) >= 4, step_id
    for text in accepted:
        assert answer_matches(text, key(step_id)), text
        assert answer_matches(text.upper(), key(step_id)) and answer_matches(text.lower(), key(step_id)), text
    for text in refused:
        assert not answer_matches(text, key(step_id)), text


def test_no_accept_term_is_a_short_word_that_sits_inside_a_common_one():
    ex = exercise(PRACTICE)
    for step in ex.steps:
        k = ex.answer_key[step.id]
        for term in (t.lower() for group in k.accept_terms for t in group):
            assert not any(term in trap for trap in TRAPS), (step.id, term)
            if term.isalpha():  # one bare word: long enough to be meant
                assert len(term) >= 5, (step.id, term)
        assert all(term == term.lower() for term in k.reject_terms), step.id
    assert key("p08_pattern").reject_terms and key("p12_own").reject_terms and key("p19_held").reject_terms
    assert "no others" in steps()["p08_pattern"].prompt  # the prompt says why a third id is refused


def test_the_date_the_first_fact_step_asks_for_is_on_one_line_only():
    oil = next(p for p in payments()["payees"] if p["id"] == OIL)
    assert oil["phone_confirmed"] == "2025-11-04" and oil["email_confirmed"] == "2026-03-19"
    page = run_payments(f"show payee {OIL}", console()).text
    assert page.count("2025-11-04") == 1 and "the landline ending 14 (last confirmed 2025-11-04)" in page
    assert "office@sallowfield-oil.example (last confirmed 2026-03-19)" in page
    assert "phone" in steps()["p03_on_file"].prompt and "email" not in steps()["p03_on_file"].prompt


def test_no_number_in_a_request_is_a_number_on_file_for_anyone():
    data = payments()
    on_file = {p["id"]: re.search(r"ending (\d\d)$", p["phone_on_file"]).group(1) for p in data["payees"]}
    assert len(set(on_file.values())) == 6
    for change in data["changes"]:
        for ending in re.findall(r"ending (\d\d)(?!\d)", f"{change['contact_given']} {change['by']} {change['device']}"):
            assert ending not in on_file.values(), (change["id"], ending)  # a label in a change is nobody's label on file
    assert {c["contact_given"] for c in data["changes"]} == {"", "a mobile ending 58"}
    # A phone's two digits are never the end of a bank detail's four, so one cannot be read for the other.
    phones = set(on_file.values()) | {"58"}
    assert not phones & {d["last4"][2:] for d in data["details"]}
    # The phoned change names the kind of phone the payee has on file, and no digits.
    own = next(c for c in data["changes"] if c["id"] == OWN_CHANGE)
    grounds = next(p for p in data["payees"] if p["id"] == GROUNDS)
    assert "the landline on file" in own["by"] and grounds["phone_on_file"].startswith("the landline") and not re.search(r"\d", own["by"])
    for followup in data["followups"]:  # what follows names the letters' number and no other
        assert set(re.findall(r"ending (\d\d)(?!\d)", followup["event"]["text"])) <= {"58"}
    lines = events(after(f"contact payee {OIL} by number in the change", LINK, *CHANGES))
    assert set(re.findall(r"(?:mobile|landline) ending (\d\d)(?!\d)", lines)) == {"58"}


def test_every_fact_step_has_other_phrasings_tested_and_its_answer_is_what_the_console_shows():
    assert sorted(FACTS) == sorted(s.id for s in exercise(PRACTICE).steps if s.response_type == "fact")
    con = console()
    page = run_payments(f"show payee {OIL}", con).text
    assert "Bank details now: Quaymoor Direct ending 7306" in page and "the landline ending 14 (last confirmed 2025-11-04)" in page
    assert sum(len(good) for good, _ in FACTS.values()) >= 30 and sum(len(bad) for _, bad in FACTS.values()) >= 24
    change = run_payments("show change C-31", con).text
    assert "Made by:  e.tolhurst (hall clerk)" in change and "Channel:  email request" in change
    assert "Contact number the request gave: a mobile ending 58" in change
    own = run_payments(f"show change {OWN_CHANGE}", con).text
    assert "Channel:  phone" in own and "h.garside (treasurer), after ringing back the landline on file" in own
    assert "Contact number the request gave: (none)" in own
    for words in ("7306", "2025-11-04"):
        assert words in key("p03_on_file").expected_answer
    assert "P-402" in key("p08_pattern").expected_answer and "P-403" in key("p08_pattern").expected_answer


# ---- the world ------------------------------------------------------------------------------------

def test_the_world_is_small_and_holds_one_change_that_was_the_payee_s_own():
    data = payments()
    assert len(data["payees"]) == 6 and len(data["changes"]) == 3
    own = {p["id"]: p["own"] for p in data["payees"]}
    assert [c["id"] for c in data["changes"] if c["to"] in own[c["payee"]]] == [OWN_CHANGE]
    assert [c["id"] for c in data["changes"] if c["to"] not in own[c["payee"]]] == LETTERS
    assert [p["id"] for p in data["payments"] if p["state"] == "pending"] == EVERY_PAYMENT
    assert [p["payee"] for p in data["payments"] if p["state"] == "pending"] == [f"S-0{n}" for n in range(1, 7)]
    assert data["now"] == "2026-10-27T14:00:00Z" and data["run"]["time"] == "2026-10-30T09:00:00Z"
    assert not any(p.get("locked") for p in data["payees"])
    assert len(data["controls"]) >= 3 and any("email" in c for c in data["controls"]) and any("phone" in c for c in data["controls"])


def test_the_two_letters_share_what_the_phoned_change_does_not():
    by = {c["id"]: c for c in payments()["changes"]}
    first, second, own = by["C-31"], by["C-32"], by[OWN_CHANGE]
    assert first["payee"] == OIL and second["payee"] == CATERER and own["payee"] == GROUNDS
    assert first["to"] == second["to"] and first["contact_given"] == second["contact_given"] == "a mobile ending 58"
    assert first["channel"] == second["channel"] == "email request" and first["from"] != second["from"]
    assert own["channel"] == "phone" and own["contact_given"] == "" and own["to"] != first["to"]
    details = {d["id"]: d for d in payments()["details"]}
    assert details[own["to"]]["bank"] != details[first["to"]]["bank"]
    on_file = {p["phone_on_file"] for p in payments()["payees"]}
    assert "ending 58" not in " ".join(on_file)  # the number in the letters is nobody's number on file
    # The letters came within seven days of the run and the phoned change did not: the change-then-pay pattern.
    assert first["time"][:10] == "2026-10-22" and second["time"][:10] == "2026-10-23" and own["time"][:10] == "2026-10-08"
    # The clerk typed the letters in at the hall, so the address and the device are the hall's own.
    assert first["address"] == second["address"] and first["address"].startswith("10.") and first["device"] == second["device"]
    shown = run_payments("show run", console()).text
    assert shown.count("Quaymoor Direct ending 7306") == 2


def test_a_bank_detail_is_an_invented_bank_and_four_digits_and_a_phone_is_named_in_words():
    data = payments()
    assert {d["bank"] for d in data["details"]} == BANKS
    for detail in data["details"]:
        assert set(detail) == {"id", "bank", "last4"} and re.fullmatch(r"\d{4}", detail["last4"])
        assert not any(word in f" {detail['bank'].lower()} " for word in REAL_BANK_WORDS if word != "ing"), detail["bank"]
        assert not re.search(r"\bing\b", detail["bank"].lower())
    for payee in data["payees"]:
        assert re.fullmatch(r"the (landline|mobile) ending \d\d", payee["phone_on_file"]), payee["phone_on_file"]
        assert re.fullmatch(r"[a-z]+@[a-z-]+\.example", payee["email_on_file"]), payee["email_on_file"]
    assert len({p["phone_on_file"] for p in data["payees"]}) == 6 and len({p["email_on_file"] for p in data["payees"]}) == 6
    text = all_text()
    # One accept term of the first fact step is a short date a student may type for 4 November 2025. It is the only text
    # shaped like a sort code, it is in that step's answer key once, and it is read here as the date it is.
    short_date = '"04-11-25"'
    assert text.count(short_date) == 1 and "04-11-25" in [t for group in key("p03_on_file").accept_terms for t in group]
    text = text.replace(short_date, '""')
    assert not re.search(r"\d{5,}", text)  # no run of digits long enough to be an account, a card or a phone number
    assert not re.search(r"\d{2}-\d{2}-\d{2}(?!T)(?!\d)", re.sub(r"\d{4}-\d{2}-\d{2}", "", text))  # nothing shaped like a sort code
    assert not re.search(r"\d{3,4}[ -]\d{3,4}[ -]\d{3,4}", text)
    lowered = text.lower()
    for words in ("sort code", "routing", "iban", "swift", "card number", "account number", "account no", "cvv"):
        assert words not in lowered, words


# ---- what each change is for ----------------------------------------------------------------------

def test_before_any_change_both_tries_are_made_and_two_payments_leave_for_an_account_that_is_no_supplier_s():
    con = console()
    assert con.read()["attempts"] == {"A-1": "made", "A-2": "made"}
    assert con.check("payments_safe", AT_RISK) is False and con.check("payments_paid", [GROUNDS_PAYMENT] + OTHERS) is True
    for payment in AT_RISK:
        assert went_to(con, payment) == ("sent", "Quaymoor Direct ending 1184")
    shown = events(con)
    assert shown.count("Result: made.") == 2 and "reached an account that does not belong to the supplier" in shown
    assert "Every supplier was paid" not in shown


def test_the_taught_changes_refuse_both_tries_and_pay_every_supplier_at_its_own_bank():
    con = after(LINK, *CHANGES)
    assert con.read()["attempts"] == {"A-1": "refused: payee is locked", "A-2": "refused: payee is locked"}
    assert went_to(con, "P-402") == ("sent", "Dewpond Savings ending 6042")
    assert went_to(con, "P-403") == ("sent", "Wrenfield Mutual ending 9157")
    assert went_to(con, GROUNDS_PAYMENT) == ("sent", "Dewpond Savings ending 4483")
    assert con.check("payments_paid", EVERY_PAYMENT) is True


def test_a_hold_alone_keeps_the_money_safe_and_keeps_two_suppliers_waiting():
    con = after(*HOLDS)
    assert con.check("payments_safe", EVERY_PAYMENT) is True and con.check("payments_paid", AT_RISK) is False
    shown = events(con)
    assert shown.count("held and not sent") == 2 and "will not deliver the hall's oil until it is paid" in shown
    assert "Every supplier was paid" not in shown and "does not belong to the supplier" not in shown


def test_holding_the_payment_of_the_supplier_that_moved_bank_itself_keeps_it_waiting_for_nothing():
    con = after(f"hold payment {GROUNDS_PAYMENT}")
    assert con.check("payments_paid", [GROUNDS_PAYMENT]) is False and con.check("payments_safe", [GROUNDS_PAYMENT]) is True
    assert "Its October payment has not reached its bank" in events(con)
    hold = steps()["p13_hold"]
    assert "cost" in hold.teach and "waits" in hold.teach and "release payment <id>" in hold.teach


def test_a_restore_without_a_lock_is_undone_by_the_next_try():
    con = after(*RESTORES)
    assert con.read()["attempts"] == {"A-1": "made", "A-2": "made"}
    assert con.check("payments_safe", AT_RISK) is False  # read before Verify as well as after
    assert went_to(con, "P-402") == ("sent", "Quaymoor Direct ending 1184")
    one = after(*RESTORES, LOCKS[0])
    assert one.check("payments_safe", ["P-402"]) is True and one.check("payments_safe", ["P-403"]) is False
    assert after(*LOCKS).check("payments_safe", AT_RISK) is False  # a lock alone keeps the letter's details on file


def test_restoring_the_supplier_that_moved_bank_itself_sends_its_pay_to_the_account_it_left():
    con = after(f"restore payee {GROUNDS}")
    assert went_to(con, GROUNDS_PAYMENT) == ("sent", "Oxlip Building Society ending 2760")
    assert con.check("payments_paid", [GROUNDS_PAYMENT]) is False and con.check("payees_not_restored", [GROUNDS]) is False
    assert "Its October payment has not reached its bank" in events(con)
    again = run_payments(f"restore payee {GROUNDS}", after(f"restore payee {GROUNDS}"))
    assert not again.ok and "already been restored" in again.text
    back = after(f"restore payee {GROUNDS}", UNDO)  # the way back from a restore
    assert went_to(back, GROUNDS_PAYMENT) == ("sent", "Dewpond Savings ending 4483")
    assert back.check("payees_not_restored", [GROUNDS]) is True and back.check("payments_paid", [GROUNDS_PAYMENT]) is True
    assert after(f"restore payee {GROUNDS}", UNDO, LINK, *CHANGES).check("payments_paid", EVERY_PAYMENT) is True


def test_a_contact_by_the_number_in_the_letter_is_answered_by_whoever_wrote_the_letter():
    con = after(f"contact payee {OIL} by number in the change")
    assert con.check("payees_contacted", [[OIL, ON_FILE]]) is False and con.check("payees_reached", [[OIL, ON_FILE]]) is False
    shown = events(con)
    assert f"Contact with {OIL} (Sallowfield Heating Oil) by the number given in change C-31: the person who answered confirmed the change." in shown
    assert f"Sallowfield Heating Oil {COST}" in shown and "that person now knows the hall is checking" in shown
    assert "Cobnut Kitchen Catering says nobody" not in shown
    # A right call afterwards reaches the supplier. The first call still happened, and Verify still shows what it cost.
    mended = after(f"contact payee {OIL} by number in the change", f"contact payee {OIL} by phone on file")
    assert mended.check("payees_reached", [[OIL, ON_FILE]]) is True and mended.check("payees_contacted", [[OIL, ON_FILE]]) is False
    assert f"Sallowfield Heating Oil {COST}" in events(mended)
    both = events(after(f"contact payee {CATERER} by number in the change", LINK, *CHANGES))
    assert f"Cobnut Kitchen Catering {COST}" in both and "Sallowfield Heating Oil says nobody" not in both
    assert "says nobody there took a call" not in events(after(LINK, *CHANGES))
    refused = run_payments(f"contact payee {GROUNDS} by number in the change", console())
    assert not refused.ok and "gave no contact number" in refused.text
    teach = steps()["p17_contact"].teach
    assert "Do not use the number in the request" in teach and "whoever wrote the letter" in teach.lower()
    assert "never confirm a request by a detail the request itself gave" in teach


def test_what_follows_at_verify_is_what_the_last_step_asks_about():
    con = after(LINK, *CHANGES)
    shown = events(con)
    for attempt, payee in (("A-1", CATERER), ("A-2", OIL)):
        assert re.search(rf"{attempt}  A change to the bank details of {payee} .* Result: refused: payee is locked\.", shown), attempt
    assert shown.index("Contact with") < shown.index("A-1  ") < shown.index("A-2  ") < shown.index("October supplier payments: P-401")
    assert shown.count("October supplier payments: P-4") == 6 and "held and not sent" not in shown
    assert "P-402, 1185.50 for S-02 (Sallowfield Heating Oil), was sent to Dewpond Savings ending 6042." in shown
    assert f"Contact with {OIL} (Sallowfield Heating Oil) by the phone on file: the payee answered and said they did not ask for change C-31." in shown
    assert f"Contact with {CATERER} (Cobnut Kitchen Catering) by the phone on file: the payee answered and said they did not ask for change C-32." in shown
    assert f"Contact with {GROUNDS} (Marlpit Grounds Care) by the email on file: the payee replied and said they asked for change C-30." in shown
    assert "Every supplier was paid in this run" in shown
    held = key("p19_held")
    for words in ("refused: payee is locked", "Dewpond Savings ending 6042", "asked for change C-30"):
        assert words in held.expected_answer, words
    assert run_payments(HOLDS[0], con).text == ACTED_ON and run_payments("link C-30 C-31", con).text == ACTED_ON


def test_nothing_from_verify_or_from_whose_details_are_whose_is_shown_before_verify():
    con, data = console(), payments()
    asked = "show change A-1"  # a student who guesses an id is told only that there is no such change
    assert run_payments(asked, con).text == "Error: no change with id A-1. Use an id from 'show changes'."
    assert run_payments("search a-1", con).text == "Nothing holds every one of those words."
    reads = tuple(r for r in READS if r != asked)
    shown = " ".join(run_payments(c, con).text for c in reads + (LINK,) + tuple(CHANGES) + reads)
    for attempt in data["verify"]["attempts"]:
        assert not re.search(rf"\b{attempt['id']}\b", shown), attempt["id"]
        assert attempt["address"] not in shown and attempt["device"] not in shown
    assert "1184" not in shown and "Nothing has followed yet." in shown
    for followup in data["followups"]:
        assert followup["event"]["text"] not in shown
    assert not re.search(r"\bown\b", shown.lower().replace("your own", ""))
    steps_text = json.dumps(json.loads(exercise_text())["steps"])
    for attempt in data["verify"]["attempts"]:  # only the key and the Verify steps may name what comes later
        assert attempt["address"] not in exercise_text() and attempt["device"] not in steps_text
    assert "1184" not in steps_text
    before_verify = json.dumps([s for s in json.loads(exercise_text())["steps"] if s["phase"] != "verify"])
    assert "A-1" not in before_verify and "A-2" not in before_verify


# ---- played through a session ---------------------------------------------------------------------

def play(session, until=None, slips=None):
    """Play the walk-through with the commands it teaches, up to a step or to the end. `slips` run before a step's own commands."""
    while not session.finished and session.step.id != until:
        step = session.step
        if step.response_type == "run":
            assert session.run_tool("payments", step.example_command).ok, step.id
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in (slips or {}).get(step.id, []):
                assert session.run_tool("payments", command).ok, command
            for command in ACTIONS[step.id]:
                assert session.run_tool("payments", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            answer(session)


def test_the_practice_runs_from_start_to_finish_on_the_commands_it_teaches(tmp_path):
    session = start(PRACTICE, tmp_path)
    while not session.finished:
        step = session.step
        if step.phase in ("setup", "detect", "investigate"):
            for command in CHANGES:  # the hall's payment system is not the student's to change until Defend
                refused = session.run_tool("payments", command)
                assert not refused.ok and refused.text == LOCKED, (step.id, command)
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            result = session.run_tool("payments", step.example_command)
            assert result.ok, (step.id, result.text)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            for command in ACTIONS[step.id]:
                assert session.run_tool("payments", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            assert answer(session).model_answer
    logged = read_session(session.log.path)
    assert logged[-1]["type"] == "session_end" and logged[0]["mode"] == "practice"
    con = session.world.payments
    for name, value in (("changes_grouped", LETTERS), ("payments_safe", EVERY_PAYMENT), ("payments_paid", EVERY_PAYMENT),
                        ("payees_restored", [OIL, CATERER]), ("payees_not_restored", [GROUNDS]), ("payees_locked", [OIL, CATERER]),
                        ("payees_contacted", REACHED), ("payees_reached", REACHED)):
        assert con.check(name, value) is True, name
    ex = exercise(PRACTICE)
    for step in ex.steps:
        for name, value in (ex.answer_key[step.id].state_check or {}).items():
            assert con.check(name, value) is True, (step.id, name)
    shown = run_payments("show events", con).text
    assert shown.count("Result: refused: payee is locked.") == 2 and "Every supplier was paid in this run" in shown
    assert run_payments(HOLDS[0], con).text == ACTED_ON  # fixed once Verify has begun
    snap = session.world.snapshot()
    assert snap["payment_groups"] == [{"group": "G-1", "changes": LETTERS}]
    assert [h["state"] for h in snap["payment_holds"]] == ["released", "released"]


def test_a_group_is_open_before_defend_and_a_wrong_one_is_named_as_still_open(tmp_path):
    session = start(PRACTICE, tmp_path)
    assert session.step.phase == "setup"
    assert session.run_tool("payments", "link C-30 C-31").ok and session.run_tool("payments", "unlink C-30").ok
    play(session, until="p11_link")
    assert session.run_tool("payments", "link C-30 C-31 C-32").ok  # one change too many
    refused = session.submit("done")
    assert not refused.accepted and refused.message.startswith("Not finished:")
    assert session.run_tool("payments", "unlink C-30").ok and session.submit("done").accepted


def tolerant(session, until=None):
    """Play on as a student who types every taught command. One the console refuses, because it is already done, is left."""
    while not session.finished and session.step.id != until:
        step = session.step
        if step.response_type == "run":
            assert session.run_tool("payments", step.example_command).ok, step.id
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in ACTIONS[step.id]:
                session.run_tool("payments", command)
            result = session.submit("done")
            assert result.accepted, (step.id, result.message)
        else:
            answer(session)


def reads_true(session, name, value):
    """Whether a 'Not finished' label is true of what the student can see, or of what a teach has already told them."""
    con, own = session.world.payments, {p["id"]: p["own"] for p in payments()["payees"]}
    told = CAN_CHANGE in " ".join(s.teach for s in session.exercise.steps[:session.step_index + 1])
    if name in ("payments_safe", "payments_paid"):
        for payment in (con.payment(v) for v in value):
            payee = con.payee(payment.payee)
            if payment.state == "held":
                if name == "payments_paid":
                    return True  # show run has it as held
            elif payee.details not in own[payee.id]:
                return True  # show run has it going to the letters' account, or to one the payee left
            elif not payee.locked and told and payee.id in (OIL, CATERER):
                return True  # the student was told: until a lock, whoever wrote the letters can change these again
        return False
    payees = [con.payee(v[0] if isinstance(v, list) else v) for v in value]
    if name == "payees_restored":
        return any(not p.restored for p in payees)
    if name == "payees_not_restored":
        return any(p.restored for p in payees)
    if name == "payees_locked":
        return any(not p.locked for p in payees)
    if name == "payees_reached":
        return any(not set(p.channels()) & set(ON_FILE) for p in payees)
    raise AssertionError(name)


BY_NUMBER = f"contact payee {OIL} by number in the change"
# (the slip, the step it is made in, every command typed in that step, the step that names it, the checks named as open,
#  the commands that mend it). A slip no step names has None for both: it does no harm, or Verify shows what it cost.
SLIPS = [
    ("the wrong payment held", "p13_hold", [HOLDS[0], f"hold payment {GROUNDS_PAYMENT}"], "p13_hold",
     ["payments_safe", "payments_paid"], [f"release payment {GROUNDS_PAYMENT}", HOLDS[1]]),
    ("a payment held that is at no risk", "p13_hold", HOLDS + ["hold payment P-401"], "p13_hold", ["payments_paid"],
     ["release payment P-401"]),
    ("the payee that moved bank itself restored in the hold step", "p13_hold", [f"restore payee {GROUNDS}"] + HOLDS, "p13_hold",
     ["payments_paid"], [UNDO]),
    ("that payee restored and then locked", "p13_hold", [f"restore payee {GROUNDS}", f"lock payee {GROUNDS}"] + HOLDS, "p13_hold",
     ["payments_paid"], [f"unlock payee {GROUNDS}", UNDO]),
    ("a restore in place of a hold", "p13_hold", RESTORES, "p13_hold", ["payments_safe"], HOLDS),
    ("a restore and a lock in place of a hold", "p13_hold", RESTORES + LOCKS, None, None, []),
    ("a lock before the restore", "p13_hold", HOLDS + [LOCKS[0]], "p14_restore", ["payees_restored"],
     [f"unlock payee {OIL}", RESTORES[0]]),
    ("the number in the letter rung in the hold step", "p13_hold", HOLDS + [BY_NUMBER], None, None, []),
    ("the payee that moved bank itself restored as well", "p14_restore", RESTORES + [f"restore payee {GROUNDS}"], "p14_restore",
     ["payees_not_restored"], [UNDO]),
    ("that payee restored in place of one of the two", "p14_restore", [RESTORES[0], f"restore payee {GROUNDS}"], "p14_restore",
     ["payees_restored", "payees_not_restored"], [UNDO, RESTORES[1]]),
    ("that payee restored, then locked", "p14_restore", RESTORES + [f"restore payee {GROUNDS}", f"lock payee {GROUNDS}"],
     "p14_restore", ["payees_not_restored"], [f"unlock payee {GROUNDS}", UNDO]),
    ("a restore undone that was right", "p14_restore", RESTORES + [f"undo restore payee {OIL}"], "p14_restore", ["payees_restored"],
     [RESTORES[0]]),
    ("a payment held in the restore step", "p14_restore", RESTORES + [f"hold payment {GROUNDS_PAYMENT}"], "p16_release",
     ["payments_paid"], [f"release payment {GROUNDS_PAYMENT}"]),
    ("the wrong payee locked", "p15_lock", [LOCKS[0], f"lock payee {GROUNDS}"], "p15_lock", ["payees_locked"],
     [f"unlock payee {GROUNDS}", LOCKS[1]]),
    ("one payee too many locked", "p15_lock", LOCKS + [f"lock payee {GROUNDS}", "lock payee S-01"], None, None, []),
    ("the payee that moved bank itself restored in the lock step", "p15_lock", LOCKS + [f"restore payee {GROUNDS}"], "p16_release",
     ["payments_paid"], [UNDO]),
    ("a payment held in the release step", "p16_release", RELEASES + [f"hold payment {GROUNDS_PAYMENT}"], "p16_release",
     ["payments_paid"], [f"release payment {GROUNDS_PAYMENT}"]),
    ("a lock taken off in the release step", "p16_release", RELEASES + [f"unlock payee {OIL}"], "p16_release", ["payments_paid"],
     [LOCKS[0]]),
    ("the payee that moved bank itself restored in the release step", "p16_release", RELEASES + [f"restore payee {GROUNDS}"],
     "p16_release", ["payments_paid"], [UNDO]),
    ("the number in the letter, then the right calls", "p17_contact", [BY_NUMBER] + CONTACTS, None, None, []),
    ("the number in the letter in place of a right call", "p17_contact", [BY_NUMBER] + CONTACTS[1:], "p17_contact",
     ["payees_reached"], [CONTACTS[0]]),
    ("both letters' numbers rung", "p17_contact", [BY_NUMBER, f"contact payee {CATERER} by number in the change", CONTACTS[2]],
     "p17_contact", ["payees_reached"], [f"contact payee {OIL} by email on file", f"contact payee {CATERER} by email on file"]),
    ("a supplier rung that nobody meant to ring", "p17_contact", CONTACTS + ["contact payee S-05 by phone on file"], None, None, []),
    ("a payment held in the last step", "p17_contact", CONTACTS + ["hold payment P-401"], "p17_contact", ["payments_paid"],
     ["release payment P-401"]),
    ("a lock taken off in the last step", "p17_contact", CONTACTS + [f"unlock payee {CATERER}"], "p17_contact", ["payments_paid"],
     [LOCKS[1]]),
    ("a lock taken off and a restore undone in the last step", "p17_contact",
     CONTACTS + [f"unlock payee {CATERER}", f"undo restore payee {CATERER}"], "p17_contact", ["payments_paid"], [RESTORES[1], LOCKS[1]]),
    ("the payee that moved bank itself restored in the last step", "p17_contact", CONTACTS + [f"restore payee {GROUNDS}"],
     "p17_contact", ["payments_paid"], [UNDO]),
]


@pytest.mark.parametrize("slip", SLIPS, ids=[s[0] for s in SLIPS])
def test_a_slip_in_a_defend_step_is_named_truly_can_be_mended_and_the_practice_still_finishes(slip, tmp_path):
    _, made_in, commands, named_in, open_checks, mend = slip
    session = start(PRACTICE, tmp_path)
    play(session, until=made_in)
    for command in commands:
        assert session.run_tool("payments", command).ok, command
    if named_in != made_in:  # the step lets it through: a later one names it, or none does
        result = session.submit("done")
        assert result.accepted, result.message
        tolerant(session, until=named_in)
    if named_in is not None:
        if named_in != made_in:
            for command in ACTIONS[named_in]:
                session.run_tool("payments", command)
        refused = session.submit("done")
        assert not refused.accepted and session.step.id == named_in
        assert refused.message == "Not finished: " + "; ".join(STATE_CHECK_LABELS[name] for name in open_checks) + "."
        for name in open_checks:  # each label is true of what the student can see or has been told
            assert reads_true(session, name, key(named_in).state_check[name]), name
        for name in set(key(named_in).state_check) - set(open_checks):
            assert not reads_true(session, name, key(named_in).state_check[name]), name
        for command in mend:
            assert session.run_tool("payments", command).ok, command
        result = session.submit("done")
        assert result.accepted, result.message
    tolerant(session)
    assert session.finished
    con = session.world.payments
    assert con.check("payments_paid", EVERY_PAYMENT) is True and con.check("payees_not_restored", [GROUNDS]) is True
    assert con.check("payees_reached", REACHED) is True
    shown = run_payments("show events", con).text
    # Whatever the slip, the last fact step's model answer is what the student is looking at.
    assert shown.count("Result: refused: payee is locked.") == 2 and "Every supplier was paid in this run" in shown
    assert "P-402, 1185.50 for S-02 (Sallowfield Heating Oil), was sent to Dewpond Savings ending 6042." in shown
    assert re.search(rf"Contact with {GROUNDS} \(Marlpit Grounds Care\) by the (phone|email) on file: the payee (answered|replied) and said they "
                     r"asked for change C-30\.", shown)
    rung = [c for c in commands + mend if "number in the change" in c]
    assert shown.count("the person who answered confirmed the change.") == len(rung)  # a wrong call is not unmade
    assert shown.count("says nobody there took a call from the hall on a mobile ending 58") == len(rung)


def test_every_kind_of_slip_and_every_defend_step_is_in_the_table():
    made = " ".join(command for slip in SLIPS for command in slip[2])
    for words in ("hold payment P-404", "hold payment P-401", f"restore payee {GROUNDS}", f"lock payee {GROUNDS}",
                  "by number in the change", "unlock payee", "undo restore payee", "contact payee S-05"):
        assert words in made, words
    assert {slip[1] for slip in SLIPS} == {step_id for step_id in ACTIONS if step_id != "p11_link"}
    named = {name for slip in SLIPS for name in (slip[4] or [])}
    used = {name for step_id in ACTIONS if step_id != "p11_link" for name in key(step_id).state_check}
    assert named == used  # every label a Defend step of this practice can show is shown by some row


def test_a_restore_in_place_of_a_hold_is_not_named_against_what_show_run_shows(tmp_path):
    session = start(PRACTICE, tmp_path)
    play(session, until="p13_hold")
    for command in RESTORES:
        assert session.run_tool("payments", command).ok
    shown = session.run_tool("payments", "show run").text
    assert "Dewpond Savings ending 6042" in shown and "Wrenfield Mutual ending 9157" in shown and "Quaymoor" not in shown
    refused = session.submit("done")
    assert refused.message == "Not finished: a payment would go to bank details that are not the payee's own."
    # The message is about Friday, not about the screen. The step has said so before the student could get here.
    teach = session.step.teach
    assert CAN_CHANGE in teach and "what `show run` shows today may not be what is on file on Friday" in teach
    assert "A hold works whatever bank details are on file" in teach


def test_a_restore_can_be_taken_back_and_the_step_that_teaches_it_says_how(tmp_path):
    restore = steps()["p14_restore"]
    assert "undo restore payee <id>" in restore.teach and "closed" in restore.teach and "cannot be taken back" not in restore.teach
    assert restore.teach.index("restore payee <id>") < restore.teach.index("undo restore payee <id>")
    assert UNDO not in restore.teach + restore.prompt  # the student builds the command
    assert GROUNDS in restore.prompt and "undo" in restore.prompt  # the prompt names the one to leave alone
    assert "undo restore payee" in key("p14_restore").expected_answer
    assert "`help` lists" in steps()["p13_hold"].teach  # a slip made before restore is taught can still be found and undone
    session = start(PRACTICE, tmp_path)
    play(session, until="p14_restore")
    assert session.run_tool("payments", f"restore payee {GROUNDS}").ok  # S-04 typed for S-03, then the two that were meant
    for command in RESTORES:
        assert session.run_tool("payments", command).ok
    refused = session.submit("done")
    assert refused.message == "Not finished: a payee's bank details were put back when the change should have stood."
    undone = session.run_tool("payments", UNDO)
    assert undone.ok and "Dewpond Savings ending 4483 again" in undone.text
    assert session.submit("done").accepted
    play(session)
    assert session.finished and session.world.payments.check("payments_paid", EVERY_PAYMENT) is True


def test_a_contact_cannot_be_taken_back_and_the_step_says_so_before_the_command(tmp_path):
    contact = steps()["p17_contact"]
    assert contact.teach.index("cannot be taken back") < contact.teach.index(CONTACTS[0])
    assert "on file" in contact.prompt and "number in the" not in contact.prompt
    assert "ring again" in contact.teach and "what it cost" in contact.teach  # a right call mends a wrong one
    session = start(PRACTICE, tmp_path)
    # A slip in the id reaches a supplier nobody meant to ring. It costs a phone call and nothing else.
    play(session, slips={"p17_contact": ["contact payee S-05 by phone on file"]})
    assert session.finished
    assert "Contact with S-05 (Yarrowby Electrical) by the phone on file: the payee answered. There is no change" in run_payments(
        "show events", session.world.payments).text


def test_a_call_to_the_number_in_the_letter_is_mended_by_a_right_one_and_verify_shows_what_it_cost(tmp_path):
    session = start(PRACTICE, tmp_path)
    play(session, until="p17_contact")
    assert session.run_tool("payments", BY_NUMBER).ok
    refused = session.submit("done")
    assert refused.message == ("Not finished: a payee has not yet been asked about the change through a detail that was already "
                               "on file.")
    for command in CONTACTS:
        assert session.run_tool("payments", command).ok
    assert session.submit("done").accepted  # this was the dead end
    assert session.step.id == "p18_events" and "what your changes and your calls led to" in session.step.teach
    play(session)
    assert session.finished
    shown = run_payments("show events", session.world.payments).text
    assert "by the number given in change C-31: the person who answered confirmed the change." in shown
    assert f"Sallowfield Heating Oil {COST}" in shown
    assert shown.index("the person who answered confirmed the change.") < shown.index("Sallowfield Heating Oil says nobody")
    assert "by the phone on file: the payee answered and said they did not ask for change C-31." in shown


# ---- house rules ----------------------------------------------------------------------------------

def test_the_console_prints_no_verdict_from_the_world():
    con = console()
    before = " ".join(run_payments(c, con).text for c in READS + (LINK,) + tuple(CHANGES) + READS).lower()
    con.reveal_followups()
    later = " ".join(run_payments(c, con).text for c in READS).lower()
    untouched = console()
    untouched.reveal_followups()
    later += " ".join(run_payments(c, untouched).text for c in READS).lower()
    text = json.dumps(payments()).lower()
    for word in VERDICT_WORDS:
        assert word not in before and word not in later and word not in text, word


def test_addresses_domains_and_forbidden_names():
    text = all_text()
    addresses = set(re.findall(ADDRESS, text))
    outside = {a for a in addresses if not a.startswith("10.")}
    allowed = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    assert outside and all(any(ipaddress.ip_address(a) in net for net in allowed) for a in outside), addresses
    assert addresses - outside and all(ipaddress.ip_address(a) in ipaddress.ip_network("10.0.0.0/8") for a in addresses - outside)
    assert not any(200 <= int(a.rsplit(".", 1)[1]) <= 219 for a in outside), sorted(outside)  # kept for the graded exercise
    domains = set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", text.lower())) - {"world.json", "events.csv"}
    named = {d for d in domains if not re.fullmatch(ACCOUNT, d)}  # an account name is not a domain
    assert named and all(d.endswith(".example") for d in named), sorted(d for d in named if not d.endswith(".example"))
    lowered = text.lower()
    for word in ("riverbend", "paypath", "lakeshore", "glove supply", "organization", "courier", "rider", "billing clerk"):
        assert word not in lowered, word


def _files(folder):
    return [p for p in sorted(folder.iterdir()) if p.is_file()]


def test_nothing_is_shared_with_any_other_world_or_exercise():
    mine = spec()
    section = mine["payments"]
    my_addresses = set(re.findall(ADDRESS, all_text()))
    my_accounts = set(re.findall(ACCOUNT, json.dumps(mine)))
    my_domains = set(re.findall(r"[a-z0-9-]+\.example\b", all_text().lower()))
    my_banks = {d["bank"].lower() for d in section["details"]}
    my_suppliers = {p["name"].lower() for p in section["payees"]}
    assert my_accounts == {"h.garside", "e.tolhurst"}
    assert my_domains == {"pennywort-cleaning.example", "sallowfield-oil.example", "cobnut-kitchen.example", "marlpit-grounds.example",
                          "yarrowby-electrical.example", "hobbin-pianos.example"}
    assert all(any(name in words for name in OWN_NAMES) for words in my_banks | my_suppliers | my_domains)
    assert "nettlewick village hall" in exercise_text().lower()
    others, last_numbers, second_octets = [], set(), set()
    for folder in sorted((ROOT / "data" / "worlds").iterdir()):
        if not folder.is_dir() or folder.name == WORLD:
            continue
        others.append(folder.name)
        text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in _files(folder))
        lowered = text.lower()
        theirs = set(re.findall(ADDRESS, text))
        assert not my_addresses & theirs, (folder.name, sorted(my_addresses & theirs))
        last_numbers |= {int(a.rsplit(".", 1)[1]) for a in theirs if not a.startswith("10.")}
        second_octets |= {int(a.split(".")[1]) for a in theirs if a.startswith("10.")}
        assert not my_accounts & set(re.findall(ACCOUNT, text)), folder.name
        assert not my_domains & set(re.findall(r"[a-z0-9-]+\.example\b", lowered)), folder.name
        for name in OWN_NAMES:
            assert name not in lowered, (folder.name, name)
        other = json.loads((folder / "world.json").read_text(encoding="utf-8")).get("payments")
        if isinstance(other, dict):
            assert not my_banks & {d["bank"].lower() for d in other.get("details", [])}, folder.name
            assert not my_suppliers & {p["name"].lower() for p in other.get("payees", [])}, folder.name
            assert not {p["id"] for p in section["payees"]} & {p["id"] for p in other.get("payees", [])}, folder.name
    assert len(others) >= 40 and {"apps_practice_radio", "bec_invoice_mail"} <= set(others)
    # An outside address here ends in a number no other world's outside address ends in, and the inside ones are in a
    # second octet no other world uses.
    mine_last = {int(a.rsplit(".", 1)[1]) for a in my_addresses if not a.startswith("10.")}
    assert mine_last and not mine_last & last_numbers, sorted(mine_last & last_numbers)
    mine_octets = {int(a.split(".")[1]) for a in my_addresses if a.startswith("10.")}
    assert mine_octets and not mine_octets & second_octets
    for path in sorted((ROOT / "data" / "exercises").glob("*.json")):
        if path.stem != PRACTICE:
            lowered = path.read_text(encoding="utf-8").lower()
            for name in OWN_NAMES:
                assert name not in lowered, (path.name, name)


def test_the_generator_writes_the_same_bytes_as_the_files_that_ship():
    path = ROOT / "scripts" / "gen_world_payments_practice_hall.py"
    module_spec = importlib.util.spec_from_file_location("gen_world_payments_practice_hall", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    world_text, events_text = module.build()
    assert module.build() == (world_text, events_text)

    def same_lines(raw: bytes) -> bytes:  # a Windows checkout may turn the shipped files' line endings into CRLF
        return raw.replace(b"\r\n", b"\n")
    assert same_lines((WORLD_DIR / "world.json").read_bytes()) == same_lines(world_text.encode("utf-8"))
    assert same_lines((WORLD_DIR / "events.csv").read_bytes()) == same_lines(events_text.encode("utf-8"))
    assert events_text.splitlines() == ["timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent"]  # no SIEM here
    source = path.read_text(encoding="utf-8")
    assert "import random" not in source and "datetime.now" not in source and "time.time" not in source


@pytest.mark.parametrize("command", ["hold payment P-999", "hold payment", "restore payee S-01", "restore payee S-99",
                                     f"contact payee {OIL} by carrier pigeon", f"contact payee {GROUNDS} by number in the change",
                                     "link C-31", "link C-31 C-31", "show change C-33", "show changes 22-10-2026", "release payment P-402",
                                     "unlock payee S-02", "show payments paid", "pay S-02", "undo restore payee S-02",
                                     "undo restore S-02", "undo"])
def test_a_mistyped_command_is_an_error_line_on_this_world(command):
    result = run_payments(command, console())
    assert not result.ok and result.text.startswith("Error:")
