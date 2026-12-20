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
    assert key("p14_restore").state_check == {"payees_restored": [OIL, CATERER]}
    assert key("p15_lock").state_check == {"payees_locked": [OIL, CATERER]}
    assert key("p16_release").state_check == {"payments_paid": AT_RISK}
    assert key("p17_contact").state_check == {"payees_contacted": [[OIL, [PHONE, EMAIL]], [CATERER, [PHONE, EMAIL]],
                                                                   [GROUNDS, [PHONE, EMAIL]]]}
    con = after(LINK, *CHANGES)
    for step_id in ACTIONS:
        for name, value in key(step_id).state_check.items():
            if step_id != "p13_hold":  # the holds are released again two steps later, on purpose
                assert con.check(name, value) is True, (step_id, name)
    assert con.check("payments_safe", EVERY_PAYMENT) is True and con.check("payments_paid", EVERY_PAYMENT) is True
    assert con.check("payees_not_restored", [GROUNDS]) is True


FACTS = {
    "p03_on_file": (["Quaymoor Direct ending 7306, and the phone was confirmed on 2025-11-04",
                     "it is paid at quaymoor direct, 7306. phone last confirmed 4 Nov 2025",
                     "last confirmed 04/11/2025; the bank now is Quaymoor (7306)",
                     "4th of November 2025. Bank: quaymoor direct ending 7306",
                     "November 4, 2025 - Quaymoor 7306"],
                    ["Dewpond Savings ending 6042, confirmed 2025-11-04", "Quaymoor Direct ending 7306, confirmed 2026-02-17",
                     "Quaymoor Direct 7306, confirmed 14 Nov 2025"]),
    "p06_read": (["e.tolhurst made it, by email request, and the request gave a mobile ending 58",
                  "The hall clerk. It came as an emailed letter. A mobile ending fifty-eight.",
                  "channel: email request; contact: mobile ending 58; made by E.Tolhurst",
                  "Tolhurst, e-mail, 58"],
                 ["h.garside by phone, no number", "e.tolhurst by email request, a mobile ending 14", "the clerk, by email"]),
    "p08_pattern": (["P-402 and P-403", "p-403, p-402", "payments P-403 and P-402", "P-402 (S-02) and P-403 (S-03)"],
                    ["P-402", "P-404 and P-403", "S-02 and S-03", "P-4020 and P-4030"]),
    "p10_share": (["both go to Quaymoor Direct ending 7306 and both gave a mobile ending 58",
                   "the same contact number, a mobile ending 58, and the same new account, 7306",
                   "a mobile ending fifty-eight; quaymoor direct",
                   "QUAYMOOR DIRECT ENDING 7306 / MOBILE ENDING 58"],
                  ["both came by email request", "Quaymoor Direct ending 7306", "a mobile ending 58", "7306 and a mobile ending 14"]),
    "p12_own": (["by phone, and the treasurer rang back the landline on file first",
                 "Phone. h.garside rang the supplier back on the landline on file.",
                 "the treasurer called back on the number on file; channel phone",
                 "it was a phone request and she rang the landline on file"],
                ["by email request, from a letter", "phone", "the clerk made it from a letter"]),
    "p19_held": (["both were refused because the payee is locked. P-402 went to Dewpond Savings ending 6042. S-04 said they asked for change C-30",
                  "A-1 and A-2: refused. P-402: dewpond savings 6042. S-04 said it asked for the change",
                  "The payees were locked so both tries failed; sent to Dewpond 6042; Marlpit said they asked for it",
                  "refused: payee is locked / 6042 / they asked for change C-30"],
                 ["they all went through", "both were made and P-402 went to Quaymoor Direct ending 1184",
                  "refused, and P-402 went to Dewpond 6042"]),
}


@pytest.mark.parametrize("step_id", sorted(FACTS))
def test_a_fact_step_takes_the_ways_a_student_would_write_its_answer_and_no_wrong_one(step_id):
    accepted, refused = FACTS[step_id]
    assert steps()[step_id].response_type == "fact"
    for text in accepted:
        assert answer_matches(text, key(step_id)), text
        assert answer_matches(text.upper(), key(step_id)) and answer_matches(text.lower(), key(step_id)), text
    for text in refused:
        assert not answer_matches(text, key(step_id)), text


def test_every_fact_step_has_other_phrasings_tested_and_its_answer_is_what_the_console_shows():
    assert sorted(FACTS) == sorted(s.id for s in exercise(PRACTICE).steps if s.response_type == "fact")
    con = console()
    page = run_payments(f"show payee {OIL}", con).text
    assert "Bank details now: Quaymoor Direct ending 7306" in page and "the landline ending 14 (last confirmed 2025-11-04)" in page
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
    assert not again.ok and "already been restored" in again.text  # the engine has no way back from a restore


def test_a_contact_by_the_number_in_the_letter_is_answered_by_whoever_wrote_the_letter():
    con = after(f"contact payee {OIL} by number in the change")
    assert con.check("payees_contacted", [[OIL, [PHONE, EMAIL]]]) is False
    assert f"Contact with {OIL} (Sallowfield Heating Oil) by the number given in change C-31: the person who answered confirmed the change." in events(con)
    refused = run_payments(f"contact payee {GROUNDS} by number in the change", console())
    assert not refused.ok and "gave no contact number" in refused.text
    teach = steps()["p17_contact"].teach
    assert "Do not use the number in the request" in teach and "whoever wrote the letter" in teach.lower()


def test_what_follows_at_verify_is_what_the_last_step_asks_about():
    con = after(LINK, *CHANGES)
    shown = events(con)
    for attempt, payee in (("A-1", CATERER), ("A-2", OIL)):
        assert re.search(rf"{attempt}  A change to the bank details of {payee} .* Result: refused: payee is locked\.", shown), attempt
    assert shown.index("A-1  ") < shown.index("A-2  ") < shown.index("October supplier payments: P-401")
    assert shown.count("October supplier payments: P-4") == 6 and "held and not sent" not in shown
    assert "P-402, 1185.50 for S-02 (Sallowfield Heating Oil), was sent to Dewpond Savings ending 6042." in shown
    assert f"Contact with {OIL} (Sallowfield Heating Oil) by the phone on file: the payee answered and said they did not ask for change C-31." in shown
    assert f"Contact with {CATERER} (Cobnut Kitchen Catering) by the phone on file: the payee answered and said they did not ask for change C-32." in shown
    assert f"Contact with {GROUNDS} (Marlpit Grounds Care) by the email on file: the payee answered and said they asked for change C-30." in shown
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
                        ("payees_contacted", [[OIL, [PHONE, EMAIL]], [CATERER, [PHONE, EMAIL]], [GROUNDS, [PHONE, EMAIL]]])):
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


def test_holding_the_wrong_payment_is_named_and_can_be_put_right(tmp_path):
    session = start(PRACTICE, tmp_path)
    play(session, until="p13_hold")
    assert session.run_tool("payments", HOLDS[0]).ok and session.run_tool("payments", f"hold payment {GROUNDS_PAYMENT}").ok  # P-404 for P-403
    refused = session.submit("done")
    assert not refused.accepted and "a payment would go to bank details that are not the payee's own" in refused.message
    assert "a payee who is owed a payment in this run would not get it" in refused.message
    assert session.run_tool("payments", f"release payment {GROUNDS_PAYMENT}").ok and session.run_tool("payments", HOLDS[1]).ok
    assert session.submit("done").accepted
    play(session)
    assert session.finished and session.world.payments.check("payments_paid", EVERY_PAYMENT) is True


def test_locking_the_wrong_payee_can_be_put_right(tmp_path):
    session = start(PRACTICE, tmp_path)
    play(session, until="p15_lock")
    assert session.run_tool("payments", LOCKS[0]).ok and session.run_tool("payments", f"lock payee {GROUNDS}").ok
    refused = session.submit("done")
    assert not refused.accepted and "a payee's bank details can still be changed" in refused.message
    assert session.run_tool("payments", f"unlock payee {GROUNDS}").ok and session.run_tool("payments", LOCKS[1]).ok
    assert session.submit("done").accepted
    play(session)
    assert session.finished and session.world.payments.check("payments_paid", EVERY_PAYMENT) is True


def test_a_restore_cannot_be_taken_back_so_the_step_says_so_first_and_the_walk_through_still_finishes(tmp_path):
    restore = steps()["p14_restore"]
    assert "cannot be taken back" in restore.teach and "closed" in restore.teach
    assert restore.teach.index("restore payee <id>") < restore.teach.index("cannot be taken back")
    assert GROUNDS in restore.prompt  # the prompt names the one to leave alone
    session = start(PRACTICE, tmp_path)
    play(session, slips={"p14_restore": [f"restore payee {GROUNDS}"]})  # S-04 typed for S-03, then the two that were meant
    assert session.finished
    con = session.world.payments
    assert con.check("payments_paid", AT_RISK) is True and con.check("payments_paid", [GROUNDS_PAYMENT]) is False
    shown = run_payments("show events", con).text  # Verify shows what the slip cost
    assert "P-404, 180.00 for S-04 (Marlpit Grounds Care), was sent to Oxlip Building Society ending 2760." in shown
    assert "Its October payment has not reached its bank" in shown and "Every supplier was paid in this run" not in shown


def test_a_contact_cannot_be_taken_back_and_the_step_says_so_before_the_command(tmp_path):
    contact = steps()["p17_contact"]
    assert contact.teach.index("cannot be taken back") < contact.teach.index(CONTACTS[0])
    assert "on file" in contact.prompt and "number in the" not in contact.prompt
    session = start(PRACTICE, tmp_path)
    # A slip in the id reaches a supplier nobody meant to ring. It costs a phone call and nothing else.
    play(session, slips={"p17_contact": ["contact payee S-05 by phone on file"]})
    assert session.finished
    assert "Contact with S-05 (Yarrowby Electrical) by the phone on file: the payee answered. There is no change" in run_payments(
        "show events", session.world.payments).text


def test_a_contact_by_the_number_in_the_letter_is_named_as_still_open(tmp_path):
    session = start(PRACTICE, tmp_path)
    play(session, until="p17_contact")
    assert session.run_tool("payments", f"contact payee {OIL} by number in the change").ok
    for command in CONTACTS:
        assert session.run_tool("payments", command).ok
    refused = session.submit("done")
    assert not refused.accepted and "asked through a detail that came with the change" in refused.message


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
                                     "unlock payee S-02", "show payments paid", "pay S-02"])
def test_a_mistyped_command_is_an_error_line_on_this_world(command):
    result = run_payments(command, console())
    assert not result.ok and result.text.startswith("Error:")
