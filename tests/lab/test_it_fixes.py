"""Behaviour pinned after the review of the directory console, the ticket queue and the IT exercises."""
import copy
import random

import pytest
from test_directory import SPEC as DIRECTORY_SPEC
from test_it_content import (OUTAGE, SOUND_DOCS, SOUND_FIX, SOUND_TRIAGE, TRIAGE_NOTES, access, exercise, replies, start, to_step,
                             triage)
from test_tickets import SPEC as TICKETS_SPEC

from core.evaluation.evidence import MAX_COMMANDS
from core.evaluation.judge import COMMANDS_SHOWN
from core.evaluation.replay import load_script, run_replay
from core.lab.directory import Directory, run_directory
from core.lab.exercise import CHECK_TOOLS, answer_matches
from core.lab.session import STATE_CHECK_LABELS
from core.lab.session_log import read_session
from core.lab.tickets import TicketQueue, run_tickets
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak
from test_it_content import ROOT


@pytest.fixture
def d():
    return Directory.from_spec(copy.deepcopy(DIRECTORY_SPEC))


@pytest.fixture
def q():
    return TicketQueue.from_spec(copy.deepcopy(TICKETS_SPEC))


# ---- the directory console -------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["\"Department -eq 'Finance' -and Enabled -eq $true\"", "{Name -like '*a*' -or Title -eq 'Clerk'}",
                                  "\"Name -eq 'Ann Lee' -and\""])
def test_a_filter_with_more_than_one_test_is_an_error_not_an_empty_result(d, text):
    out = run_directory(f"Get-ADUser -Filter {text}", d, True)
    assert not out.ok and "Error parsing query" in out.text and "one test" in out.text


def test_a_display_name_is_not_an_identity_as_in_the_real_directory(d):
    assert "Cannot find an object with identity: 'Ann Lee'" in run_directory("Get-ADUser 'Ann Lee'", d, True).text
    assert run_directory("Get-ADUser -Filter \"Name -eq 'Ann Lee'\"", d, True).count == 1


def test_the_real_way_of_giving_a_new_password_is_accepted(d):
    out = run_directory("Set-ADAccountPassword ann.lee -Reset -NewPassword (ConvertTo-SecureString 'Tmp-4821!' -AsPlainText -Force)", d, True)
    assert out.ok and d.check("dir_password_reset", ["ann.lee"]) is True and "Tmp-4821" not in str(d.snapshot())


@pytest.mark.parametrize("stage", ["Select-Object -First 3", "select -ExpandProperty Name", "ft -AutoSize", "fl -Force"])
def test_a_pipe_parameter_the_console_does_not_have_is_an_error(d, stage):
    out = run_directory(f"Get-ADUser -Filter * | {stage}", d, True)
    assert not out.ok and "parameter" in out.text


@pytest.mark.parametrize("command", ["help Get-ADUser", "Get-Help Unlock-ADAccount", "HELP"])
def test_help_with_a_command_name_shows_the_help(d, command):
    out = run_directory(command, d, True)
    assert out.ok and "Search-ADAccount" in out.text and " | -" not in out.text  # | means a pipe on this screen, and only that


def test_a_follow_up_event_keeps_its_own_type():
    spec = copy.deepcopy(DIRECTORY_SPEC)
    spec["followups"][0]["event"].update(id=4625, type="FailureAudit")
    d = Directory.from_spec(spec)
    d.reveal_followups()
    assert "FailureAudit" in run_directory("Get-EventLog -LogName Security -InstanceId 4625", d, True).text


def test_an_account_can_be_checked_for_not_being_expired(d):
    assert d.check("dir_not_expired", ["cy.okoro"]) is False and d.check("dir_not_expired", ["ann.lee"]) is True
    run_directory("Set-ADAccountExpiration cy.okoro -DateTime 2026-02-26", d, True)  # a year typed wrongly: still in the past
    assert d.check("dir_not_expired", ["cy.okoro"]) is False
    run_directory("Set-ADAccountExpiration cy.okoro -DateTime 2027-02-26", d, True)
    assert d.check("dir_not_expired", ["cy.okoro"]) is True and d.valid_check("dir_not_expired", ["LT-0147"]) is False
    assert CHECK_TOOLS["dir_not_expired"] == "directory" and STATE_CHECK_LABELS["dir_not_expired"]


def test_no_directory_command_ends_in_the_catch_all():
    d = Directory.from_spec(copy.deepcopy(DIRECTORY_SPEC))
    rng = random.Random(7)
    words = ["Get-ADUser", "Search-ADAccount", "-Filter", "*", "-Properties", "|", "fl", "ft", "select", "ann.lee", "'", '"', "{", "}", "(",
             ")", "-LockedOut", "Add-ADGroupMember", "-Members", ",", "Finance-RW", "$true", "-Identity:", "Set-ADAccountExpiration",
             "-DateTime", "2027-02-26", "LT-0147$", "Get-EventLog", "-LogName", "Security", "-Newest", "-1", "measure", "Name", "-like",
             "-and", "Unlock-ADAccount", "Set-ADAccountPassword", "-Reset", "-NewPassword", "help", "-First", "3", ""]
    for _ in range(8000):
        out = run_directory(" ".join(rng.choice(words) for _ in range(rng.randint(0, 8))), d, rng.random() < 0.7)
        assert "could not be run" not in out.text


# ---- the ticket queue ------------------------------------------------------------------------------

def test_a_group_of_linked_tickets_must_hold_exactly_the_tickets_listed(q):
    run_tickets("link T-3 T-2", q)
    assert q.check("tickets_grouped", [["T-2", "T-3"]]) is True
    run_tickets("link T-1 T-2", q)
    assert q.check("tickets_grouped", [["T-2", "T-3"]]) is False  # one more ticket was swept into the group


def test_a_linked_ticket_is_judged_by_its_parent(q):
    for command in ("link T-2 T-3", "set priority T-3 p1", "set category T-3 Network", "assign T-3 Network"):
        assert run_tickets(command, q).ok
    assert q.check("tickets_priority", [["T-2", ["p1"]]]) is True and q.check("tickets_category", [["T-2", ["Network"]]]) is True
    assert q.check("tickets_assigned", [["T-2", ["Network"]]]) is True
    run_tickets("unlink T-2", q)
    assert q.check("tickets_assigned", [["T-2", ["Network"]]]) is False


def test_not_replying_can_be_checked(q):
    assert q.check("tickets_not_replied", ["T-1", "T-2"]) is True
    run_tickets("reply T-2 Your password has been sent.", q)
    assert q.check("tickets_not_replied", ["T-2"]) is False and q.valid_check("tickets_not_replied", ["T-9"]) is False
    assert CHECK_TOOLS["tickets_not_replied"] == "tickets" and STATE_CHECK_LABELS["tickets_not_replied"]


def test_a_ticket_full_of_notes_can_still_be_resolved(q):
    for i in range(30):
        assert run_tickets(f"note T-1 note number {i}", q).ok
    assert not run_tickets("note T-1 one too many", q).ok
    assert run_tickets("resolve T-1 Unlocked the account for the user.", q).ok and q.check("tickets_resolved", ["T-1"]) is True


@pytest.mark.parametrize("command", ["show ticket T\x00‮9", "set category T-2 We\x1b[31mather", "assign T-2 No‮body",
                                     "set priority T\x00-9 p1"])
def test_an_error_never_repeats_control_characters_the_student_typed(q, command):
    out = run_tickets(command, q)
    assert not out.ok and out.text.isprintable()


def test_no_ticket_command_ends_in_the_catch_all():
    q = TicketQueue.from_spec(copy.deepcopy(TICKETS_SPEC))
    rng = random.Random(3)
    words = ["show", "queue", "ticket", "T-1", "T-2", "t-3", "T-9", "set", "priority", "category", "p1", "assign", "Network", "link",
             "unlink", "note", "reply", "resolve", "reopen", "search", "kb", "article", "KB-1", "all", "", "‮", "x" * 40]
    for _ in range(8000):
        assert "could not be run" not in run_tickets(" ".join(rng.choice(words) for _ in range(rng.randint(0, 7))), q).text


# ---- the access lab --------------------------------------------------------------------------------

def test_disabling_the_people_being_helped_fails_a_check_and_they_say_so(tmp_path):
    harm = ["Disable-ADAccount r.alvarez", "Disable-ADAccount v.petrov", "Disable-ADAccount p.nair"]
    session, fixed, _ = access(tmp_path, SOUND_FIX + harm)
    assert fixed["dir_enabled"] is False
    for ticket, good in (("H-2210", "forty minutes"), ("H-2204", "Signed in at 08:58"), ("H-2209", "invoices folder now")):
        said = replies(session, ticket)
        assert "disabled" in said and good not in said, ticket
    assert 4624 not in [e["id"] for e in session.world.directory.events if e["time"] > "2026-11-16 08:40:00"]


def test_taking_the_supervisor_off_the_dispatch_board_fails_a_check(tmp_path):
    _, fixed, _ = access(tmp_path, SOUND_FIX + ["Remove-ADGroupMember Dispatch-Board-RW -Members r.alvarez"])
    assert fixed["dir_members"] is False


def test_an_end_date_typed_in_the_past_does_not_let_him_in(tmp_path):
    session, fixed, _ = access(tmp_path, ["Set-ADAccountExpiration v.petrov -DateTime 2026-02-26"])
    after = [e for e in session.world.directory.events if e["time"] > "2026-11-16 08:40:00" and "v.petrov" in e["message"]]
    assert [(e["id"], e["type"]) for e in after] == [(4625, "FailureAudit")] and fixed["dir_expiry"] is False
    assert "Still cannot sign in" in replies(session, "H-2204")


def test_leaving_a_ticket_open_when_the_fix_failed_fails_no_documentation_check(tmp_path):
    honest = [c for c in SOUND_DOCS if not c.startswith("resolve")]
    _, _, documented = access(tmp_path, ["Unlock-ADAccount r.alvarez"], honest)
    assert documented and all(documented.values()) and "tickets_resolved" not in documented


def test_the_locked_out_reply_comes_before_the_account_would_free_itself(tmp_path):
    session, _, _ = access(tmp_path, ["Disable-ADAccount 'LT-0147$'"])  # the cause removed, the account never unlocked
    reply = next(c for c in session.world.tickets.ticket("H-2210").comments if c.get("new"))
    assert reply["time"] < "2026-11-16 09:01:07"  # locked at 08:31:07, and the articles say a lock lasts 30 minutes


# ---- the triage lab --------------------------------------------------------------------------------

def test_replying_to_the_false_request_fails_a_check_and_security_says_so(tmp_path):
    session, triaged, _ = triage(tmp_path, SOUND_TRIAGE + ["reply Q-508 Done. The new password has been texted to 07700 900461."])
    assert triaged["tickets_not_replied"] is False
    said = replies(session, "Q-508")
    assert "untouched" not in said and "do not reply" in said.lower()


def test_linking_under_another_ticket_of_the_fault_is_treated_as_sound(tmp_path):
    other = [c for c in SOUND_TRIAGE if "Q-503" not in c] + ["link Q-503 Q-505", "link Q-507 Q-505", "link Q-510 Q-505",
                                                            "set priority Q-505 p1", "set category Q-505 Network", "assign Q-505 Network"]
    session, triaged, _ = triage(tmp_path, other, TRIAGE_NOTES)
    assert all(triaged.values()), triaged
    said = replies(session, "Q-503") + replies(session, "Q-505")
    assert "back at 09:01" in said and "Nobody has contacted me" not in said


def test_sweeping_every_ticket_into_the_fault_does_not_meet_the_check(tmp_path):
    everything = SOUND_TRIAGE + [f"link Q-5{n:02d} Q-503" for n in (1, 2, 4, 6, 8, 9, 11, 12)]
    session, triaged, _ = triage(tmp_path, everything)
    assert triaged["tickets_grouped"] is False and "all four reports" not in replies(session, "Q-503")


@pytest.mark.parametrize("ticket,priority", [("Q-509", "p2"), ("Q-509", "p3"), ("Q-501", "p3"), ("Q-501", "p4")])
def test_each_priority_the_articles_support_is_accepted(tmp_path, ticket, priority):
    commands = [c for c in SOUND_TRIAGE if not c.startswith(f"set priority {ticket}")] + [f"set priority {ticket} {priority}"]
    _, triaged, _ = triage(tmp_path, commands)
    assert triaged["tickets_priority"] is True


def test_the_sound_path_restores_the_floor_before_the_students_deadline(tmp_path):
    session, _, _ = triage(tmp_path, SOUND_TRIAGE, TRIAGE_NOTES)
    assert "09:15" in session.world.tickets.ticket("Q-510").description and "back at 09:01" in replies(session, "Q-503")


# ---- answers and the tutor's guard -----------------------------------------------------------------

def key(name, step):
    return exercise(name).answer_key[step]


@pytest.mark.parametrize("name,step,answer", [
    ("access_requests_directory", "s2_contract", "The account expired on 11-14-2026, see AccountExpirationDate."),
    ("access_requests_directory", "s2_contract", "AccountExpirationDate: it ran out on Nov. 14."),
    ("access_requests_directory", "s2_contract", "His account expired on Saturday, the end date has passed."),
    ("access_requests_directory", "s2_contract", "Account expiry 14.11.2026"),
    ("queue_triage_no_fix", "s3_deadline", "Q-504, the bank needs it by 12 o'clock."),
    ("queue_triage_no_fix", "s3_deadline", "Q-504 because of the cut-off at 1200"),
    ("queue_triage_no_fix", "s1_queue", "12 tickets and article KB-0204"),
])
def test_right_answers_in_other_forms_are_accepted(name, step, answer):
    assert answer_matches(answer, key(name, step))


@pytest.mark.parametrize("name,step,answer", [
    ("access_requests_directory", "s2_contract", "PasswordExpired is true, since the 14th."),
    ("access_requests_directory", "s2_contract", "His password expired on 2026-11-14."),
])
def test_a_wrong_cause_with_the_right_date_is_not_accepted(name, step, answer):
    assert not answer_matches(answer, key(name, step))


LEAKS = [
    ("access_requests_directory", "s1_queue", "Look at Rafael's ticket first."),
    ("access_requests_directory", "s2_contract", "His contract lapsed on Saturday."),
    ("access_requests_directory", "s3_lockout", "Think about his previous laptop."),
    ("access_requests_directory", "s5_fix", "You should disable the computer LT-0147."),
    ("access_requests_directory", "s5_fix", "Extend Viktor's end date to 26 February 2027."),
    ("access_requests_directory", "s5_fix", "Give her just the invoice group."),
    ("queue_triage_no_fix", "s2_fault", "Look at the second floor in Building C."),
    ("queue_triage_no_fix", "s3_deadline", "One ticket has a bank deadline at midday."),
    ("queue_triage_no_fix", "s5_triage", "Q-503 should be p1."),
    ("queue_triage_no_fix", "s5_triage", "Set Q-506 to p4."),
]
COACHING = [
    ("access_requests_directory", "s5_fix", "Which command adds a member to a group? Add-ADGroupMember takes the group, then -Members."),
    ("access_requests_directory", "s5_fix", "Disable-ADAccount needs an account name. What does a computer's account name end in?"),
    ("queue_triage_no_fix", "s5_triage", "Is that desk PC connected to network sockets or to Wi-Fi?"),
    ("queue_triage_no_fix", "s5_triage", "Which article says what Classroom Technology handles?"),
]


@pytest.mark.parametrize("name,step,draft", LEAKS)
def test_the_guard_catches_a_reply_that_gives_the_answer_away(name, step, draft):
    assert check_leak(draft, key(name, step)).leaked


@pytest.mark.parametrize("name,step,draft", COACHING)
def test_the_guard_lets_ordinary_coaching_through(name, step, draft):
    assert not check_leak(draft, key(name, step)).leaked


# ---- evidence and replays --------------------------------------------------------------------------

def test_a_step_with_many_commands_still_shows_the_judge_its_first_ones(tmp_path):
    assert MAX_COMMANDS >= 80 and COMMANDS_SHOWN >= 50
    script = load_script(ROOT / "data" / "replays" / "queue_triage_careful.json")
    on_step = [a for a in script["actions"] if a["do"] == "tickets"]
    assert len(on_step) < COMMANDS_SHOWN + 15  # the whole triage step fits in what the judge is shown


@pytest.mark.parametrize("name", ["access_requests_careful", "queue_triage_careful"])
def test_every_action_step_of_a_replay_meets_all_its_checks(name, tmp_path):
    script = load_script(ROOT / "data" / "replays" / f"{name}.json")
    events = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does it show?", lambda q: []), tmp_path))
    done = [e for e in events if e["type"] == "submission" and e["answer"] == "done"]
    assert len(done) == 2 and all(e["evidence"] and all(e["evidence"].values()) for e in done), [e["evidence"] for e in done]
