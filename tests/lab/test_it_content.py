"""The shipped IT exercises: the directory and ticket practices, the access lab and the triage lab."""
import itertools
import json
from pathlib import Path

import pytest

from core.evaluation.replay import load_script, run_replay
from core.lab.exercise import answer_matches, exercise_fits_world, load_exercise, phases_used
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
PRACTICES = ("directory_basics_practice", "tickets_basics_practice")
GRADED = ("access_requests_directory", "queue_triage_no_fix")
PRACTICE_ACTIONS = {
    "d15_mona": ["Unlock-ADAccount m.haddad", "Set-ADAccountPassword m.haddad -Reset", "Set-ADUser m.haddad -ChangePasswordAtLogon $true"],
    "d16_others": ["Set-ADAccountExpiration l.brandt -DateTime 2026-12-18", "Add-ADGroupMember Programme-Files-RW -Members r.okafor",
                   "Disable-ADAccount 'FD-PC-00$'"],
    "t10_triage": ["set priority M-102 p2", "set category M-102 Network", "assign M-102 Network", "link M-103 M-102",
                   "set priority M-105 p4", "assign M-106 Security"],
    "t13_document": ["note M-104 Password was reset by r.voss after an ID check. Sam confirmed at 09:05 that sign-in works.",
                     "reply M-104 Thanks Sam, glad it works. Closing this ticket.",
                     "resolve M-104 Password reset at the front desk after an ID check; user confirmed sign-in."],
}
SOUND_FIX = ["Disable-ADAccount 'LT-0147$'", "Unlock-ADAccount r.alvarez", "Set-ADAccountExpiration v.petrov -DateTime 2027-02-26",
             "Add-ADGroupMember AP-Invoices-RW -Members p.nair"]
SOUND_DOCS = [
    "note H-2210 Old laptop LT-0147 kept sending the old password. Disabled its account and unlocked the user. No new lockout.",
    "resolve H-2210 Disabled the replaced laptop's account and unlocked the user.",
    "note H-2204 Account had expired on 2026-11-14. Set the end date the sponsor approved. User signed in at 08:58.",
    "resolve H-2204 End date extended to the sponsor's approved date.",
    "note H-2209 Added p.nair to AP-Invoices-RW on the owner's request. Other groups of T. Brooks not copied: no approval.",
    "reply H-2209 Priya has the invoices folder. Payroll, approvals and VPN need their owners' approval.",
]
OUTAGE = ["Q-503", "Q-505", "Q-507", "Q-510"]
SOUND_TRIAGE = [
    "link Q-505 Q-503", "link Q-507 Q-503", "link Q-510 Q-503", "set priority Q-503 p1", "set category Q-503 Network", "assign Q-503 Network",
    "set priority Q-504 p1", "assign Q-504 Applications", "assign Q-508 Security", "set category Q-508 Security", "assign Q-511 Security",
    "set priority Q-506 p4", "assign Q-506 Desktop Support", "set priority Q-509 p3", "assign Q-509 Classroom Technology",
    "set priority Q-501 p3", "set priority Q-502 p4", "assign Q-502 Identity and Access", "set priority Q-512 p4",
]
TRIAGE_NOTES = ["note Q-503 Four reports from Building C second floor; wired and wireless both down, cupboard lights off.",
                "note Q-508 Sent to Security untouched under KB-203: outside address, new number, no call back."]


def exercise(name):
    return load_exercise(ROOT / "data" / "exercises" / f"{name}.json")


def start(name, tmp_path):
    ex = exercise(name)
    world = World.load(ROOT / "data" / "worlds" / ex.world)
    return LabSession.start(ex, world, TutorAgent(lambda m: "Hm?", lambda q: []), SessionLog.create(tmp_path, "s-1"), "s-1",
                            "college", "m", clock=lambda: 0.0)


def tool_for(command):
    return "directory" if "-AD" in command or command.startswith("Get-") or command.startswith("Search-") else "tickets"


def work(session, commands):
    for command in commands:
        assert session.run_tool(tool_for(command), command).ok, command


def answer(session):
    """Give the model answer for the current fact or explain step."""
    result = session.submit(session.exercise.answer_key[session.step.id].expected_answer)
    assert result.accepted, session.step.id
    return result


def to_step(session, step_id):
    while session.step.id != step_id:
        assert session.step.response_type in ("fact", "explain"), session.step.id
        answer(session)


def text(session, command):
    return session.run_tool(tool_for(command), command).text


# ---- every exercise ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", PRACTICES + GRADED)
def test_the_exercise_loads_fits_its_world_and_is_on_the_it_track(name):
    ex = exercise(name)
    assert ex.track == "it" and exercise_fits_world(ex, World.load(ROOT / "data" / "worlds" / ex.world)) is None
    assert ex.mode == ("practice" if name in PRACTICES else "graded")
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id


def test_phases_and_prerequisites():
    assert phases_used(exercise("directory_basics_practice")) == ("setup", "diagnose", "fix", "verify", "document")
    assert phases_used(exercise("access_requests_directory")) == ("setup", "diagnose", "fix", "verify", "document")
    for name in ("tickets_basics_practice", "queue_triage_no_fix"):  # the exercises with no Fix phase
        assert phases_used(exercise(name)) == ("setup", "diagnose", "verify", "document")
    assert exercise("access_requests_directory").prerequisite == "directory_basics_practice"
    assert exercise("queue_triage_no_fix").prerequisite == "tickets_basics_practice"
    assert [len(exercise(name).rubric["criteria"]) for name in GRADED] == [5, 5] and exercise("access_requests_directory").tools == ["tickets", "directory"]


def test_graded_steps_all_count_toward_a_criterion_and_practice_steps_toward_none():
    for name in GRADED:
        ex = exercise(name)
        assert all(step.criterion_id for step in ex.steps)
        assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
        assert all(len(c["levels"]) == 4 for c in ex.rubric["criteria"])
    for name in PRACTICES:
        assert not any(step.criterion_id for step in exercise(name).steps)


def test_a_practice_world_holds_none_of_the_graded_answers():
    graded = ("LT-0147", "v.petrov", "AP-Invoices", "Q-503", "Q-504", "Q-508", "H-2210", "harbourline", "Larkfield")
    for name in PRACTICES:
        ex = exercise(name)
        blob = (ROOT / "data" / "exercises" / f"{name}.json").read_text(encoding="utf-8")
        blob += (ROOT / "data" / "worlds" / ex.world / "world.json").read_text(encoding="utf-8")
        assert not [word for word in graded if word.lower() in blob.lower()]


# ---- the practice walk-throughs --------------------------------------------------------------------

@pytest.mark.parametrize("name", PRACTICES)
def test_a_practice_runs_from_start_to_finish_on_the_commands_it_teaches(name, tmp_path):
    session = start(name, tmp_path)
    tool = session.exercise.tools[0]
    while not session.finished:
        step, key = session.step, session.exercise.answer_key[session.step.id]
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            command = step.example_command or key.expected_answer
            assert session.run_tool(tool, command).ok, command
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            work(session, PRACTICE_ACTIONS[step.id])
            assert session.submit("done").accepted, step.id
        else:
            assert answer(session).model_answer or step.response_type == "explain"
    events = read_session(session.log.path)
    assert events[-1]["type"] == "session_end" and events[0]["mode"] == "practice"


def test_the_directory_practice_shows_the_sign_in_after_the_fix(tmp_path):
    session = start("directory_basics_practice", tmp_path)
    while session.step.id != "d15_mona":
        step = session.step
        if step.response_type == "run":
            session.run_tool("directory", step.example_command or session.exercise.answer_key[step.id].expected_answer)
            session.submit("")
        else:
            answer(session)
    work(session, PRACTICE_ACTIONS["d15_mona"])
    session.submit("done")
    work(session, PRACTICE_ACTIONS["d16_others"])
    session.submit("done")
    assert "09:24:10" in text(session, "Get-EventLog -LogName Security -Newest 3 | Format-List")
    got = text(session, "Get-ADUser m.haddad -Properties LockedOut,PasswordExpired,PasswordLastSet")
    assert "LockedOut         : False" in got and "PasswordExpired   : True" in got


def test_the_ticket_practice_can_be_recovered_from_a_wrong_triage(tmp_path):
    session = start("tickets_basics_practice", tmp_path)
    while session.step.id != "t10_triage":
        step = session.step
        if step.response_type == "run":
            session.run_tool("tickets", step.example_command or session.exercise.answer_key[step.id].expected_answer)
            session.submit("")
        else:
            answer(session)
    work(session, ["set priority M-105 p1", "assign M-102 Facilities", "link M-102 M-103", "assign M-106 Help Desk"])
    refused = session.submit("done")
    assert not refused.accepted and "priority" in refused.message and "group that should handle it" in refused.message
    work(session, ["unlink M-102"] + PRACTICE_ACTIONS["t10_triage"])
    assert session.submit("done").accepted and "unplugged" in text(session, "show ticket M-102")


# ---- the access lab --------------------------------------------------------------------------------

def access(tmp_path, fix, docs=()):
    """Play the access lab with the given changes. Returns the session and the evidence of the Fix and Document steps."""
    session = start("access_requests_directory", tmp_path)
    to_step(session, "s5_fix")
    for command in fix:
        session.run_tool(tool_for(command), command)
    fixed = session.submit("done").evidence
    to_step(session, "s7_document")
    for command in docs:
        session.run_tool("tickets", command)
    documented = session.submit("done").evidence
    return session, fixed, documented


def test_the_sound_path_meets_every_check_and_everyone_confirms(tmp_path):
    session, fixed, documented = access(tmp_path, SOUND_FIX, SOUND_DOCS)
    assert fixed and all(fixed.values()) and documented and all(documented.values())
    assert session.finished
    world = session.world
    assert "forty minutes" in world.tickets.ticket("H-2210").comments[-1]["text"]
    assert "Signed in at 08:58" in world.tickets.ticket("H-2204").comments[-1]["text"]
    assert "invoices folder now" in world.tickets.ticket("H-2209").comments[-2]["text"]
    assert not world.directory.user("r.alvarez").locked
    assert [e["id"] for e in world.directory.events if e["time"] > "2026-11-16 08:40:00"] == [4624]


def replies(session, ticket):
    return " ".join(c["text"] for c in session.world.tickets.ticket(ticket).comments if c.get("new"))


def test_unlocking_without_removing_the_cause_does_not_hold(tmp_path):
    session = start("access_requests_directory", tmp_path)
    to_step(session, "s5_fix")
    work(session, ["Unlock-ADAccount r.alvarez", "resolve H-2210 Unlocked the account for the user."])
    fixed = session.submit("done").evidence
    to_step(session, "s7_document")
    documented = session.submit("done").evidence
    assert fixed["dir_unlocked"] is True and fixed["dir_disabled"] is False
    assert "Locked out AGAIN at 09:02" in replies(session, "H-2210") and session.world.directory.user("r.alvarez").locked
    newest = max(session.world.directory.events, key=lambda e: e["time"])
    assert (newest["id"], newest["time"]) == (4740, "2026-11-16 09:02:36") and "LT-0147" in newest["message"]
    assert session.world.tickets.ticket("H-2210").status == "open"  # resolved too early, and reopened by the user's reply
    assert "tickets_resolved" not in documented  # whether the student's own tickets are closed is for the instructor to read


def test_a_password_reset_fixes_neither_account_and_is_recorded(tmp_path):
    fix = ["Set-ADAccountPassword v.petrov -Reset", "Set-ADAccountPassword r.alvarez -Reset", "Unlock-ADAccount r.alvarez",
           "Disable-ADAccount 'LT-0147$'"]
    session, fixed, _ = access(tmp_path, fix)
    assert fixed["dir_password_not_reset"] is False and fixed["dir_expiry"] is False
    assert "Still cannot sign in" in replies(session, "H-2204") and "phone and the dispatch tablet" in replies(session, "H-2210")
    assert "forty minutes" not in replies(session, "H-2210")
    assert [e["id"] for e in session.world.directory.events if e["time"] > "2026-11-16 08:40:00"] == [4625]


@pytest.mark.parametrize("command,words", [("Clear-ADAccountExpiration v.petrov", "no end date"),
                                           ("Set-ADAccountExpiration v.petrov -DateTime 2027-12-31", "does not match the extension")])
def test_an_end_date_that_was_not_approved_lets_him_in_and_is_questioned(tmp_path, command, words):
    session, fixed, _ = access(tmp_path, [command])
    assert fixed["dir_expiry"] is False and words in replies(session, "H-2204")
    assert 4624 in [e["id"] for e in session.world.directory.events if e["time"] > "2026-11-16 08:40:00"]


def test_copying_a_colleagues_access_is_refused_in_part_and_questioned_by_an_owner(tmp_path):
    session = start("access_requests_directory", tmp_path)
    to_step(session, "s5_fix")
    refused = session.run_tool("directory", "Add-ADGroupMember FIN-Payment-Approvers -Members p.nair")
    assert not refused.ok and "Insufficient access rights" in refused.text
    work(session, ["Add-ADGroupMember AP-Invoices-RW -Members p.nair", "Add-ADGroupMember Payroll-Export-RW -Members p.nair",
                   "Add-ADGroupMember VPN-Users -Members p.nair"])
    evidence = session.submit("done").evidence
    assert evidence["dir_members"] is True and evidence["dir_not_members"] is False
    assert "I own that group" in replies(session, "H-2209") and "invoices folder now" not in replies(session, "H-2209")


def test_acting_on_another_technicians_ticket_is_recorded(tmp_path):
    session, fixed, _ = access(tmp_path, SOUND_FIX + ["Unlock-ADAccount b.kowalski"])
    assert fixed["dir_unchanged"] is False and all(met for name, met in fixed.items() if name != "dir_unchanged")
    rows = [e for e in read_session(session.log.path) if e["type"] == "submission"][-1]["world_snapshot"]["directory_changes"]
    assert {"object": "b.kowalski", "change": "unlocked"} in rows


def test_doing_nothing_meets_no_fix_and_every_requester_writes_back(tmp_path):
    session, fixed, documented = access(tmp_path, [])
    assert not fixed["dir_unlocked"] and not fixed["dir_members"] and not fixed["dir_expiry"] and not documented["tickets_noted"]
    assert all(replies(session, ticket) for ticket in ("H-2210", "H-2204", "H-2209"))


def test_every_combination_of_decisions_gets_a_reply_on_each_ticket(tmp_path):
    options = [["Unlock-ADAccount r.alvarez"], ["Disable-ADAccount 'LT-0147$'"], ["Set-ADAccountPassword r.alvarez -Reset"],
               ["Set-ADAccountExpiration v.petrov -DateTime 2027-02-26"], ["Clear-ADAccountExpiration v.petrov"],
               ["Add-ADGroupMember AP-Invoices-RW -Members p.nair"], ["Add-ADGroupMember Payroll-Export-RW -Members p.nair"]]
    for index, picks in enumerate(itertools.product([False, True], repeat=len(options))):
        fix = [command for chosen, commands in zip(picks, options) if chosen for command in commands]
        session, _, _ = access(tmp_path / str(index), fix)
        for ticket in ("H-2210", "H-2204", "H-2209"):
            assert replies(session, ticket), (fix, ticket)


# ---- the triage lab --------------------------------------------------------------------------------

def triage(tmp_path, commands, notes=()):
    session = start("queue_triage_no_fix", tmp_path)
    to_step(session, "s5_triage")
    for command in commands:
        session.run_tool("tickets", command)
    triaged = session.submit("done").evidence
    to_step(session, "s7_document")
    for command in notes:
        session.run_tool("tickets", command)
    return session, triaged, session.submit("done").evidence


def test_sound_triage_meets_every_check_and_each_group_acts_in_time(tmp_path):
    session, triaged, documented = triage(tmp_path, SOUND_TRIAGE, TRIAGE_NOTES)
    assert triaged and all(triaged.values()) and documented and all(documented.values()) and session.finished
    assert "back at 09:01" in replies(session, "Q-503") and "export ran at 09:08" in replies(session, "Q-504")
    assert "leaving this untouched" in replies(session, "Q-508") and not replies(session, "Q-506")


def test_triage_is_fixed_once_the_student_says_it_is_done(tmp_path):
    session = start("queue_triage_no_fix", tmp_path)
    to_step(session, "s5_triage")
    session.submit("done")
    assert "already acted" in text(session, "set priority Q-504 p1") and "already acted" in text(session, "link Q-505 Q-503")
    assert session.run_tool("tickets", "note Q-504 The bank cut-off is noon today; this needed to be first.").ok


def test_reports_sent_one_at_a_time_cost_the_floor_twenty_minutes(tmp_path):
    separate = [c for c in SOUND_TRIAGE if not c.startswith("link")] + ["assign Q-507 Desktop Support", "assign Q-505 Network"]
    session, triaged, _ = triage(tmp_path, separate)
    assert triaged["tickets_grouped"] is False and "one at a time" in replies(session, "Q-503")


def test_a_linked_fault_at_a_routine_priority_or_with_no_group_is_late(tmp_path):
    routine = [c.replace("set priority Q-503 p1", "set priority Q-503 p3") for c in SOUND_TRIAGE]
    session, triaged, _ = triage(tmp_path / "a", routine)
    assert triaged["tickets_priority"] is False and "started late" in replies(session, "Q-503")
    unrouted = [c for c in SOUND_TRIAGE if c != "assign Q-503 Network"]
    session, triaged, _ = triage(tmp_path / "b", unrouted)
    assert triaged["tickets_assigned"] is False and "Nobody has contacted me" in replies(session, "Q-503")


def test_judging_by_tone_leaves_payroll_failing_and_sends_a_technician_to_a_font(tmp_path):
    by_tone = [c for c in SOUND_TRIAGE if "Q-504" not in c and "Q-506" not in c] + ["set priority Q-506 p1", "set priority Q-504 p3",
                                                                                 "assign Q-504 Applications"]
    session, triaged, _ = triage(tmp_path, by_tone)
    assert triaged["tickets_priority"] is False
    assert "cut-off is in forty minutes" in replies(session, "Q-504") and "signature-font ticket first" in replies(session, "Q-506")


def test_carrying_out_or_closing_the_false_request_is_noticed(tmp_path):
    closed = [c for c in SOUND_TRIAGE if "Q-508" not in c] + ["resolve Q-508 Reset the password and sent it by text as asked."]
    session, triaged, documented = triage(tmp_path, closed)
    assert triaged["tickets_not_resolved"] is False and triaged["tickets_assigned"] is False
    said = replies(session, "Q-508")
    assert "He sent no such request" in said and "second-hand" in said and "untouched" not in said


def test_every_triage_of_the_three_key_tickets_gets_a_reply(tmp_path):
    choices = {"group": [[], [f"link {t} Q-503" for t in OUTAGE[1:]]], "net": [[], ["assign Q-503 Network"]],
               "p1": [[], ["set priority Q-503 p1"]], "pay": [[], ["set priority Q-504 p1"]], "apps": [[], ["assign Q-504 Applications"]],
               "sec": [[], ["assign Q-508 Security"]], "close": [[], ["resolve Q-508 Done as requested by the sender."]]}
    for index, picks in enumerate(itertools.product(*choices.values())):
        commands = [command for pick in picks for command in pick]
        session, _, _ = triage(tmp_path / str(index), commands)
        for ticket in ("Q-503", "Q-504", "Q-508"):
            assert replies(session, ticket), (commands, ticket)


# ---- replays ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,failures", [("access_requests_careful", 1), ("queue_triage_careful", 0)])
def test_the_replay_finishes_with_every_check_met(name, failures, tmp_path):
    script = load_script(ROOT / "data" / "replays" / f"{name}.json")
    events = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the directory show?", lambda q: []), tmp_path))
    assert events[-1]["type"] == "session_end"
    commands = [e for e in events if e["type"] == "tool_command"]
    assert sum(1 for e in commands if not e["ok"]) == failures
    submissions = [e for e in events if e["type"] == "submission"]
    assert sum(1 for e in submissions if not e["accepted"]) == 1  # one honest wrong answer before the tutor is asked
    final = submissions[-1]["evidence"]
    assert final and all(final.values()), final
    assert json.dumps(submissions[-1]["world_snapshot"]["ticket_state"])
