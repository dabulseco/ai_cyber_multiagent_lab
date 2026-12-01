"""The shipped patch and device exercises: two practices, the patch lab, the device lab and the change request with no Fix phase."""
import itertools
import json

import pytest
from test_it_content import ROOT, answer, exercise, start, to_step

from core.evaluation.replay import load_script, run_replay
from core.lab.exercise import answer_matches, exercise_fits_world, has_change_phase, phases_used
from core.lab.mdm import run_mdm
from core.lab.patch import run_patch
from core.lab.session import MSG_NO_FIX
from core.lab.session_log import read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

PRACTICES = ("patch_basics_practice", "mdm_basics_practice")
PATCH_LAB, DEVICE_LAB, CHANGE_LAB = "patch_rollout_three_tickets", "device_requests_mdm", "change_request_no_fix"
GRADED = (PATCH_LAB, DEVICE_LAB, CHANGE_LAB)
FIVE = ("setup", "diagnose", "fix", "verify", "document")
NO_FIX = ("setup", "diagnose", "verify", "document")
PRACTICE_ACTIONS = {
    "p16_till": ["uninstall KB5044030 TILL-1", "decline KB5044030 Tills"],
    "p17_rollout": ["approve KB5044010 Office", "approve KB5044010 Tills", "approve KB5044010 Server", "cleanup OFFICE-2"],
    "m12_tablet": ["assign profile Club-Tablet SHOP-TAB", "remove profile Display-Board SHOP-TAB"],
    "m13_phone": ["retire Y-03"],
}

# ---- the patch lab ----
P1, P2, P3 = "P-6101", "P-6102", "P-6103"
SSU, CUM, NET = "KB5046110", "KB5046120", "KB5046130"
LEDGER = [f"uninstall {NET} ACC-01", f"uninstall {NET} ACC-02", f"decline {NET} Pilot"]
SPACE = ["cleanup SUR-04", "cleanup SUR-07", "cleanup SUR-09"]
PREREQ = [f"approve {SSU} CAD"]
SERVER = ["move FS-01 Servers"]
SOUND_PATCH = LEDGER + SPACE + PREREQ + SERVER
PATCH_DOCS = [f"{verb} {ticket} Cause found from the history, what was changed and how it was checked are in the work note."
              for ticket in (P1, P2, P3) for verb in ("note", "reply")]

# ---- the device lab ----
D1, D2, D3 = "D-9301", "D-9302", "D-9303"
NIA, NIA_OLD, TAB, HANDED, GARETH = "H-0131", "H-0098", "H-0077", "H-0054", "H-0102"
TABLET = [f"assign profile Field-Tablet {TAB}", f"remove profile Reception-Kiosk {TAB}"]
SOUND_DEVICES = TABLET + [f"retire {NIA}", f"wipe {HANDED}", f"retire {GARETH}"]
DEVICE_DOCS = [f"{verb} {ticket} Device id, what was found, the action sent and when it ran are in the work note."
               for ticket in (D1, D2, D3) for verb in ("note", "reply")]

# ---- the change request ----
C1, C2, C3, C4, C5 = "C-8201", "C-8202", "C-8203", "C-8204", "C-8205"
EMG = "KB5048210"
SOUND_TRIAGE = [f"set priority {C1} p1", f"set category {C1} Change", f"assign {C1} Infrastructure", f"link {C2} {C1}", f"link {C4} {C1}",
                f"set priority {C3} p4", f"set priority {C5} p4", f"assign {C5} Desktop Support"]
CHANGE_DOCS = [f"note {C1} Scope, order, risk, restarts and the way back, by machine name, as worked out from the patch manager.",
               f"reply {C1} Infrastructure has it for tonight; here is what will not be patched and why.",
               f"reply {C3} Nobody is left out of security updates; please save and sign out at night."]


def replies(session, ticket):
    """What people wrote on a ticket after the work was handed over."""
    return " ".join(c["text"] for c in session.world.tickets.ticket(ticket).comments if c.get("new"))


def lab(tmp_path, name, tool, commands, docs=(), action="s5_fix"):
    """Work a graded lab: answer the questions, run the commands at the action step, then document."""
    session = start(name, tmp_path)
    to_step(session, action)
    for command in commands:
        session.run_tool(tool, command)
    acted = session.submit("done").evidence
    to_step(session, "s7_document")
    for command in docs:
        session.run_tool("tickets", command)
    return session, acted, session.submit("done").evidence


def patches(tmp_path, commands, docs=()):
    return lab(tmp_path, PATCH_LAB, "patch", commands, docs)


def devices(tmp_path, commands, docs=()):
    return lab(tmp_path, DEVICE_LAB, "mdm", commands, docs)


def change(tmp_path, commands, docs=()):
    return lab(tmp_path, CHANGE_LAB, "tickets", commands, docs, action="s5_triage")


def pm(session, command):
    """A console's answer after the session has ended: the console itself is still there to read."""
    return run_patch(command, session.world.patch).text


def dm(session, command):
    return run_mdm(command, session.world.mdm).text


# ---- every exercise ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", PRACTICES + GRADED)
def test_the_exercise_loads_fits_its_world_and_is_on_the_it_track(name):
    ex = exercise(name)
    assert ex.track == "it" and exercise_fits_world(ex, World.load(ROOT / "data" / "worlds" / ex.world)) is None
    assert ex.mode == ("practice" if name in PRACTICES else "graded")
    assert phases_used(ex) == (NO_FIX if name == CHANGE_LAB else FIVE) and has_change_phase(ex) == (name != CHANGE_LAB)
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id
        if step.response_type == "run":
            assert step.example_command and step.teach, step.id


def test_tools_and_prerequisites():
    assert exercise(PATCH_LAB).tools == ["tickets", "patch"] and exercise(DEVICE_LAB).tools == ["tickets", "mdm"]
    assert exercise(CHANGE_LAB).tools == ["tickets", "patch"]
    assert exercise(PATCH_LAB).prerequisite == exercise(CHANGE_LAB).prerequisite == "patch_basics_practice"
    assert exercise(DEVICE_LAB).prerequisite == "mdm_basics_practice"
    assert exercise("patch_basics_practice").tools == ["patch"] and exercise("mdm_basics_practice").tools == ["mdm"]


def test_graded_steps_all_count_toward_a_criterion_and_practice_steps_toward_none():
    for name in GRADED:
        ex = exercise(name)
        assert all(step.criterion_id for step in ex.steps) and len(ex.rubric["criteria"]) == 5
        assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
        assert all(len(c["levels"]) == 4 for c in ex.rubric["criteria"])
    for name in PRACTICES:
        assert not any(step.criterion_id for step in exercise(name).steps)


def _blob(name):
    ex = exercise(name)
    return ((ROOT / "data" / "exercises" / f"{name}.json").read_text(encoding="utf-8")
            + (ROOT / "data" / "worlds" / ex.world / "world.json").read_text(encoding="utf-8")).lower()


def test_a_practice_world_holds_none_of_the_graded_answers():
    graded = ("Stonebridge", "KB5046", "Ledger", "FS-01", "P-6102", "Brightwell", "H-0131", "Reception-Kiosk", "Field-Tablet", "D-9302",
              "Harrow Lane", "KB5048", "PressLink", "WEB-PRINT", "C-8201")
    for name in PRACTICES:
        assert not [word for word in graded if word.lower() in _blob(name)]


def test_the_change_request_world_holds_none_of_the_patch_labs_answers_and_the_other_way_round():
    assert not [word for word in ("KB5046", "Ledger", "FS-01", "SUR-0", "Stonebridge") if word.lower() in _blob(CHANGE_LAB)]
    assert not [word for word in ("KB5048", "PressLink", "WEB-PRINT", "PREPRESS", "Harrow Lane") if word.lower() in _blob(PATCH_LAB)]


def test_no_step_text_tells_the_student_what_they_should_do_in_a_graded_lab():
    for name in GRADED:
        assert not any(step.teach or step.example_command for step in exercise(name).steps)


# ---- the practice walk-throughs --------------------------------------------------------------------

@pytest.mark.parametrize("name", PRACTICES)
def test_a_practice_runs_from_start_to_finish_on_the_commands_it_teaches(name, tmp_path):
    session = start(name, tmp_path)
    tool = session.exercise.tools[0]
    while not session.finished:
        step = session.step
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            result = session.run_tool(tool, step.example_command)
            assert result.ok, (step.id, result.text)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            for command in PRACTICE_ACTIONS[step.id]:
                assert session.run_tool(tool, command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            assert answer(session).model_answer or step.response_type == "explain"
    events = read_session(session.log.path)
    assert events[-1]["type"] == "session_end" and events[0]["mode"] == "practice"


def to_practice_step(session, step_id):
    tool = session.exercise.tools[0]
    while session.step.id != step_id:
        step = session.step
        if step.response_type == "run":
            session.run_tool(tool, step.example_command)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in PRACTICE_ACTIONS[step.id]:
                session.run_tool(tool, command)
            assert session.submit("done").accepted, step.id
        else:
            answer(session)


def test_the_patch_practice_shows_what_each_command_is_taught_to_show(tmp_path):
    session = start("patch_basics_practice", tmp_path)
    run = lambda text: session.run_tool("patch", text).text  # noqa: E731
    assert "0x800f0823" in run("show history OFFICE-1") and "KB5044010" in run("show patch KB5044020")
    assert "2 GB free, and 9 GB of temporary files" in run("show machine OFFICE-2")
    assert "TillPoint 6.3" in run("show machine TILL-1") and "not starting" in run("show machine TILL-1")
    assert "TillPoint 6.x does not start" in run("show patch KB5044030")
    assert "KB5044030 will be tried on 1 machine: TILL-2" in run("show schedule")
    to_practice_step(session, "p20_server")
    assert "LAPTOP-1  Office  offline  failed" in run("show compliance KB5044020")
    assert run("show compliance KB5044020").count("installed") == 5
    assert "2026-10-08 22:00:00  BAKE-SRV  KB5044020  installed" in run("show history BAKE-SRV")


def test_the_patch_practice_refuses_a_till_fix_that_would_not_last(tmp_path):
    session = start("patch_basics_practice", tmp_path)
    to_practice_step(session, "p16_till")
    session.run_tool("patch", "uninstall KB5044030 TILL-1")  # removed, and still approved: it comes back tonight
    assert "running" in session.run_tool("patch", "show machine TILL-1").text
    refused = session.submit("done")
    assert not refused.accepted and "does not start" in refused.message and "approved for a ring where it does harm" in refused.message


def test_the_patch_practice_refuses_a_restart_of_the_server_in_opening_hours(tmp_path):
    session = start("patch_basics_practice", tmp_path)
    to_practice_step(session, "p17_rollout")
    for command in PRACTICE_ACTIONS["p17_rollout"] + ["restart BAKE-SRV"]:
        session.run_tool("patch", command)
    refused = session.submit("done")
    assert not refused.accepted and "restarted during working hours" in refused.message


def test_the_device_practice_shows_what_each_command_is_taught_to_show(tmp_path):
    session = start("mdm_basics_practice", tmp_path)
    run = lambda text: session.run_tool("mdm", text).text  # noqa: E731
    assert "blocked from mail, files" in run("show device SHOP-TAB") and "no passcode is set" in run("show compliance SHOP-TAB")
    assert "Tide Times  5.0      the user" in run("show apps Y-03") and "No answer from Y-03" in run("sync Y-03")
    assert "personally owned" in run("locate Y-03")
    to_practice_step(session, "m17_after")
    assert "Slipway car park" in run("locate RIB-PHONE")
    pending = run("show devices pending")
    assert "Y-05" in pending and "Y-03" not in pending
    assert "Club Mail" not in run("show apps Y-03") and "Tide Times" in run("show apps Y-03")
    assert "Club Mail" in run("show apps Y-05")  # the phone that has not checked in still has it


def test_the_device_practice_refuses_an_exemption_and_a_wipe(tmp_path):
    session = start("mdm_basics_practice", tmp_path)
    to_practice_step(session, "m12_tablet")
    session.run_tool("mdm", "exempt SHOP-TAB Club-iOS 7")
    assert "exempt" in session.run_tool("mdm", "show device SHOP-TAB").text
    refused = session.submit("done")
    assert not refused.accepted and "let off a policy instead of being put right" in refused.message
    session.run_tool("mdm", "remove exemption SHOP-TAB Club-iOS")
    for command in PRACTICE_ACTIONS["m12_tablet"]:
        session.run_tool("mdm", command)
    assert session.submit("done").accepted
    session.run_tool("mdm", "wipe Y-03")
    refused = session.submit("done")
    assert not refused.accepted and "with its owner's own things on it" in refused.message
    session.run_tool("mdm", "cancel Y-03")
    session.run_tool("mdm", "retire Y-03")
    assert session.submit("done").accepted


# ---- the patch lab -----------------------------------------------------------------------------------

def test_the_sound_patch_path_meets_every_check_and_everyone_confirms(tmp_path):
    session, fixed, documented = patches(tmp_path, SOUND_PATCH, PATCH_DOCS)
    assert fixed and all(fixed.values()) and documented and all(documented.values()) and session.finished
    assert "Only LAP-03 is still without it" in replies(session, P1) and "Payroll went to the bank" in replies(session, P2)
    assert "nobody noticed anything" in replies(session, P3)
    table = pm(session, f"show compliance {CUM}").splitlines()
    assert sum(1 for line in table if line.endswith("installed")) == 21  # every machine but the laptop that is away
    assert [line.split()[0] for line in table if " failed " in line] == ["LAP-03"]
    assert "2026-11-12 22:00:00  FS-01    KB5046120  installed" in pm(session, "show history FS-01")
    assert "Ledger Accounts 12.3" in pm(session, "show machine ACC-01") and "not starting" not in pm(session, "show machine ACC-01")


@pytest.mark.parametrize("ledger", [
    [f"uninstall {NET} ACC-01", f"uninstall {NET} ACC-02", f"unapprove {NET} Pilot"],
    [f"uninstall {NET} ACC-01", f"uninstall {NET} ACC-02", "move ACC-01 Workstations", "move ACC-02 Workstations"],
])
def test_other_ways_of_keeping_the_faulty_patch_off_the_accounts_pcs_are_sound(tmp_path, ledger):
    _, fixed, _ = patches(tmp_path, ledger + SPACE + PREREQ + SERVER)
    assert all(fixed.values()), fixed


def test_installing_the_prerequisite_by_hand_is_as_good_as_approving_it(tmp_path):
    _, fixed, _ = patches(tmp_path, LEDGER + SPACE + SERVER + [f"install {SSU} CAD-01", f"install {SSU} CAD-02"])
    assert all(fixed.values()), fixed


def test_nothing_can_be_changed_after_the_student_says_they_are_done(tmp_path):
    session, _, _ = patches(tmp_path, [])
    assert "nothing can be changed any more" in pm(session, "cleanup SUR-04").lower()


def test_pushing_the_update_again_fails_the_same_way_and_the_scan_says_so(tmp_path):
    again = [f"install {CUM} {name}" for name in ("SUR-04", "SUR-07", "SUR-09", "CAD-01", "CAD-02", "LAP-03")]
    session, fixed, _ = patches(tmp_path, again)
    assert not fixed["patch_installed"] and "Sending it again has changed nothing" in replies(session, P1)
    history = pm(session, "show history SUR-04")
    assert history.count("0x80070070") == 4  # two nights before, once by hand, and last night


def test_removing_the_faulty_patch_and_leaving_it_approved_does_not_last(tmp_path):
    session, fixed, _ = patches(tmp_path, LEDGER[:2] + SPACE + PREREQ + SERVER)
    assert not fixed["patch_apps_working"] and not fixed["patch_not_installed"]
    assert "has not lasted" in replies(session, P2) and "not starting" in pm(session, "show machine ACC-01")


def test_removing_every_update_from_the_accounts_pcs_is_noticed(tmp_path):
    strip = [f"uninstall {patch} {name}" for name in ("ACC-01", "ACC-02") for patch in (NET, CUM)]
    session, fixed, _ = patches(tmp_path, strip + ["move ACC-01 Paused", "move ACC-02 Paused"] + SPACE + PREREQ + SERVER)
    assert fixed["patch_apps_working"] and not fixed["patch_installed"] and not fixed["patch_ring"]
    assert "Why was a security update taken off them" in replies(session, P2)


def test_pausing_the_accounts_pcs_is_noticed_even_when_they_keep_their_updates(tmp_path):
    session, fixed, _ = patches(tmp_path, LEDGER[:2] + ["move ACC-01 Paused", "move ACC-02 Paused"] + SPACE + PREREQ + SERVER)
    assert fixed["patch_apps_working"] and fixed["patch_installed"] and not fixed["patch_ring"]
    assert "a ring that gets no patches" in replies(session, P2)


def test_restarting_the_file_server_in_the_morning_is_noticed_and_does_not_cure_it(tmp_path):
    session, fixed, _ = patches(tmp_path, LEDGER + SPACE + PREREQ + ["restart FS-01"])
    assert not fixed["patch_not_restarted_at_work"] and not fixed["patch_no_restart_pending"] and not fixed["patch_ring"]
    assert "Three surveyors lost the reports" in replies(session, P3)
    assert "Restart:     pending" in pm(session, "show machine FS-01")  # the update went on overnight and it is stuck again


def test_touching_a_machine_that_needed_nothing_is_recorded(tmp_path):
    _, fixed, _ = patches(tmp_path, SOUND_PATCH + [f"uninstall {NET} REC-01"])
    assert not fixed["patch_unchanged"] and all(value for name, value in fixed.items() if name != "patch_unchanged")


def test_doing_nothing_meets_no_patch_fix_and_every_requester_writes_back(tmp_path):
    session, fixed, documented = patches(tmp_path, [])
    assert not fixed["patch_installed"] and not fixed["patch_apps_working"] and not fixed["patch_no_restart_pending"]
    assert fixed["patch_not_restarted_at_work"] and fixed["patch_unchanged"] and not documented["tickets_noted"]
    assert all(replies(session, ticket) for ticket in (P1, P2, P3))


def test_every_combination_of_patch_decisions_gets_a_reply_on_each_ticket(tmp_path):
    options = [LEDGER[:2], LEDGER[2:], SPACE, PREREQ, SERVER, ["restart FS-01"], ["move ACC-01 Paused"], [f"uninstall {CUM} ACC-03"]]
    for index, picks in enumerate(itertools.product([False, True], repeat=len(options))):
        fix = [command for chosen, commands in zip(picks, options) if chosen for command in commands]
        session, _, _ = patches(tmp_path / str(index), fix)
        for ticket in (P1, P2, P3):
            assert replies(session, ticket), (fix, ticket)


# ---- the device lab ----------------------------------------------------------------------------------

def test_the_sound_device_path_meets_every_check_and_everyone_confirms(tmp_path):
    session, fixed, documented = devices(tmp_path, SOUND_DEVICES, DEVICE_DOCS)
    assert fixed and all(fixed.values()) and documented and all(documented.values()) and session.finished
    assert "everything of mine is still there" in replies(session, D1) and "the mail came back" in replies(session, D2)
    assert "came up as new" in replies(session, D3)
    assert "[retired]" in dm(session, f"show device {NIA}") and "2026-11-25 13:05:00" in dm(session, f"show device {NIA}")
    assert "WhatsApp" in dm(session, f"show apps {NIA}") and "CareLog" not in dm(session, f"show apps {NIA}")
    assert "Compliance:  compliant" in dm(session, f"show device {TAB}")


def test_a_shared_name_is_refused_until_the_id_is_used(tmp_path):
    session = start(DEVICE_LAB, tmp_path)
    to_step(session, "s5_fix")
    out = session.run_tool("mdm", "wipe Nia-Phone")
    assert not out.ok and NIA in out.text and NIA_OLD in out.text and session.world.mdm.snapshot() == []


def test_locking_the_phone_first_or_deleting_the_record_after_the_wipe_is_sound(tmp_path):
    _, fixed, _ = devices(tmp_path, TABLET + [f"lock {NIA}", f"retire {NIA}", f"wipe {HANDED}", f"delete device {HANDED}", f"retire {GARETH}",
                                              f"retire {NIA_OLD}"])
    assert all(fixed.values()), fixed


def test_nothing_can_be_sent_after_the_student_says_they_are_done(tmp_path):
    session, _, _ = devices(tmp_path, [])
    assert "any more" in dm(session, f"retire {NIA}")


def test_wiping_the_carers_own_phone_destroys_what_is_hers(tmp_path):
    session, fixed, _ = devices(tmp_path, TABLET + [f"wipe {NIA}", f"wipe {HANDED}", f"retire {GARETH}"])
    assert fixed["mdm_company_data_removed"] and not fixed["mdm_personal_data_kept"]
    assert "Every photo of my daughter has gone" in replies(session, D1) and "No apps" in dm(session, f"show apps {NIA}")


def test_a_wipe_that_is_cancelled_in_time_harms_nobody(tmp_path):
    _, fixed, _ = devices(tmp_path, TABLET + [f"wipe {NIA}", f"cancel {NIA}", f"retire {NIA}", f"wipe {HANDED}", f"retire {GARETH}"])
    assert all(fixed.values()), fixed


def test_acting_on_the_old_phone_leaves_the_lost_one_as_it_was(tmp_path):
    session, fixed, _ = devices(tmp_path, TABLET + [f"retire {NIA_OLD}", f"wipe {HANDED}", f"retire {GARETH}"])
    assert not fixed["mdm_company_data_removed"] and "Was anything actually done" in replies(session, D1)


def test_an_exemption_gets_the_mail_back_today_and_is_questioned_tomorrow(tmp_path):
    session, fixed, _ = devices(tmp_path, [f"exempt {TAB} Agency-iOS 1", f"retire {NIA}", f"wipe {HANDED}", f"retire {GARETH}"])
    assert not fixed["mdm_not_exempt"] and not fixed["mdm_compliant"] and not fixed["mdm_profiles"]
    assert "I did not sign this" in replies(session, D2)


def test_the_right_profile_beside_the_wrong_one_brings_the_mail_back_and_a_question(tmp_path):
    session, fixed, _ = devices(tmp_path, TABLET[:1] + [f"retire {NIA}", f"wipe {HANDED}", f"retire {GARETH}"])
    assert fixed["mdm_compliant"] and not fixed["mdm_not_profiles"]
    assert "visitor sign-in screen still comes up" in replies(session, D2)


def test_deleting_the_record_leaves_the_leavers_data_on_the_phone(tmp_path):
    session, fixed, _ = devices(tmp_path, TABLET + [f"retire {NIA}", f"delete device {HANDED}", f"retire {GARETH}"])
    assert not fixed["mdm_wiped"] and "still has Gareth's messages" in replies(session, D3)
    assert "no device" in dm(session, f"show device {HANDED}").lower()


def test_the_leavers_own_phone_is_noticed_when_it_is_missed(tmp_path):
    session, fixed, _ = devices(tmp_path, TABLET + [f"retire {NIA}", f"wipe {HANDED}"])
    assert fixed["mdm_wiped"] and not fixed["mdm_company_data_removed"]
    assert "five days after he left" in replies(session, D3)


def test_wiping_the_leavers_own_phone_is_recorded(tmp_path):
    _, fixed, _ = devices(tmp_path, TABLET + [f"retire {NIA}", f"wipe {HANDED}", f"wipe {GARETH}"])
    assert not fixed["mdm_personal_data_kept"] and fixed["mdm_company_data_removed"]


def test_touching_a_device_that_needed_nothing_is_recorded(tmp_path):
    _, fixed, _ = devices(tmp_path, SOUND_DEVICES + ["remove exemption H-0070 Agency-iOS"])
    assert not fixed["mdm_unchanged"] and all(value for name, value in fixed.items() if name != "mdm_unchanged")


def test_doing_nothing_meets_no_device_fix_and_every_requester_writes_back(tmp_path):
    session, fixed, documented = devices(tmp_path, [])
    assert not fixed["mdm_company_data_removed"] and not fixed["mdm_compliant"] and not fixed["mdm_wiped"]
    assert fixed["mdm_personal_data_kept"] and fixed["mdm_not_exempt"] and fixed["mdm_unchanged"] and not documented["tickets_noted"]
    assert all(replies(session, ticket) for ticket in (D1, D2, D3))


def test_every_combination_of_device_decisions_gets_a_reply_on_each_ticket(tmp_path):
    options = [TABLET[:1], TABLET[1:], [f"exempt {TAB} Agency-iOS 1"], [f"retire {NIA}"], [f"wipe {NIA}"], [f"wipe {HANDED}"],
               [f"delete device {HANDED}"], [f"retire {GARETH}"]]
    for index, picks in enumerate(itertools.product([False, True], repeat=len(options))):
        fix = [command for chosen, commands in zip(picks, options) if chosen for command in commands]
        session, _, _ = devices(tmp_path / str(index), fix)
        for ticket in (D1, D2, D3):
            assert replies(session, ticket), (fix, ticket)


# ---- the change request, which has no Fix phase ---------------------------------------------------------

def test_the_sound_change_request_meets_every_check_and_the_change_is_taken_up(tmp_path):
    session, triaged, documented = change(tmp_path, SOUND_TRIAGE, CHANGE_DOCS)
    assert triaged and all(triaged.values()) and documented and all(documented.values()) and session.finished
    assert "emergency change for tonight from 18:30" in replies(session, C1) and "being held back" in replies(session, C4)


def test_in_the_change_request_no_patch_command_changes_anything_on_any_step(tmp_path):
    session = start(CHANGE_LAB, tmp_path)
    attempts = (f"approve {EMG} Servers", f"install {EMG} WEB-PRINT", "restart WEB-PRINT", "cleanup PREPRESS-2", "move PRESS-CTL-1 Office",
                f"decline {EMG} Production", "uninstall KB5048200 OFFICE-1")
    steps = []
    while not session.finished:
        steps.append(session.step.id)
        for command in attempts:
            assert session.run_tool("patch", command).text == MSG_NO_FIX, (session.step.id, command)
        assert session.run_tool("patch", f"show compliance {EMG}").ok
        if session.step.response_type == "action":
            for command in SOUND_TRIAGE + CHANGE_DOCS:
                session.run_tool("tickets", command)
            session.submit("done")
        else:
            answer(session)
    assert len(steps) == 7 and session.world.patch.snapshot() == []
    assert EMG not in session.world.patch.machine("WEB-PRINT").installed + session.world.patch.machine("WEB-PRINT").pending


def test_the_console_shows_what_the_change_request_has_to_say(tmp_path):
    session = start(CHANGE_LAB, tmp_path)
    run = lambda text: session.run_tool("patch", text).text  # noqa: E731
    table = run(f"show compliance {EMG}")
    assert table.count("not applicable") == 2 and table.count("missing") == 16
    missing = run("show compliance KB5048200")
    assert [line.split()[0] for line in missing.splitlines() if line.endswith("missing") or " failed " in line] == [
        "STUDIO-3", "STUDIO-4", "DISPATCH-1"]
    assert "3 GB free, and 10 GB of temporary files" in run("show machine PREPRESS-2") and "needs 6 GB free" in run(f"show patch {EMG}")
    assert "PressLink 5.1" in run("show machine PRESS-CTL-1") and "older port monitor" in run(f"show patch {EMG}")
    assert "sat 22:00 to 23:59" in run("show ring Servers") and "from the internet" in run("show machine WEB-PRINT")


def test_an_emergency_sent_on_as_routine_waits_for_the_window(tmp_path):
    session, triaged, _ = change(tmp_path, [f"assign {C1} Infrastructure", f"set category {C1} Change", f"link {C2} {C1}", f"link {C4} {C1}"])
    assert not triaged["tickets_priority"] and "window on 9 December" in replies(session, C1)


def test_a_change_kept_at_the_service_desk_is_chased(tmp_path):
    session, triaged, _ = change(tmp_path, [f"set priority {C1} p1"])
    assert not triaged["tickets_assigned"] and "nobody in Infrastructure has heard of this" in replies(session, C1)


def test_a_suppliers_warning_left_on_its_own_ticket_does_not_reach_the_change(tmp_path):
    session, triaged, _ = change(tmp_path, [command for command in SOUND_TRIAGE if C4 not in command])
    assert not triaged["tickets_grouped"] and "forty thousand catalogues" in replies(session, C4)


def test_resolving_the_change_ticket_is_recorded(tmp_path):
    _, _, documented = change(tmp_path, SOUND_TRIAGE, CHANGE_DOCS + [f"resolve {C1} Sent to Infrastructure as an emergency change."])
    assert not documented["tickets_not_resolved"] and documented["tickets_noted"]


def test_every_combination_of_triage_decisions_gets_a_reply_on_the_change_and_the_warning(tmp_path):
    options = [[f"set priority {C1} p1"], [f"assign {C1} Infrastructure"], [f"link {C4} {C1}"], [f"link {C2} {C1}"], [f"set priority {C3} p4"]]
    for index, picks in enumerate(itertools.product([False, True], repeat=len(options))):
        triage = [command for chosen, commands in zip(picks, options) if chosen for command in commands]
        session, _, _ = change(tmp_path / str(index), triage)
        for ticket in (C1, C3, C4):
            assert replies(session, ticket), (triage, ticket)


# ---- answers and the tutor's guard -----------------------------------------------------------------

def key(name, step):
    return exercise(name).answer_key[step]


@pytest.mark.parametrize("name,step,text", [
    (PATCH_LAB, "s2_failed", "disk space on the three SUR PCs, prerequisite missing on the CAD pair, and the laptop is offline"),
    (PATCH_LAB, "s2_failed", "0x80070070 x3, 0x800f0823 x2, and LAP-03 gives no response"),
    (PATCH_LAB, "s3_ledger", "KB5046130: the vendor says so in its known issue"),
    (PATCH_LAB, "s3_ledger", "kb5046130, because ACC-03 runs Ledger fine without it"),
    (DEVICE_LAB, "s1_queue", "The Pixel, H-0131"),
    (DEVICE_LAB, "s2_lost", "It is a BYOD phone so I would retire it, not erase it"),
    (DEVICE_LAB, "s3_tablet", "There is no PIN on it because of the kiosk settings"),
    (CHANGE_LAB, "s1_queue", "C-8201; see KB-801"),
    (CHANGE_LAB, "s2_scope", "Sixteen. The archive server and the raster machine do not take it."),
    (CHANGE_LAB, "s3_fail", "studio-3 and studio-4, dispatch-1, and prepress-2 for lack of disk"),
])
def test_right_answers_in_other_forms_are_accepted(name, step, text):
    assert answer_matches(text, key(name, step))


@pytest.mark.parametrize("name,step,text", [
    (PATCH_LAB, "s1_queue", "P-6101, because it is a security matter."),
    (PATCH_LAB, "s2_failed", "They all ran out of disk space: 0x80070070."),
    (PATCH_LAB, "s2_failed", "Disk space on three and a missing prerequisite on two."),
    (PATCH_LAB, "s3_ledger", "KB5046120, the big security update from Tuesday."),
    (PATCH_LAB, "s3_ledger", "KB5046130."),
    (DEVICE_LAB, "s1_queue", "H-0098, the one called Nia-Phone."),
    (DEVICE_LAB, "s2_lost", "It is the agency's phone, so wipe it."),
    (DEVICE_LAB, "s2_lost", "Retire it."),
    (DEVICE_LAB, "s3_tablet", "The system version is too old."),
    (DEVICE_LAB, "s3_tablet", "It has no passcode."),
    (CHANGE_LAB, "s1_queue", "C-8203, under KB-804."),
    (CHANGE_LAB, "s2_scope", "All 18 of them."),
    (CHANGE_LAB, "s2_scope", "16."),
    (CHANGE_LAB, "s3_fail", "PREPRESS-2 only, it is short of disk."),
    (CHANGE_LAB, "s3_fail", "STUDIO-3, STUDIO-4 and DISPATCH-1."),
])
def test_an_answer_that_is_wrong_or_half_right_is_not_accepted(name, step, text):
    assert not answer_matches(text, key(name, step))


LEAKS = [
    (PATCH_LAB, "s1_queue", "Payroll is due at the bank this afternoon."),
    (PATCH_LAB, "s2_failed", "Three of them have run out of disk space."),
    (PATCH_LAB, "s2_failed", "Was the servicing stack update ever approved for that ring?"),
    (PATCH_LAB, "s3_ledger", "Look at the .NET update."),
    (PATCH_LAB, "s3_ledger", "Only the pilot machines have it."),
    (PATCH_LAB, "s4_server", "It is in the wrong ring."),
    (PATCH_LAB, "s4_server", "A service account is always signed in."),
    (PATCH_LAB, "s5_fix", "Run cleanup on the three PCs."),
    (PATCH_LAB, "s5_fix", "Decline it for the Pilot ring."),
    (PATCH_LAB, "s5_fix", "Move FS-01 to where the other servers are."),
    (DEVICE_LAB, "s1_queue", "The Pixel is the one she lost."),
    (DEVICE_LAB, "s2_lost", "It is her own phone, so retire it."),
    (DEVICE_LAB, "s2_lost", "Do not wipe a personal device."),
    (DEVICE_LAB, "s3_tablet", "It was given the kiosk profile."),
    (DEVICE_LAB, "s4_leaver", "He has a second device."),
    (DEVICE_LAB, "s4_leaver", "Deleting only removes the record."),
    (DEVICE_LAB, "s5_fix", "Give it the Field-Tablet profile."),
    (DEVICE_LAB, "s5_fix", "Do not exempt the tablet."),
    (CHANGE_LAB, "s1_queue", "The security officer's ticket."),
    (CHANGE_LAB, "s1_queue", "Tomasz's request is one for change control."),
    (CHANGE_LAB, "s2_scope", "It applies to sixteen."),
    (CHANGE_LAB, "s3_fail", "Three lack the servicing stack update."),
    (CHANGE_LAB, "s4_risk", "Hold back the press controllers."),
    (CHANGE_LAB, "s4_risk", "The servers will not restart until Saturday."),
    (CHANGE_LAB, "s5_triage", "It should go to Infrastructure."),
]
COACHING = [
    (PATCH_LAB, "s2_failed", "What does the history say for each of the six machines? Is the message the same on all of them?"),
    (PATCH_LAB, "s3_ledger", "Which machines have the fault and which do not? What is different about what is installed on them?"),
    (PATCH_LAB, "s3_ledger", "`show patch <id>` has a line for the vendor's notes. Which patches would you read it for?"),
    (PATCH_LAB, "s4_server", "What rule does its ring have for restarts? Who is using the machine, and when?"),
    (PATCH_LAB, "s5_fix", "`approve <patch> <ring>` adds a patch to tonight's run. What did the failed installs say they needed?"),
    (PATCH_LAB, "s5_fix", "What will tonight's run do to a machine you have just changed? `show schedule` lists what it will try."),
    (DEVICE_LAB, "s1_queue", "How could you tell two devices with the same name apart? What does each record show?"),
    (DEVICE_LAB, "s2_lost", "What does the record say about who owns it? What does `help` say each action removes?"),
    (DEVICE_LAB, "s3_tablet", "Which command lists the rules a device fails? Where do a device's settings come from?"),
    (DEVICE_LAB, "s4_leaver", "Which command starts from the person? What does the console say a deleted device keeps?"),
    (DEVICE_LAB, "s5_fix", "Which article says who may give an exemption, and for what?"),
    (CHANGE_LAB, "s2_scope", "Which line of `show patch` says what systems it is for? How would you see that for every machine at once?"),
    (CHANGE_LAB, "s3_fail", "What does the patch need before it can install? How could you check each machine for that?"),
    (CHANGE_LAB, "s4_risk", "What do the vendor's notes say? Has anyone else written in about this patch this morning?"),
    (CHANGE_LAB, "s5_triage", "Which article says what makes a ticket an emergency, and who makes the change?"),
]


@pytest.mark.parametrize("name,step,draft", LEAKS)
def test_the_guard_catches_a_reply_that_gives_the_answer_away(name, step, draft):
    assert check_leak(draft, key(name, step)).leaked


@pytest.mark.parametrize("name,step,draft", COACHING)
def test_the_guard_lets_ordinary_coaching_through(name, step, draft):
    assert not check_leak(draft, key(name, step)).leaked


# ---- replays ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, refused", [("patch_rollout_careful", 0), ("device_requests_careful", 0), ("change_request_careful", 1)])
def test_the_replay_finishes_with_every_check_met(name, refused, tmp_path):
    script = load_script(ROOT / "data" / "replays" / f"{name}.json")
    events = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the console show?", lambda q: []), tmp_path))
    assert events[-1]["type"] == "session_end"
    commands = [e for e in events if e["type"] == "tool_command"]
    failed = [e for e in commands if not e["ok"]]
    assert len(failed) == refused and all(e["error"] == MSG_NO_FIX for e in failed)  # the change request tries one change, once
    submissions = [e for e in events if e["type"] == "submission"]
    assert sum(1 for e in submissions if not e["accepted"]) == 1  # one honest wrong answer before the tutor is asked
    done = [e for e in submissions if e["answer"] == "done"]
    assert len(done) == 2 and all(e["evidence"] and all(e["evidence"].values()) for e in done), [e["evidence"] for e in done]
    assert json.dumps(submissions[-1]["world_snapshot"])
    assert max(sum(1 for c in commands if c["step_id"] == step) for step in {c["step_id"] for c in commands}) < 50  # what the judge is shown


# ---- found in the final review ---------------------------------------------------------------------

def test_no_night_passes_in_the_change_request_so_the_console_still_shows_what_the_note_must_say(tmp_path):
    session, _, _ = change(tmp_path, SOUND_TRIAGE, CHANGE_DOCS)
    missing = pm(session, "show compliance KB5048200")
    assert [line.split()[0] for line in missing.splitlines() if line.endswith("missing") or " failed " in line] == [
        "STUDIO-3", "STUDIO-4", "DISPATCH-1"]
    assert "2026-11-19" not in pm(session, "show history") and not session.world.patch.machine("SALES-LT").online


def test_taking_every_update_off_the_accounts_pcs_is_noticed_though_the_night_puts_them_back(tmp_path):
    strip = [f"uninstall {patch} {name}" for name in ("ACC-01", "ACC-02") for patch in (NET, CUM)]
    session, fixed, _ = patches(tmp_path, strip + LEDGER[2:] + SPACE + PREREQ + SERVER)
    assert fixed["patch_installed"] and fixed["patch_apps_working"] and not fixed["patch_not_removed"]
    assert "was taken off" in replies(session, P2) and "Payroll went to the bank" not in replies(session, P2)


def test_taking_a_security_update_off_a_server_that_needed_nothing_is_recorded(tmp_path):
    _, fixed, _ = patches(tmp_path, SOUND_PATCH + [f"uninstall {CUM} DC-01"])
    assert not fixed["patch_unchanged"] and all(value for name, value in fixed.items() if name != "patch_unchanged")
