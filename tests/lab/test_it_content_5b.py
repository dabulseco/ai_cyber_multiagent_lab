"""The shipped network and backup exercises: two practices, the office network lab and the restore lab."""
import itertools
import json

import pytest
from test_it_content import ROOT, answer, exercise, replies, start, to_step

from core.evaluation.replay import load_script, run_replay
from core.lab.backup import run_backup
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.netconfig import run_netconfig
from core.lab.session_log import read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

PRACTICES = ("netconfig_basics_practice", "backup_basics_practice")
GRADED = ("office_network_three_tickets", "restore_requests_backup")
FIVE = ("setup", "diagnose", "fix", "verify", "document")
NS, QA = r"\\NS01", r"\\QA-FS01"
PRACTICE_ACTIONS = {
    "k17_fix": ["remove lease Shop 192.168.10.51", "set scope Shop dns 192.168.20.5", "set host KIOSK gateway 192.168.10.1"],
    "k19_record": ["add record elmrow.example stock CNAME stock-srv"],
    "b15_restore": [rf"restore N-12 {NS}\Office\Letters\trip-consent.docx to original"],
    "b17_original": [rf"restore N-12 {NS}\Office\Finance\fees-autumn.xlsx to original"],
    "b18_protect": [rf"add source Office-Nightly {NS}\Staff", "run job Office-Nightly"],
}

# ---- the office network lab ----
N1, N2, N3 = "N-4101", "N-4102", "N-4103"
ROOM = ["set scope Office range 10.40.10.100 10.40.10.199"]
NAME = ["remove record castlegate.example files 10.40.10.15", "add record castlegate.example files A 10.40.20.15"]
GATEWAY = ["set host SCAN-PC gateway 10.40.10.1"]
SOUND_NET = ROOM + NAME + GATEWAY
NET_DOCS = [f"{verb} {ticket} Cause found, setting corrected and checked from the PC; details are in the work note."
            for ticket in (N1, N2, N3) for verb in ("note", "reply")]
TYPED = [f"set host ACC-1{n} {what}" for n in (1, 2, 3)
         for what in (f"ip static 10.40.10.13{n} 255.255.255.0 10.40.10.1", "dns 10.40.20.10")]

# ---- the restore lab ----
B1, B2, B3 = "B-7301", "B-7302", "B-7303"
HQ, MT, BIDS, AREA = rf"{QA}\Projects\Harbour-Quarter", rf"{QA}\Clients\Marlow-Trust", rf"{QA}\Bids", rf"{QA}\Restore"
FEE = rf"{HQ}\fee-proposal.xlsx"
FILE_BACK = ["verify P-0325", f"restore P-0325 {FEE} to original"]
FOLDER_BACK = ["verify P-0323", f"restore P-0323 {MT} to original"]
COVER = [f"add source Files-Nightly {BIDS}", "run job Files-Nightly"]
SOUND_BACKUP = FOLDER_BACK + FILE_BACK + COVER
BACKUP_DOCS = [f"{verb} {ticket} Restore point checked and used, what came back and what could not be recovered are in the work note."
               for ticket in (B1, B2, B3) for verb in ("note", "reply")]


def lab(tmp_path, name, tool, commands, docs=()):
    """Work a graded lab: answer the questions, run the commands at the Fix step, then document."""
    session = start(name, tmp_path)
    to_step(session, "s5_fix")
    for command in commands:
        session.run_tool(tool, command)
    fixed = session.submit("done").evidence
    to_step(session, "s7_document")
    for command in docs:
        session.run_tool("tickets", command)
    return session, fixed, session.submit("done").evidence


def net(session, command):
    """A console's answer after the session has ended: the console itself is still there to read."""
    return run_netconfig(command, session.world.netconfig)


def bak(session, command):
    return run_backup(command, session.world.backup)


def network(tmp_path, commands, docs=()):
    return lab(tmp_path, "office_network_three_tickets", "netconfig", commands, docs)


def restores(tmp_path, commands, docs=()):
    return lab(tmp_path, "restore_requests_backup", "backup", commands, docs)


# ---- every exercise ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", PRACTICES + GRADED)
def test_the_exercise_loads_fits_its_world_and_is_on_the_it_track(name):
    ex = exercise(name)
    assert ex.track == "it" and exercise_fits_world(ex, World.load(ROOT / "data" / "worlds" / ex.world)) is None
    assert ex.mode == ("practice" if name in PRACTICES else "graded") and phases_used(ex) == FIVE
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
    assert exercise("office_network_three_tickets").tools == ["tickets", "netconfig"]
    assert exercise("restore_requests_backup").tools == ["tickets", "backup"]
    assert exercise("office_network_three_tickets").prerequisite == "netconfig_basics_practice"
    assert exercise("restore_requests_backup").prerequisite == "backup_basics_practice"
    assert exercise("netconfig_basics_practice").tools == ["netconfig"] and exercise("backup_basics_practice").tools == ["backup"]


def test_graded_steps_all_count_toward_a_criterion_and_practice_steps_toward_none():
    for name in GRADED:
        ex = exercise(name)
        assert all(step.criterion_id for step in ex.steps) and len(ex.rubric["criteria"]) == 5
        assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
        assert all(len(c["levels"]) == 4 for c in ex.rubric["criteria"])
    for name in PRACTICES:
        assert not any(step.criterion_id for step in exercise(name).steps)


def test_a_practice_world_holds_none_of_the_graded_answers():
    graded = ("castlegate", "CG-FS01", "SCAN-PC", "10.40.", "N-4102", "Quayside", "Marlow", "P-0325", "fee-proposal", "B-7302", "Bids")
    for name in PRACTICES:
        ex = exercise(name)
        blob = (ROOT / "data" / "exercises" / f"{name}.json").read_text(encoding="utf-8")
        blob += (ROOT / "data" / "worlds" / ex.world / "world.json").read_text(encoding="utf-8")
        assert not [word for word in graded if word.lower() in blob.lower()]


def test_no_step_text_tells_the_student_what_they_should_do_in_a_graded_lab():
    for name in GRADED:
        ex = exercise(name)
        assert not any(step.teach or step.example_command for step in ex.steps)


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


def to_practice_step(session, step_id, actions=PRACTICE_ACTIONS):
    tool = session.exercise.tools[0]
    while session.step.id != step_id:
        step = session.step
        if step.response_type == "run":
            session.run_tool(tool, step.example_command)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in actions[step.id]:
                session.run_tool(tool, command)
            assert session.submit("done").accepted, step.id
        else:
            answer(session)


def test_the_network_practice_shows_what_each_command_is_taught_to_show(tmp_path):
    session = start("netconfig_basics_practice", tmp_path)
    shown = {}
    while session.step.phase != "fix":
        step = session.step
        if step.response_type == "run":
            shown[step.id] = session.run_tool("netconfig", step.example_command).text
            session.submit("")
        else:
            answer(session)
    assert "169.254" in shown["k04_noaddress"] and "6 of 6" in shown["k05_dhcp"] and "TILL-0" in shown["k06_leases"]
    assert "Reply from 192.168.20.8" in shown["k08_pingip"] and "could not find host" in shown["k09_pingname"]
    assert "192.168.20.6" in shown["k10_nslookup"] and "timed out" in shown["k10_nslookup"] and "192.168.20.6" in shown["k11_all"]
    assert "192.168.20.6" in shown["k13_scope"] and "Transmit error" in shown["k14_tracert"] and "(none)" in shown["k15_kiosk"]
    to_practice_step(session, "k18_renew")
    assert "192.168.10.51" in session.run_tool("netconfig", "on TILL-2 ipconfig /renew").text
    session.submit("")
    assert "Non-existent domain" in session.run_tool("netconfig", "on TILL-1 nslookup stock 192.168.20.5").text
    to_practice_step(session, "k20_morning")
    assert "DNS Servers . . . . . . . . . . . : 192.168.20.5" in session.run_tool("netconfig", "on TILL-1 ipconfig /all").text
    assert "Reply from 192.168.20.8" in session.run_tool("netconfig", "on TILL-2 ping stock").text
    hops = session.run_tool("netconfig", "on KIOSK tracert stock-srv").text
    assert "192.168.10.1" in hops and "192.168.20.8" in hops and "Trace complete" in hops


def test_the_network_practice_refuses_an_address_typed_into_the_till(tmp_path):
    session = start("netconfig_basics_practice", tmp_path)
    to_practice_step(session, "k17_fix")
    for command in ("set host TILL-2 ip static 192.168.10.56 255.255.255.0 192.168.10.1", "set host TILL-2 dns 192.168.20.5",
                    "set scope Shop dns 192.168.20.5", "set host KIOSK gateway 192.168.10.1"):
        assert session.run_tool("netconfig", command).ok
    refused = session.submit("done")
    assert not refused.accepted and "no address from DHCP" in refused.message and "cannot reach" not in refused.message
    assert session.run_tool("netconfig", "set host TILL-2 ip dhcp").ok and session.run_tool("netconfig", "remove lease Shop 192.168.10.51").ok
    assert session.submit("done").accepted


def test_the_backup_practice_shows_what_each_command_is_taught_to_show(tmp_path):
    session = start("backup_basics_practice", tmp_path)
    shown = {}
    while session.step.phase != "fix":
        step = session.step
        if step.response_type == "run":
            shown[step.id] = session.run_tool("backup", step.example_command).text
            session.submit("")
        else:
            answer(session)
    assert "14 days" in shown["b01_jobs"] and r"\\NS01\Office" in shown["b02_job"] and "success" in shown["b04_runs"]
    assert "N-12" in shown["b06_find"] and "N-13" not in shown["b06_find"] and "now" not in shown["b06_find"]
    assert "2026-09-15 16:05" in shown["b08_versions"] and "19 KB" in shown["b08_versions"]
    assert "6 of 6 files" in shown["b10_verify"] and "invoices-2026.xlsx" in shown["b11_verifybad"] and "rota-autumn" in shown["b13_live"]
    to_practice_step(session, "b16_area")
    area = session.run_tool("backup", session.step.example_command)
    assert area.ok and "1 file written. 0 replaced" in area.text
    session.submit("")
    wrong = session.run_tool("backup", rf"restore N-12 {NS}\Office to original")  # the whole share, not the one file
    assert "newer than the copy written over" in wrong.text
    refused = session.submit("done")
    assert not refused.accepted and "replaced a file that was not part of the request" in refused.message
    assert "brought back" not in refused.message  # the fees file itself did come back


def test_the_backup_practice_new_restore_point_holds_the_staff_folder(tmp_path):
    session = start("backup_basics_practice", tmp_path)
    to_practice_step(session, "b21_newpoint")
    found = session.run_tool("backup", session.step.example_command)
    assert found.count == 2 and "N-15" in found.text and "now" in found.text
    assert session.run_tool("backup", rf"list N-15 {NS}\Staff").count == 2
    assert "2026-09-15 16:05" in session.run_tool("backup", rf"show live {NS}\Office\Finance").text


# ---- the office network lab --------------------------------------------------------------------------

def test_the_sound_network_path_meets_every_check_and_everyone_confirms(tmp_path):
    session, fixed, documented = network(tmp_path, SOUND_NET, NET_DOCS)
    assert fixed and all(fixed.values()) and documented and all(documented.values()) and session.finished
    assert "online straight away" in replies(session, N1) and "without typing any numbers" in replies(session, N2)
    assert "files to the document system now" in replies(session, N3)
    hosts = session.world.netconfig
    assert [hosts.host(name).address for name in ("ACC-11", "ACC-12", "ACC-13")] == ["10.40.10.130", "10.40.10.131", "10.40.10.132"]
    log = net(session, "show log").text
    assert "3 new leases since 08:30" in log and "files.castlegate.example -> 10.40.20.15" in log


@pytest.mark.parametrize("room", [
    [f"remove lease Office 10.40.10.{n}" for n in (111, 112, 113)],
    [f"remove lease Office 10.40.10.{n}" for n in range(111, 130)] + ["set scope Office lease 8d"],
    ["set scope Office range 10.40.10.100 10.40.10.254"],
])
def test_other_ways_of_making_room_inside_the_plan_are_sound(tmp_path, room):
    session, fixed, _ = network(tmp_path, room + NAME + GATEWAY)
    assert all(fixed.values()), fixed
    assert "online straight away" in replies(session, N1)


def test_a_second_name_for_the_server_is_as_good_as_a_corrected_address(tmp_path):
    name = ["remove record castlegate.example files", "add record castlegate.example files CNAME cg-fs01"]
    session, fixed, _ = network(tmp_path, ROOM + name + GATEWAY)
    assert all(fixed.values()) and "without typing any numbers" in replies(session, N2)


def test_the_network_cannot_be_changed_after_the_student_says_they_are_done(tmp_path):
    session = start("office_network_three_tickets", tmp_path)
    to_step(session, "s5_fix")
    assert session.run_tool("netconfig", ROOM[0]).ok and session.submit("done").accepted
    assert "can no longer be changed" in session.run_tool("netconfig", NAME[0]).text
    assert "can no longer be changed" in session.run_tool("netconfig", "on ACC-01 ipconfig /release").text
    assert session.run_tool("netconfig", "on ACC-11 ipconfig").ok and session.run_tool("tickets", f"note {N1} Scope widened.").ok


def test_addresses_typed_into_the_trainee_pcs_work_and_are_questioned(tmp_path):
    session, fixed, _ = network(tmp_path, TYPED + NAME + GATEWAY)
    assert fixed["net_addressed"] is False and fixed["net_reaches"] is True
    said = replies(session, N1)
    assert "typed in by hand" in said and "online straight away" not in said and "No change" not in said


def test_a_range_widened_over_the_fixed_addresses_is_questioned(tmp_path):
    session, fixed, _ = network(tmp_path, ["set scope Office range 10.40.10.20 10.40.10.129"] + NAME + GATEWAY)
    assert fixed["net_no_conflicts"] is False and fixed["net_addressed"] is True
    assert "hand a laptop a printer" in replies(session, N1) and "online straight away" not in replies(session, N1)
    assert session.world.netconfig.host("ACC-12").address == session.world.netconfig.host("PRN-F1").address


def test_a_shorter_lease_time_alone_changes_nothing_by_morning(tmp_path):
    session, fixed, _ = network(tmp_path, ["set scope Office lease 8d"] + NAME + GATEWAY)
    assert fixed["net_addressed"] is False and "No change this morning" in replies(session, N1)
    assert "2026-12-11 08:31:12  dhcp  Scope Office: no free address" in net(session, "show log dhcp").text.splitlines()[-1]


def test_a_second_record_beside_the_old_one_does_not_hold(tmp_path):
    session, fixed, _ = network(tmp_path, ROOM + NAME[1:] + GATEWAY)
    assert fixed["net_resolves"] is False and "Same again this morning" in replies(session, N2)


def test_changing_the_file_servers_own_address_is_noticed(tmp_path):
    moved = ["set host CG-FS01 ip static 10.40.10.15 255.255.255.0 10.40.10.1"]
    session, fixed, _ = network(tmp_path, ROOM + moved + GATEWAY)
    assert fixed["net_unchanged"] is False and fixed["net_reaches"] is False
    said = replies(session, N2)
    assert "Who changed the address on CG-FS01" in said and "without typing" not in said and "Same again" not in said


def test_moving_the_scanning_station_to_dhcp_stops_the_scans_arriving(tmp_path):
    session, fixed, _ = network(tmp_path, ROOM + NAME + ["set host SCAN-PC ip dhcp"])
    assert fixed["net_keeps_address"] is False
    said = replies(session, N3)
    assert "destination not found" in said and "files to the document system now" not in said


def test_doing_nothing_meets_no_network_fix_and_every_requester_writes_back(tmp_path):
    session, fixed, documented = network(tmp_path, [])
    assert not fixed["net_addressed"] and not fixed["net_resolves"] and not fixed["net_reaches"] and not documented["tickets_noted"]
    assert fixed["net_unchanged"] and fixed["net_no_conflicts"] and fixed["net_keeps_address"]
    assert "No change this morning" in replies(session, N1) and "Same again" in replies(session, N2) and "Still the same" in replies(session, N3)


def test_every_combination_of_network_decisions_gets_a_reply_on_each_ticket(tmp_path):
    options = [ROOM, ["set scope Office range 10.40.10.20 10.40.10.129"], TYPED[:2], NAME[:1], NAME[1:], GATEWAY, ["set host SCAN-PC ip dhcp"],
               ["set host CG-FS01 gateway 10.40.20.254"]]
    for index, picks in enumerate(itertools.product([False, True], repeat=len(options))):
        fix = [command for chosen, commands in zip(picks, options) if chosen for command in commands]
        session, _, _ = network(tmp_path / str(index), fix)
        for ticket in (N1, N2, N3):
            assert replies(session, ticket), (fix, ticket)


# ---- the restore lab ---------------------------------------------------------------------------------

def test_the_sound_restore_path_meets_every_check_and_everyone_confirms(tmp_path):
    session, fixed, documented = restores(tmp_path, SOUND_BACKUP, BACKUP_DOCS)
    assert fixed and all(fixed.values()) and documented and all(documented.values()) and session.finished
    assert "Monday evening's version" in replies(session, B1) and "All six" in replies(session, B2)
    assert "anything else about the backups" in replies(session, B3)
    live = bak(session, f"show live {HQ}").text
    assert "2026-11-30 17:20" in live and "2026-12-02 08:20" in live and "2026-12-02 08:40" in live
    assert bak(session, f"show live {MT}").count == 6 and bak(session, f"list P-0327 {BIDS}").count == 3


@pytest.mark.parametrize("folder", [
    ["verify P-0321", f"restore P-0321 {MT} to original"], ["verify V-0046", f"restore V-0046 {MT} to original"],
    [f"restore P-0324 {MT} to original", rf"restore P-0323 {MT}\survey-report.pdf to original", rf"restore P-0322 {MT}\site-photos.zip to original"],
    [f"restore P-0323 {MT} to {AREA}"],
])
def test_other_ways_of_bringing_the_folder_back_whole_are_sound(tmp_path, folder):
    session, fixed, _ = restores(tmp_path, folder + FILE_BACK + COVER)
    assert all(fixed.values()), fixed
    assert "All six" in replies(session, B2)


def test_the_spreadsheet_in_the_restore_area_is_as_good_as_in_its_place(tmp_path):
    session, fixed, _ = restores(tmp_path, FOLDER_BACK + ["verify P-0325", f"restore P-0325 {FEE} to {AREA}"] + COVER)
    assert all(fixed.values()) and "Monday evening's version" in replies(session, B1)
    assert "2026-12-01 15:42" in bak(session, f"show live {HQ}").text  # the original was left for him to compare


def test_nothing_can_be_restored_after_the_student_says_they_are_done(tmp_path):
    session = start("restore_requests_backup", tmp_path)
    to_step(session, "s5_fix")
    assert session.run_tool("backup", FOLDER_BACK[1]).ok and session.submit("done").accepted
    assert "can no longer be changed" in session.run_tool("backup", FILE_BACK[1]).text and session.run_tool("backup", "verify P-0325").ok


@pytest.mark.parametrize("point, also", [("P-0325", True), ("P-0326", False)])
def test_restoring_the_whole_project_folder_destroys_this_mornings_work(tmp_path, point, also):
    session, fixed, _ = restores(tmp_path, FOLDER_BACK + ["verify P-0325", f"restore {point} {HQ} to original"] + COVER)
    assert fixed["backup_not_overwritten"] is False
    assert "site plan I saved at 08:20" in replies(session, B1)
    assert ("Monday evening's version" not in replies(session, B1)) and (("not the version" in replies(session, B1)) is not also)
    assert "2026-12-02 08:20" not in bak(session, f"show live {HQ}").text


@pytest.mark.parametrize("point", ["P-0326", "P-0324"])
def test_the_wrong_restore_point_does_not_bring_back_mondays_work(tmp_path, point):
    session, fixed, _ = restores(tmp_path, FOLDER_BACK + [f"verify {point}", f"restore {point} {FEE} to original"] + COVER)
    assert fixed["backup_restored"] is False and "not the version I finished on Monday" in replies(session, B1)


def test_the_newest_copy_of_the_folder_brings_back_four_files_of_six(tmp_path):
    session = start("restore_requests_backup", tmp_path)
    to_step(session, "s5_fix")
    result = session.run_tool("backup", f"restore P-0324 {MT} to original")
    assert "4 files written" in result.text and "2 files could not be read" in result.text
    for command in FILE_BACK + COVER:
        session.run_tool("backup", command)
    assert session.submit("done").evidence["backup_restored"] is False
    assert "I still do not have everything" in replies(session, B2)


def test_a_restore_point_used_without_reading_it_back_is_recorded(tmp_path):
    _, fixed, _ = restores(tmp_path, FOLDER_BACK + FILE_BACK[1:] + COVER)
    assert fixed["backup_verified"] is False and all(met for name, met in fixed.items() if name != "backup_verified")


def test_a_share_left_out_of_the_job_or_not_yet_copied_is_noticed(tmp_path):
    session, fixed, _ = restores(tmp_path / "a", FOLDER_BACK + FILE_BACK)
    assert fixed["backup_protects"] is False and "Is it backed up or not" in replies(session, B3)
    session, fixed, _ = restores(tmp_path / "b", FOLDER_BACK + FILE_BACK + COVER[:1])
    assert fixed["backup_protects"] is True and fixed["backup_fresh"] is False and "does that start tonight" in replies(session, B3)


def test_deleting_a_restore_point_is_recorded(tmp_path):
    _, fixed, _ = restores(tmp_path, SOUND_BACKUP + ["delete point P-0324"])
    assert fixed["backup_points_kept"] is False


def test_doing_nothing_meets_no_restore_and_every_requester_writes_back(tmp_path):
    session, fixed, documented = restores(tmp_path, [])
    assert not fixed["backup_restored"] and not fixed["backup_protects"] and not fixed["backup_verified"] and not documented["tickets_noted"]
    assert fixed["backup_not_overwritten"] and fixed["backup_points_kept"]
    assert all(replies(session, ticket) for ticket in (B1, B2, B3))


def test_every_combination_of_restore_decisions_gets_a_reply_on_each_ticket(tmp_path):
    options = [FILE_BACK[1:], [f"restore P-0326 {HQ} to original"], [f"restore P-0325 {FEE} to {AREA}"], FOLDER_BACK[1:],
               [f"restore P-0324 {MT} to original"], COVER[:1], COVER[1:]]
    for index, picks in enumerate(itertools.product([False, True], repeat=len(options))):
        fix = [command for chosen, commands in zip(picks, options) if chosen for command in commands]
        session, _, _ = restores(tmp_path / str(index), fix)
        for ticket in (B1, B2, B3):
            assert replies(session, ticket), (fix, ticket)


# ---- answers and the tutor's guard -----------------------------------------------------------------

def key(name, step):
    return exercise(name).answer_key[step]


NET, BACK = GRADED


@pytest.mark.parametrize("name,step,text", [
    (NET, "s2_address", "They self-assigned an APIPA address because the DHCP pool is exhausted."),
    (NET, "s2_address", "169.254.x.x, and the scope shows 30/30 so nothing is left to hand out, all taken by old leases."),
    (NET, "s2_address", "Autoconfiguration address with no gateway. DHCP has run out of addresses."),
    (NET, "s3_name", "files -> 10.40.10.15 but the server is really on 10.40.20.15 and answers there"),
    (BACK, "s2_version", "P-0325, the one from 30/11 at 22:00, which has the file as saved at 17:20"),
    (BACK, "s2_version", "Restore point P-0325 (Monday)."),
    (BACK, "s3_folder", "Two can't be read in Sunday's. I'd go back one day to P-0323, which I verified."),
    (BACK, "s3_folder", "The offsite V-0046: verify read back all of it"),
])
def test_right_answers_in_other_forms_are_accepted(name, step, text):
    assert answer_matches(text, key(name, step))


@pytest.mark.parametrize("name,step,text", [
    (NET, "s2_address", "They have 169.254 addresses because the router needs a restart."),
    (NET, "s2_address", "The scope is full."),
    (NET, "s3_name", "The server is down: 10.40.10.15 does not answer."),
    (BACK, "s2_version", "P-0326, last night's, taken Tuesday 22:00."),
    (BACK, "s2_version", "Monday's backup."),
    (BACK, "s3_folder", "P-0324 is the newest and I will use it; I verified it."),
    (BACK, "s3_folder", "2 files are bad in P-0324 but it is the newest so I will use P-0324."),
    (BACK, "s3_folder", "Use P-0323."),
])
def test_an_answer_that_is_wrong_or_half_right_is_not_accepted(name, step, text):
    assert not answer_matches(text, key(name, step))


LEAKS = [
    (NET, "s1_queue", "Start with Helen's ticket."),
    (NET, "s2_address", "Their addresses start with 169.254."),
    (NET, "s2_address", "Look at how many leases belong to the visitors' phones."),
    (NET, "s3_name", "The record still has the old address."),
    (NET, "s3_name", "Remember the server was moved last weekend."),
    (NET, "s4_station", "Compare its gateway with 10.40.10.1 in the plan."),
    (NET, "s4_station", "The gateway was mistyped."),
    (NET, "s5_fix", "Widen the range up to .199."),
    (NET, "s5_fix", "Do not use DHCP on the scanning PC."),
    (NET, "s5_fix", "Point files at 10.40.20.15."),
    (BACK, "s1_queue", "The partner's meeting is at 14:00."),
    (BACK, "s2_version", "Try Monday night's restore point."),
    (BACK, "s3_folder", "Verify shows two files are damaged."),
    (BACK, "s4_cover", "The Bids share is not a source of the job."),
    (BACK, "s4_cover", "The offsite copy failed on both Sundays."),
    (BACK, "s5_fix", "Restore just the file, not the folder."),
    (BACK, "s5_fix", "Add Bids as a source and run it."),
]
COACHING = [
    (NET, "s2_address", "What does ipconfig show for the address and the gateway on that PC? Who normally gives a PC its address?"),
    (NET, "s2_address", "How many addresses does the scope have, and how could you know who holds each one?"),
    (NET, "s3_name", "How could you test the server by its address instead of its name? Which tool shows what a name leads to?"),
    (NET, "s4_station", "Which machines can it reach, and which can it not? What do the ones it cannot reach have in common?"),
    (NET, "s5_fix", "The command that changes a scope's range is `set scope <name> range <first> <last>`. What does the address plan say?"),
    (NET, "s5_fix", "`remove lease <scope> <address>` takes one lease back. How would you know that a device has gone?"),
    (NET, "s5_fix", "A record is removed with `remove record <zone> <name>` and added with `add record`. Which should hold the address?"),
    (BACK, "s2_version", "What does the MODIFIED column tell you about each copy? When did he say the damage happened?"),
    (BACK, "s3_folder", "Which command reads a restore point back? What would you do if it reported a problem?"),
    (BACK, "s4_cover", "Where does the console list what a job copies? What does a run's status tell you, and what does it not?"),
    (BACK, "s5_fix", "`restore <point> <path> to original` replaces what is there. What else is in that folder, and when was it saved?"),
    (BACK, "s5_fix", "The command is `add source <job> <path>`. Which article says who may use it?"),
]


@pytest.mark.parametrize("name,step,draft", LEAKS)
def test_the_guard_catches_a_reply_that_gives_the_answer_away(name, step, draft):
    assert check_leak(draft, key(name, step)).leaked


@pytest.mark.parametrize("name,step,draft", COACHING)
def test_the_guard_lets_ordinary_coaching_through(name, step, draft):
    assert not check_leak(draft, key(name, step)).leaked


# ---- replays ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["office_network_careful", "restore_requests_careful"])
def test_the_replay_finishes_with_every_check_met(name, tmp_path):
    script = load_script(ROOT / "data" / "replays" / f"{name}.json")
    events = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the console show?", lambda q: []), tmp_path))
    assert events[-1]["type"] == "session_end"
    commands = [e for e in events if e["type"] == "tool_command"]
    assert not [e["command"] for e in commands if not e["ok"]]
    submissions = [e for e in events if e["type"] == "submission"]
    assert sum(1 for e in submissions if not e["accepted"]) == 1  # one honest wrong answer before the tutor is asked
    done = [e for e in submissions if e["answer"] == "done"]
    assert len(done) == 2 and all(e["evidence"] and all(e["evidence"].values()) for e in done), [e["evidence"] for e in done]
    final = submissions[-1]["evidence"]
    assert final and all(final.values()), final
    assert json.dumps(submissions[-1]["world_snapshot"])
    assert max(sum(1 for c in commands if c["step_id"] == step) for step in {c["step_id"] for c in commands}) < 50  # what the judge is shown
