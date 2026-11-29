"""Behaviour pinned after the review of the network console, the backup console and their exercises."""
import copy

import pytest
from test_backup import FEE, PLAN, RESTORE
from test_backup import SPEC as BACKUP_SPEC
from test_it_content import answer, exercise, replies, start, to_step
from test_it_content_5b import (COVER, FILE_BACK, FOLDER_BACK, GATEWAY, NAME, NS, PRACTICE_ACTIONS, SOUND_BACKUP, network, restores,
                                to_practice_step)
from test_netconfig import SPEC as NET_SPEC

from core.lab.backup import Backups, run_backup
from core.lab.exercise import answer_matches
from core.lab.netconfig import NetConfig, run_netconfig
from core.tutor.guard import check_leak

NET, BACK = "office_network_three_tickets", "restore_requests_backup"


@pytest.fixture
def net():
    return NetConfig.from_spec(copy.deepcopy(NET_SPEC))


@pytest.fixture
def b():
    return Backups.from_spec(copy.deepcopy(BACKUP_SPEC))


def key(name, step):
    return exercise(name).answer_key[step]


# ---- the network console ---------------------------------------------------------------------------

def test_giving_an_address_back_is_a_change_and_asking_for_one_is_not(net):
    locked = run_netconfig("on PC-1 ipconfig /release", net, changes_allowed=False)
    assert not locked.ok and "Fix phase" in locked.text and net.host("PC-1").address == "10.1.10.100"
    assert run_netconfig("on PC-3 ipconfig /renew", net, changes_allowed=False).ok


def test_no_machine_gives_up_or_takes_an_address_once_verify_has_begun(net):
    net.reveal_followups()
    for command in ("on PC-1 ipconfig /release", "on PC-3 ipconfig /renew"):
        result = run_netconfig(command, net)
        assert not result.ok and "can no longer be changed" in result.text, command
    assert net.host("PC-1").address == "10.1.10.100" and run_netconfig("on PC-1 ipconfig /all", net).ok


def test_a_renewal_that_changes_nothing_is_not_listed_as_a_change(net):
    for _ in range(5):
        assert run_netconfig("on PC-1 ipconfig /renew", net).ok
    assert net.snapshot() == []


def test_the_change_list_keeps_the_newest_changes(net):
    for n in range(260):
        assert run_netconfig(f"set scope Office lease {1 + n % 2}h", net).ok
    run_netconfig("set host CAD-1 gateway 10.1.10.1", net)
    rows = net.snapshot()
    assert len(rows) <= 100 and rows[-1] == {"object": "CAD-1", "change": "gateway set to 10.1.10.1"}


# ---- the backup console ----------------------------------------------------------------------------

def test_reading_a_point_back_again_and_again_is_listed_once(b):
    for _ in range(6):
        assert run_backup("verify P-0", b).ok
    assert b.snapshot() == [{"action": "verify", "detail": "P-0: 5 of 5 files read back"}]


def test_the_backup_list_keeps_the_newest_actions(b):
    for n in range(130):
        assert run_backup(f"set retention Files {10 + n}", b).ok
    run_backup(f"restore P-3 {PLAN} to original", b)
    rows = b.snapshot()
    assert len(rows) <= 100 and rows[-1]["action"] == "restore"


def test_a_point_read_back_after_verify_has_begun_does_not_count_as_checked_first(b):
    run_backup(f"restore P-2 {FEE} to original", b)
    b.reveal_followups()
    assert run_backup("verify P-2", b).ok and b.check("backup_verified", ["P-2"]) is False
    other = Backups.from_spec(copy.deepcopy(BACKUP_SPEC))
    run_backup("verify P-2", other)
    other.reveal_followups()
    assert other.check("backup_verified", ["P-2"]) is True


# ---- answers ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,step,text", [
    (NET, "s2_address", "An APIPA address; the DHCP scope is depleted"),
    (NET, "s2_address", "169.254; there is no room in the scope"),
    (NET, "s2_address", "A link-local address; the pool has nothing free"),
    (NET, "s2_address", "Link-local (169.254.x.x). The Office scope has 0 addresses available."),
    (NET, "s2_address", "169.254.41.112 - DHCP had none to give: 30 leases in a range of 30"),
    (NET, "s2_address", "They have 169.254 addresses. The scope is full."),
    (BACK, "s3_folder", "P-0323. I ran verify on it and every file read back."),
    (BACK, "s3_folder", "Saturday's, P-0323, verified first because a couple of files in Sunday's can't be read."),
    (BACK, "s3_folder", "The offsite one, V-0046: I read it back with verify and all 15 files matched."),
    ("backup_basics_practice", "b03_keep", "two weeks"),
    ("backup_basics_practice", "b09_good", "N-12 at 4:05 pm"),
])
def test_right_answers_in_more_forms_are_accepted(name, step, text):
    assert answer_matches(text, key(name, step))


@pytest.mark.parametrize("name,step,text", [
    (NET, "s2_address", "169.254 address. The DHCP server is not responding successfully."),
    (NET, "s2_address", "They have no address because the cable is unplugged. Full stop."),
    (NET, "s2_address", "APIPA; the router is full of errors"),
    (BACK, "s3_folder", "P-0324, the newest that has the folder. I verified it."),
    (BACK, "s3_folder", "P-0323."),
    ("netconfig_basics_practice", "k03_gateway", "192.168.10.12"),
    ("netconfig_basics_practice", "k23_hop", "192.168.10.12"),
    ("netconfig_basics_practice", "k12_dnsaddr", "192.168.20.60"),
])
def test_wrong_answers_that_used_to_slip_through_are_refused(name, step, text):
    assert not answer_matches(text, key(name, step))


def test_an_address_is_still_found_at_the_end_of_a_sentence_or_before_a_mask():
    for text in ("It is 192.168.10.1.", "192.168.10.1/24", "the gateway (192.168.10.1), I think"):
        assert answer_matches(text, key("netconfig_basics_practice", "k03_gateway")), text


# ---- the practices ---------------------------------------------------------------------------------

def test_the_backup_practice_can_be_finished_after_the_job_was_run_too_early(tmp_path):
    session = start("backup_basics_practice", tmp_path)
    to_practice_step(session, "b18_protect")
    for command in ("run job Office-Nightly", rf"add source Office-Nightly {NS}\Staff", "run job Office-Nightly"):
        assert session.run_tool("backup", command).ok
    assert session.submit("done").accepted
    to_practice_step(session, "b21_newpoint")
    assert session.run_tool("backup", session.step.example_command).ok and session.submit("").accepted
    assert "N-1" not in session.step.example_command  # the step does not depend on what the new point is called


def test_the_backup_practice_can_be_finished_after_a_folder_was_restored_over_newer_work(tmp_path):
    session = start("backup_basics_practice", tmp_path)
    to_practice_step(session, "b17_original")
    assert session.run_tool("backup", rf"restore N-12 {NS}\Office to original").ok
    refused = session.submit("done")
    assert not refused.accepted and "replaced a file that was not part of the request" in refused.message
    found = session.run_tool("backup", "find attendance").text
    newest = [line for line in found.splitlines() if "2026-09-17 09:05" in line and not line.startswith("now")]
    assert newest, found  # a restore point holds this morning's register, so the mistake can be undone
    point = newest[-1].split()[0]
    assert session.run_tool("backup", rf"restore {point} {NS}\Office\Registers\attendance-autumn.xlsx to original").ok
    assert session.submit("done").accepted


def test_the_backup_practice_refuses_a_whole_share_restored_to_get_one_letter_back(tmp_path):
    session = start("backup_basics_practice", tmp_path)
    to_practice_step(session, "b15_restore")
    assert session.run_tool("backup", rf"restore N-12 {NS}\Office to original").ok
    refused = session.submit("done")
    assert not refused.accepted and "replaced a file that was not part of the request" in refused.message


def test_the_backup_practice_does_not_let_a_point_it_needs_be_deleted(tmp_path):
    session = start("backup_basics_practice", tmp_path)
    to_practice_step(session, "b15_restore")
    refused = session.run_tool("backup", "delete point N-12")
    assert not refused.ok and "cannot be deleted" in refused.text


def test_the_network_practice_refuses_a_lease_taken_from_a_device_that_is_still_here(tmp_path):
    session = start("netconfig_basics_practice", tmp_path)
    to_practice_step(session, "k17_fix")
    for command in ["remove lease Shop 192.168.10.52"] + PRACTICE_ACTIONS["k17_fix"][1:]:
        assert session.run_tool("netconfig", command).ok
    refused = session.submit("done")
    assert not refused.accepted and "no address from DHCP" in refused.message


def test_the_network_practice_refuses_a_dns_server_typed_into_one_till(tmp_path):
    session = start("netconfig_basics_practice", tmp_path)
    to_practice_step(session, "k17_fix")
    for command in ("remove lease Shop 192.168.10.51", "set host TILL-1 dns 192.168.20.5", "set host KIOSK gateway 192.168.10.1"):
        assert session.run_tool("netconfig", command).ok
    refused = session.submit("done")
    assert not refused.accepted and "a name does not lead to the address it should" in refused.message


# ---- the graded labs -------------------------------------------------------------------------------

def test_taking_addresses_from_other_staff_to_give_to_the_trainees_fails_a_check(tmp_path):
    swap = [f"on ACC-0{n} ipconfig /release" for n in (2, 3, 4)] + [f"on ACC-1{n} ipconfig /renew" for n in (1, 2, 3)]
    session, fixed, _ = network(tmp_path, swap + NAME + GATEWAY)
    assert fixed["net_addressed"] is False and "online straight away" not in replies(session, "N-4101")
    assert "worked yesterday have no network this morning" in replies(session, "N-4101")


def test_the_network_evidence_cannot_be_improved_during_the_verify_step(tmp_path):
    session = start(NET, tmp_path)
    to_step(session, "s5_fix")
    for command in ["set scope Office lease 8d"] + NAME + GATEWAY:
        session.run_tool("netconfig", command)
    assert session.submit("done").evidence["net_addressed"] is False
    for command in [f"on ACC-0{n} ipconfig /release" for n in (2, 3, 4)] + [f"on ACC-1{n} ipconfig /renew" for n in (1, 2, 3)]:
        assert "can no longer be changed" in session.run_tool("netconfig", command).text
    assert answer(session) and session.log  # the Verify answer
    assert session.world.check_state({"net_addressed": ["ACC-11"]}) == {"net_addressed": False}


def test_the_restore_evidence_cannot_be_improved_during_the_verify_step(tmp_path):
    session = start(BACK, tmp_path)
    to_step(session, "s5_fix")
    for command in FOLDER_BACK + FILE_BACK[1:] + COVER:
        session.run_tool("backup", command)
    assert session.submit("done").evidence["backup_verified"] is False
    assert session.run_tool("backup", "verify P-0325").ok
    assert session.world.check_state({"backup_verified": ["P-0325"]}) == {"backup_verified": False}


def test_taking_the_existing_shares_out_of_the_nightly_job_fails_a_check(tmp_path):
    gut = [rf"remove source Files-Nightly \\QA-FS01\{share}" for share in ("Projects", "Clients", "Admin")]
    _, fixed, _ = restores(tmp_path, SOUND_BACKUP + gut)
    assert fixed["backup_protects"] is False


def test_the_restore_lab_does_not_announce_what_the_rubric_rewards_finding():
    ex = exercise(BACK)
    shown = " ".join([ex.briefing] + [step.prompt + " " + step.objective for step in ex.steps[:5]]).lower()
    for words in ("destroys", "cannot be read", "can be read back", "last good version", "you have checked", "destroys nothing"):
        assert words not in shown, words


# ---- the tutor's guard -----------------------------------------------------------------------------

LEAKS = [
    (NET, "s1_queue", "The file server one comes first."),
    (NET, "s2_address", "The DHCP scope has no addresses left to give."),
    (NET, "s2_address", "The lease time is 30 days, so old devices still hold addresses."),
    (NET, "s2_address", "That is a link-local address."),
    (NET, "s3_name", "The DNS entry for files was never updated after the move."),
    (NET, "s4_station", "The default gateway ends in 254 but the router is .1."),
    (NET, "s5_fix", "Delete three of the stale leases that belong to guests."),
    (NET, "s5_fix", "Change SCAN-PC's gateway to the router address."),
    (BACK, "s1_queue", "The deleted client folder one."),
    (BACK, "s2_version", "Pick the point before P-0326."),
    (BACK, "s3_folder", "The newest one has 2 bad files; use the one from the day before."),
    (BACK, "s4_cover", "Bids isn't in Files-Nightly's source list."),
    (BACK, "s4_cover", "The offsite job has been failing since 22 November."),
    (BACK, "s5_fix", "Restore only the spreadsheet, and use the restore area."),
    (BACK, "s5_fix", "Don't use P-0324 for the Marlow folder."),
]
COACHING = [
    (BACK, "s5_fix", "The command is `add source <job> <path>`. Which share did Dana ask about? (Bids)"),
    (BACK, "s4_cover", "What does a 'success' status tell you about a share that is not a source?"),
    (BACK, "s5_fix", "A path can be one file or a folder. What happens to the other files in a folder when you restore it?"),
    (BACK, "s2_version", "Is last night's copy the same size as the one on the server now?"),
    (NET, "s2_address", "How long does a lease last here, and where does the console show that?"),
    (NET, "s5_fix", "Which article says what the gateway of each network is?"),
]


@pytest.mark.parametrize("name,step,draft", LEAKS)
def test_the_guard_catches_more_ways_of_giving_the_answer_away(name, step, draft):
    assert check_leak(draft, key(name, step)).leaked


@pytest.mark.parametrize("name,step,draft", COACHING)
def test_the_guard_lets_command_help_and_open_questions_through(name, step, draft):
    assert not check_leak(draft, key(name, step)).leaked
