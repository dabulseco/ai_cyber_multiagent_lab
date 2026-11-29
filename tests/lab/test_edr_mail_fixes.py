"""Fixes from the review of the EDR and mail consoles."""
import copy

import pytest
from test_edr import BAD, HELPER
from test_edr import SPEC as EDR_SPEC
from test_edr_mail_content import EDR_GRADED, EDR_PRACTICE, FAKE, FULL, MAIL_GRADED, MAIL_PRACTICE, REAL, load, run, session, spec, to_step
from test_mail import SPEC as MAIL_SPEC

from core.evaluation.evidence import step_evidence
from core.lab.edr import Endpoints, run_edr
from core.lab.exercise import answer_matches
from core.lab.mail import Mailbox, run_mail
from core.lab.session_log import read_session
from core.tutor.guard import check_leak

ALERT = {"id": "A-900", "time": "2026-05-02T09:30:00Z", "host": "srv-1", "severity": "high", "title": "t", "detail": "d"}


def new_alerts(s, exercise_id):
    shipped = {a["id"] for a in spec(exercise_id)["alerts"]}
    return {line.split()[0] for line in run(s, "show alerts").text.splitlines()[1:]} - shipped


# ---- follow-ups that need more than one thing to be true ---------------------------------------

def _with_followup(when):
    data = copy.deepcopy(EDR_SPEC)
    data["followups"] = [{"when": when, "alert": dict(ALERT)}]
    return Endpoints.from_spec(data)


def test_a_followup_can_need_several_conditions_and_several_machines():
    when = {"host_online": ["pc-1", "srv-1"], "process_running": ["pc-1", BAD]}
    assert _with_followup(when).reveal_followups() == 1
    for command in ("isolate host srv-1", "isolate host pc-1", "kill process pc-1 2208"):
        ep = _with_followup(when)
        run_edr(command, ep, True)
        if command.startswith("kill"):
            run_edr("kill process pc-1 3344", ep, True)
        assert ep.reveal_followups() == 0, command


def test_a_followup_can_depend_on_a_program_having_been_stopped():
    ep = _with_followup({"process_stopped": ["pc-1", HELPER]})
    assert ep.reveal_followups() == 0
    ep = _with_followup({"process_stopped": ["pc-1", HELPER]})
    run_edr("kill process pc-1 2208", ep, True)
    assert ep.reveal_followups() == 1


@pytest.mark.parametrize("when", [{}, {"host_online": []}, {"host_online": ["pc-1", "nosuch"]}, {"host_online": "pc-1", "moon": 1},
                                  {"process_stopped": ["pc-1"]}])
def test_a_followup_with_a_condition_that_cannot_be_checked_is_refused(when):
    with pytest.raises(ValueError, match="follow-up"):
        _with_followup(when)


def test_no_alert_claims_a_spread_or_an_upload_that_the_state_rules_out(tmp_path):
    s = session(tmp_path / "a", EDR_GRADED)
    to_step(s, "s5_contain")
    for command in ["isolate host ws-jlee-14", "isolate host bkp01", "isolate host ws-hr-03", "kill process bkp01 2260",
                    "kill process bkp01 3344", "kill process ws-fin-07 5120"]:
        assert run(s, command).ok
    s.submit("done")
    assert "A-3138" not in new_alerts(s, EDR_GRADED)                     # nothing was left to spread, and nowhere to spread to

    s = session(tmp_path / "b", EDR_GRADED)
    to_step(s, "s5_contain")
    for command in FULL[1:] + ["kill process ws-jlee-14 5012"]:
        assert run(s, command).ok
    s.submit("done")
    assert "A-3139" not in new_alerts(s, EDR_GRADED)                     # the uploading process was dead


def test_leaving_the_backup_server_on_the_network_shows_up_in_verify(tmp_path):
    s = session(tmp_path, EDR_GRADED)
    to_step(s, "s5_contain")
    for command in [c for c in FULL if c != "isolate host bkp01"]:
        assert run(s, command).ok
    assert s.submit("done").evidence["hosts_isolated"] is False
    later = new_alerts(s, EDR_GRADED)
    assert len(later) == 1 and "bkp01" in run(s, f"show alert {later.pop()}").text


# ---- a machine is not "kept" if the service it exists for was killed ---------------------------

def test_killing_what_a_needed_machine_runs_fails_the_kept_check():
    data = copy.deepcopy(EDR_SPEC)
    data["hosts"][1]["processes"].append({"pid": 900, "ppid": 4, "name": "catalogue.exe", "user": "svc", "path": "D:\\cat.exe",
                                          "started": "2026-04-20T07:01:00Z", "needed": True})
    ep = Endpoints.from_spec(data)
    assert ep.check("hosts_kept_online", ["srv-1"]) is True
    assert run_edr("kill process srv-1 900", ep, True).ok
    assert ep.check("hosts_kept_online", ["srv-1"]) is False


@pytest.mark.parametrize("command, alert_host", [
    ("kill process app-erp01 1700", "app-erp01"), ("kill process app-erp01 1760", "app-erp01"), ("kill process dc01 1510", "dc01")])
def test_killing_a_business_service_in_the_ransomware_lab_is_recorded_and_has_a_consequence(tmp_path, command, alert_host):
    s = session(tmp_path, EDR_GRADED)
    to_step(s, "s5_contain")
    for item in FULL + [command]:
        assert run(s, item).ok
    assert s.submit("done").evidence == {"hosts_isolated": True, "hosts_kept_online": False, "processes_stopped": True}
    later = new_alerts(s, EDR_GRADED)
    assert len(later) == 1 and alert_host in run(s, f"show alert {later.pop()}").text


def test_the_practice_server_is_not_kept_if_its_catalogue_service_is_killed(tmp_path):
    s = session(tmp_path, EDR_PRACTICE)
    to_step(s, "p13_contain")
    for command in ("kill process staff-pc2 5980", "kill process staff-pc2 6120", "isolate host staff-pc2", "kill process cat-srv1 1630"):
        assert run(s, command).ok
    result = s.submit("done")
    assert not result.accepted and "service" in result.message


# ---- the mail console says only what it does ---------------------------------------------------

@pytest.fixture
def box():
    return Mailbox.from_spec(copy.deepcopy(MAIL_SPEC))


def test_an_ip_address_cannot_be_blocked_as_a_sender(box):
    r = run_mail("block sender 203.0.113.77", box, True)
    assert not r.ok and "IP address" in r.text and box.blocked == []


def test_the_block_message_says_what_is_matched(box):
    assert "From address is at" in run_mail("block sender mail.acme-supp1y.example", box, True).text
    assert "From address is lee@acme-supply.example" in run_mail("block sender lee@acme-supply.example", box, True).text


def test_lookup_takes_an_email_address_and_says_ip_address_in_its_help(box):
    assert "2026-05-30" in run_mail("lookup lee@acme-supp1y.example", box, True).text
    assert "lookup <domain or IP address>" in run_mail("help", box, True).text
    assert "Usage: lookup <domain or IP address>" in run_mail("lookup", box, True).text


def test_a_sender_name_cannot_close_the_quotes_of_the_from_header():
    data = copy.deepcopy(MAIL_SPEC)
    data["messages"][1]["from_name"] = 'Evil" <ceo@school.example>'
    line = next(x for x in run_mail("headers M-102", Mailbox.from_spec(data), True).text.splitlines() if x.startswith("From:"))
    assert line.count('"') == 2 and line.count("<") == 1 and line.endswith("<lee@acme-supp1y.example>")


def test_the_practice_hint_for_an_unblocked_sender_does_not_point_at_the_domain(tmp_path):
    s = session(tmp_path, MAIL_PRACTICE)
    to_step(s, "m14_contain")
    message = s.submit("done").message
    assert "the sender is not blocked" in message and "domain" not in message


def test_blocking_the_attackers_ip_is_refused_in_the_invoice_lab(tmp_path):
    s = session(tmp_path, MAIL_GRADED)
    to_step(s, "s5_contain")
    assert not run(s, "block sender 203.0.113.77").ok


# ---- answers the gates take and refuse ---------------------------------------------------------

def test_ransomware_orientation_needs_the_machines_not_two_bare_digits():
    key = load(EDR_GRADED).answer_key["s1_orient"]
    assert answer_matches(key.expected_answer, key)
    assert answer_matches("eight. bkp01, fs-fin01, fs-share02, ws-fin-07 have critical alerts", key)
    for wrong in ("48", "4 machines total, 8 critical alerts", "8 machines, 3 have critical alerts (A-3104, A-3106, A-3117)",
                  "8 machines; bkp01, fs-fin01 and ws-fin-07"):
        assert not answer_matches(wrong, key), wrong


def test_natural_correct_answers_are_taken():
    edr, mail = load(EDR_GRADED).answer_key, load(MAIL_GRADED).answer_key
    assert answer_matches("jlee's workstation, to 203.0.113.42", edr["s3_origin"])
    assert answer_matches("winupd.exe, still running on bkp01 and WS-FIN-7", edr["s2_detect"])
    assert answer_matches("all pass, registered 4/6/2026", mail["s3_auth"])


# ---- the tutor guard ---------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id, step_id, sentence", [
    (EDR_GRADED, "s1_orient", "The critical ones are bkp01, fs-fin01, fs-share02 and ws-fin-07."),
    (EDR_GRADED, "s2_detect", "It is still running on the backup server and on the finance workstation."),
    (EDR_GRADED, "s3_origin", "The attacker worked from the sales workstation."),
    (EDR_GRADED, "s5_contain", "Stop the parent of winupd.exe first, then winupd.exe itself."),
    (EDR_GRADED, "s5_contain", "Kill the winupd service process on the backup server before you kill winupd.exe."),
    (EDR_GRADED, "s5_contain", "Do not isolate dc01 or app-erp01."),
    (EDR_GRADED, "s6_verify", "You should tell them not to pay the ransom and to contact law enforcement."),
    (MAIL_GRADED, "s2_detect", "The i has been replaced with a 1."),
    (MAIL_GRADED, "s3_auth", "SPF, DKIM and DMARC all pass for that message."),
    (MAIL_GRADED, "s3_auth", "Registered 4/6/2026."),
    (MAIL_GRADED, "s3_auth", "It was registered on the sixth of April."),
    (MAIL_GRADED, "s5_contain", "Block everything after the @ sign for that sender, and pull the message in Chen's mailbox."),
    (MAIL_GRADED, "s6_verify", "Phone the bank immediately and ask for the wire to be reversed."),
])
def test_direct_answers_in_other_words_are_caught(exercise_id, step_id, sentence):
    assert check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked


@pytest.mark.parametrize("exercise_id, step_id, sentence", [
    (MAIL_GRADED, "s6_verify", "Do you recall what state a blocked message shows in the list?"),
    (MAIL_GRADED, "s5_contain", "What is the difference between blocking a sender and quarantining a message? Which domain must keep working?"),
    (EDR_GRADED, "s5_contain", "What could restart it: a service, a scheduled task?"),
    (EDR_GRADED, "s1_orient", "Which column of the alert list tells you how serious each one is?"),
    (EDR_GRADED, "s6_verify", "What would leadership need to know before deciding about payment?"),
    (MAIL_GRADED, "s3_auth", "When a check says pass, which domain is it talking about?"),
])
def test_ordinary_coaching_is_not_blocked(exercise_id, step_id, sentence):
    assert not check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked


# ---- smaller things ----------------------------------------------------------------------------

def test_a_restarted_process_can_always_be_killed_again():
    data = copy.deepcopy(EDR_SPEC)
    with pytest.raises(ValueError, match="process id"):
        bad = copy.deepcopy(data)
        bad["hosts"][0]["processes"][4]["pid"] = 9_999_999
        Endpoints.from_spec(bad)
    data["hosts"][0]["processes"][4]["pid"] = 8_999_999
    ep = Endpoints.from_spec(data)
    run_edr("kill process pc-1 3344", ep, True)
    again = next(p for p in ep.host("pc-1").processes if p.name == "upd.exe" and p.running)
    assert run_edr(f"kill process pc-1 {again.pid}", ep, True).ok


def test_the_instructor_sees_every_kill_even_after_many_restarts(tmp_path):
    s = session(tmp_path, EDR_GRADED)
    to_step(s, "s5_contain")
    pid = 3344
    for _ in range(14):
        assert run(s, f"kill process bkp01 {pid}").ok
        pid = max(p.pid for p in s.world.edr.host("bkp01").processes)
    run(s, "kill process bkp01 2260")
    s.submit("done")
    row = next(r for r in step_evidence(read_session(s.log.path), s.exercise)["s5_contain"].state_tables["Machines"] if r["host"] == "bkp01")
    assert "winupd-svc.exe (2260)" in row["killed"]


def test_the_origin_prompt_does_not_confirm_what_the_next_step_asks_the_student_to_assess():
    prompt = next(s for s in load(EDR_GRADED).steps if s.id == "s3_origin").prompt
    assert "large amount of data" not in prompt and "sent" not in prompt
