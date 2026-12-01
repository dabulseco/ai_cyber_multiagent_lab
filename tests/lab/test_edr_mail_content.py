"""The shipped EDR and mail exercises: two practice walk-throughs and two graded labs."""
import json
from pathlib import Path

import pytest

from core.evaluation.replay import load_script, run_replay
from core.lab.exercise import answer_matches, command_matches, exercise_fits_world, load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

ROOT = Path(__file__).resolve().parents[2]
EDR_PRACTICE, EDR_GRADED = "edr_basics_practice", "ransomware_edr_contain"
MAIL_PRACTICE, MAIL_GRADED = "mail_basics_practice", "invoice_fraud_mail_headers"
TOOL = {EDR_PRACTICE: "edr", EDR_GRADED: "edr", MAIL_PRACTICE: "mail", MAIL_GRADED: "mail"}
PAIRS = [(EDR_PRACTICE, EDR_GRADED), (MAIL_PRACTICE, MAIL_GRADED)]
ENC = "C:\\ProgramData\\winupd.exe"
FAKE, REAL = "northf1eld-partners.example", "northfield-partners.example"


def load(exercise_id):
    return load_exercise(ROOT / "data" / "exercises" / f"{exercise_id}.json")


def spec(exercise_id):
    return json.loads((ROOT / "data/worlds" / load(exercise_id).world / "world.json").read_text(encoding="utf-8"))[TOOL[exercise_id]]


def session(tmp_path, exercise_id):
    ex = load(exercise_id)
    return LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "What did you see?", lambda q: []),
                            SessionLog.create(tmp_path, "s-1"), "s-1", "college", "m", clock=lambda: 0.0)


def run(s, command):
    return s.run_tool(s.exercise.tools[0], command)


def fact_answer(key):
    return " ".join(group[0] for group in key.accept_terms)


def to_step(s, step_id):
    """Answer everything before a step with the answer the key accepts."""
    while s.step.id != step_id:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            run(s, step.example_command or key.expected_answer)
        assert s.submit(fact_answer(key) if step.response_type == "fact" else key.expected_answer).accepted, step.id


# ---- shape -------------------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", sorted(TOOL))
def test_the_exercise_loads_fits_its_world_and_uses_one_console(exercise_id):
    ex = load(exercise_id)
    assert ex.tools == [TOOL[exercise_id]] and ex.tool == TOOL[exercise_id] and ex.track == "cyber"
    assert exercise_fits_world(ex, World.load(ROOT / "data/worlds" / ex.world)) is None


@pytest.mark.parametrize("exercise_id, title", [
    (EDR_PRACTICE, "Practice: EDR Console Basics"), (MAIL_PRACTICE, "Practice: Mail Console and Email Header Basics")])
def test_practice_shape(exercise_id, title):
    ex = load(exercise_id)
    assert ex.mode == "practice" and ex.title == title
    assert ex.rubric["criteria"] == [] and all(s.criterion_id is None for s in ex.steps)
    order = ["setup", "detect", "investigate", "defend", "verify"]
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=order.index) and {s.phase for s in ex.steps} == set(order)
    kinds = [s.response_type for s in ex.steps]
    assert kinds.count("run") >= 6 and kinds.count("fact") >= 4 and kinds.count("action") == 1 and "explain" in kinds
    runs = [s for s in ex.steps if s.response_type == "run"]
    assert runs[0].example_command and any(not s.example_command for s in runs)        # shown first, then written by the student
    assert "not graded" in ex.briefing.lower()


@pytest.mark.parametrize("practice_id, graded_id", PAIRS)
def test_graded_shape_and_rubric(practice_id, graded_id):
    ex = load(graded_id)
    assert ex.mode == "graded" and ex.prerequisite == practice_id and ex.prerequisite_required is False
    assert [s.phase for s in ex.steps] == ["setup", "detect", "investigate", "investigate", "defend", "verify"]
    assert [s.response_type for s in ex.steps] == ["fact", "fact", "fact", "explain", "action", "explain"]
    assert not any(s.teach or s.example_command for s in ex.steps)
    criteria = ex.rubric["criteria"]
    assert [c["id"] for c in criteria] == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert all([level["score"] for level in c["levels"]] == [0, 1, 2, 3] for c in criteria)
    assert {s.criterion_id for s in ex.steps} == {c["id"] for c in criteria}


def test_edr_practice_and_graded_share_no_values_of_interest():
    def values(exercise_id):
        section = spec(exercise_id)
        machines = {h["name"] for h in section["hosts"]} | {h["ip"] for h in section["hosts"]}
        programs = {p["path"].lower() for h in section["hosts"] for p in h["processes"] if p.get("path") and not p.get("signer")}
        outside = {c["dst"] for h in section["hosts"] for p in h["processes"] for c in p.get("connections", [])}
        return machines, programs, outside, {a["id"] for a in section["alerts"]}
    practice, graded = values(EDR_PRACTICE), values(EDR_GRADED)
    assert all(not a & b for a, b in zip(practice, graded))


def test_mail_practice_and_graded_share_no_values_of_interest():
    def values(exercise_id):
        section = spec(exercise_id)
        messages = section["messages"] + section["followups"]
        return ({m["id"] for m in messages}, {m["from"].split("@")[1] for m in messages}, set(section["domains"]), set(section["ips"]))
    practice, graded = values(MAIL_PRACTICE), values(MAIL_GRADED)
    assert all(not a & b for a, b in zip(practice, graded))


def test_new_outside_addresses_come_from_the_documentation_ranges():
    import ipaddress
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

    def fine(text):
        ip = ipaddress.ip_address(text)
        return ip.is_private or any(ip in net for net in doc)
    for exercise_id in (EDR_PRACTICE, EDR_GRADED):
        assert all(fine(c["dst"]) for h in spec(exercise_id)["hosts"] for p in h["processes"] for c in p.get("connections", []))
    for exercise_id in (MAIL_PRACTICE, MAIL_GRADED):
        section = spec(exercise_id)
        assert all(fine(ip) for ip in section["ips"])
        assert all(fine(hop["ip"]) for m in section["messages"] + section["followups"] for hop in m["received"] if hop.get("ip"))


# ---- practice content --------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", [EDR_PRACTICE, MAIL_PRACTICE])
def test_every_practice_step_completes_with_its_own_command_and_has_coaching(tmp_path, exercise_id):
    s = session(tmp_path, exercise_id)
    while not s.finished:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            assert step.teach and key.feedback and key.run_terms, step.id
            assert not s.submit("").accepted, step.id
            command = step.example_command or key.expected_answer
            assert run(s, command).ok, (step.id, command)
            assert command_matches(command, key), step.id
            assert s.submit("").accepted, step.id
        elif step.response_type == "fact":
            assert key.feedback and answer_matches(key.expected_answer, key), step.id
            assert s.submit(fact_answer(key)).accepted, step.id
        elif step.response_type == "explain":
            assert s.submit(key.expected_answer).accepted, step.id
        else:
            assert step.teach and not s.submit("done").accepted, step.id          # practice says what is still open
            for command in key.expected_answer.split(". ")[0].split(" then "):
                assert run(s, command.strip("` .")).ok, command
            result = s.submit("done")
            assert result.accepted and all(result.evidence.values()) and len(result.evidence) >= 3, result.message
    events = read_session(s.log.path)
    assert events[0]["mode"] == "practice" and events[-1]["type"] == "session_end"
    assert all(e["evidence"] and all(e["evidence"].values()) for e in events
               if e["type"] == "submission" and e["accepted"] and s.exercise.steps[-1].id == e["step_id"])


@pytest.mark.parametrize("exercise_id", [EDR_PRACTICE, MAIL_PRACTICE])
def test_practice_run_steps_refuse_commands_that_skip_the_technique(exercise_id):
    ex = load(exercise_id)
    wrong = ["help", "show", "show host", "lookup", "analyze", "headers", "lis"]
    for step in (s for s in ex.steps if s.response_type == "run"):
        assert not [c for c in wrong if command_matches(c, ex.answer_key[step.id])], step.id


@pytest.mark.parametrize("exercise_id, wrong", [
    (EDR_PRACTICE, {"p04_which": "cat-srv1", "p06_pid": "5980", "p09_dest": "198.51.100.80 port 443", "p10_parent": "svchost.exe",
                    "p11_falsepos": "200 nights", "p15_state": "both are online"}),
    (MAIL_PRACTICE, {"m02_unread": "P-14, the treasurer", "m05_address": "dana@riversidesoccer.example",
                     "m08_reply": "dana.whitfield.president@quickmail.example", "m09_checks": "none of them ran",
                     "m12_age": "2009-02-17", "m16_result": "it was delivered"}),
])
def test_practice_facts_reject_a_near_miss(exercise_id, wrong):
    key = load(exercise_id).answer_key
    for step_id, answer in wrong.items():
        assert not answer_matches(answer, key[step_id]), step_id


def test_edr_practice_teaches_that_a_killed_program_can_come_back(tmp_path):
    s = session(tmp_path, EDR_PRACTICE)
    to_step(s, "p13_contain")
    assert run(s, "kill process staff-pc2 6120").ok and run(s, "isolate host staff-pc2").ok
    result = s.submit("done")
    assert not result.accepted and "still running" in result.message
    assert "pv-render.exe" in run(s, "show processes staff-pc2").text
    run(s, "isolate host cat-srv1")
    assert "cut off" in s.submit("done").message


def test_mail_practice_teaches_blocking_the_address_not_the_shared_service(tmp_path):
    s = session(tmp_path, MAIL_PRACTICE)
    to_step(s, "m14_contain")
    assert run(s, "block sender quickmail.example").ok and run(s, "quarantine P-15").ok
    result = s.submit("done")
    assert not result.accepted and "depends on" in result.message
    run(s, "unblock sender quickmail.example"), run(s, "block sender dana.whitfield.president@quickmail.example")
    assert s.submit("done").accepted
    listing = {line.split()[0]: line for line in run(s, "list").text.splitlines()[1:]}
    assert "rejected" in listing["P-21"] and "unread" in listing["P-22"]


# ---- the ransomware lab ------------------------------------------------------------------------

def test_the_ransomware_evidence_is_there_to_be_found(tmp_path):
    s = session(tmp_path, EDR_GRADED)
    assert run(s, "show hosts").count == 8
    critical = {line.split()[3] for line in run(s, "show alerts").text.splitlines() if " critical " in line}
    assert critical == {"bkp01", "fs-fin01", "fs-share02", "ws-fin-07"}
    assert "winupd.exe" not in run(s, "show processes fs-fin01").text                     # it has finished there
    assert "exited" in run(s, "show processes fs-fin01 all").text and "winupd.exe" in run(s, "show processes fs-fin01 all").text
    upload = run(s, "show process ws-jlee-14 5012").text
    assert "41.2 GB" in upload and "203.0.113.42:443" in upload and "(not signed)" in upload and "\\Sync\\svchost.exe" in upload
    assert "Microsoft Windows" in run(s, "show process ws-jlee-14 812").text             # the genuine one, for comparison
    assert "PsExec64.exe" not in run(s, "show processes ws-jlee-14").text
    assert "svc-backup" in run(s, "show process ws-jlee-14 5388").text and "svc-backup" in run(s, "show alert A-3102").text
    assert "monitor-agent.exe (1890)" in run(s, "show process dc01 5544").text and "90 days" in run(s, "show alert A-3120").text
    assert "winupd" not in run(s, "show processes app-erp01 all").text and "refused" in run(s, "show alert A-3118").text
    assert "10.5.20.52:445" in run(s, "show connections ws-fin-07").text
    for machine in ("dc01", "app-erp01", "ws-hr-03"):
        assert "winupd" not in run(s, f"show processes {machine} all").text


def test_ransomware_fact_steps_accept_the_expected_answer_and_reject_near_misses():
    key = load(EDR_GRADED).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_origin"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    assert answer_matches("eight machines; bkp01, fs-fin01, fs-share02 and ws-fin-07 have a critical alert", key["s1_orient"])
    assert not answer_matches("8 machines and 12 alerts", key["s1_orient"])
    assert answer_matches("c:\\programdata\\winupd.exe, still running on BKP01 and ws-fin-07", key["s2_detect"])
    assert not answer_matches("winupd.exe on fs-fin01 and fs-share02", key["s2_detect"])
    assert not answer_matches("svchost.exe on bkp01 and ws-fin-07", key["s2_detect"])
    assert not answer_matches("bkp01, it sent data to 203.0.113.42", key["s3_origin"])
    assert not answer_matches("ws-jlee-14 sent data to 198.51.100.25", key["s3_origin"])


FULL = ["isolate host ws-jlee-14", "isolate host bkp01", "isolate host ws-fin-07",
        "kill process bkp01 2260", "kill process bkp01 3344", "kill process ws-fin-07 5120"]
EDR_CASES = {
    "isolate the three and stop the encryptor": (FULL, True, True, True),
    "the same, and the finished file servers and the clean workstation too": (
        FULL + ["isolate host fs-fin01", "isolate host fs-share02", "isolate host ws-hr-03", "kill process ws-jlee-14 5012"], True, True, True),
    "nothing": ([], False, True, False),
    "kill the encryptor before its launcher": (
        FULL[:3] + ["kill process bkp01 3344", "kill process bkp01 2260", "kill process ws-fin-07 5120"], True, True, False),
    "isolate but leave the encryptor running": (FULL[:3], True, True, False),
    "kill but leave the machines on the network": (FULL[3:], False, True, True),
    "only the machines where it has already finished": (["isolate host fs-fin01", "isolate host fs-share02"], False, True, False),
    "miss the machine the attacker worked from": (FULL[1:], False, True, True),
    "isolate everything": ([f"isolate host {h}" for h in ("dc01", "bkp01", "fs-fin01", "fs-share02", "app-erp01", "ws-jlee-14",
                                                           "ws-fin-07", "ws-hr-03")], True, False, False),
    "isolate the domain controller on a false alarm": (FULL + ["isolate host dc01"], True, False, True),
}


@pytest.mark.parametrize("case", sorted(EDR_CASES))
def test_ransomware_containment_evidence(tmp_path, case):
    commands, isolated, kept, stopped = EDR_CASES[case]
    s = session(tmp_path, EDR_GRADED)
    to_step(s, "s5_contain")
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."                 # the graded lab never says what is still open
    assert result.evidence == {"hosts_isolated": isolated, "hosts_kept_online": kept, "processes_stopped": stopped}
    later = {line.split()[0] for line in run(s, "show alerts").text.splitlines()[1:]} - {a["id"] for a in spec(EDR_GRADED)["alerts"]}
    assert (later == set()) == (isolated and kept and stopped) or case.startswith("miss") or case.startswith("kill but")
    if not kept:
        assert "A-3136" in later
    if "kill the encryptor before" in case:
        assert later == {"A-3141"}                                                # it came back and kept going
    if case == "nothing":
        assert later == {"A-3138", "A-3139", "A-3140", "A-3141", "A-3142"}


# ---- the invoice fraud lab ---------------------------------------------------------------------

def test_the_invoice_fraud_evidence_is_there_to_be_found(tmp_path):
    s = session(tmp_path, MAIL_GRADED)
    listing = run(s, "list").text
    assert listing.count("David Reyes") == 5 and FAKE not in listing and REAL not in listing
    assert FAKE not in run(s, "show M-2207").text
    assert f'From: "David Reyes" <d.reyes@{FAKE}>' in run(s, "headers M-2207").text
    assert f'From: "David Reyes" <d.reyes@{REAL}>' in run(s, "headers M-2196").text
    checks = [line.split()[1] for line in run(s, "analyze M-2207").text.splitlines() if line.split()[:1] and line.split()[0] in ("SPF", "DKIM", "DMARC")]
    assert checks == ["pass", "pass", "pass"]
    assert "fail" in run(s, "analyze M-2199").text                                   # a genuine newsletter looks worse
    assert "2026-04-06" in run(s, f"lookup {FAKE}").text and "2012-08-21" in run(s, f"lookup {REAL}").text
    assert "RentAHost" in run(s, "lookup 203.0.113.77").text
    others = run(s, f"list from {FAKE}")
    assert others.count == 3 and "M-2211" in others.text and "r.chen@campus.example" in others.text and "unread" in others.text
    assert "ring you first" in run(s, "show M-2196").text and "15:52" in run(s, "show M-2210").text


def test_invoice_fraud_fact_steps_accept_the_expected_answer_and_reject_near_misses():
    key = load(MAIL_GRADED).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_auth"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    assert answer_matches("M-2207, from David Reyes", key["s1_orient"]) and not answer_matches("M-2196 from David Reyes", key["s1_orient"])
    assert answer_matches("NORTHF1ELD-partners.com: a 1 instead of an i", key["s2_detect"])
    assert not answer_matches("northfield-partners.example", key["s2_detect"])
    assert answer_matches("all three pass; registered 6 April 2026", key["s3_auth"])
    assert not answer_matches("they all pass and it was registered in 2012", key["s3_auth"])


BLOCK, PULL = f"block sender {FAKE}", "quarantine M-2211"
MAIL_CASES = {
    "block the domain and pull the unread message": ([BLOCK, PULL], True, True, True, True),
    "the same, and pull the messages already read": ([BLOCK, PULL, "quarantine M-2207", "quarantine M-2209"], True, True, True, True),
    "nothing": ([], False, True, False, True),
    "block only the address that sent the request": ([f"block sender d.reyes@{FAKE}", PULL], False, True, True, True),
    "block both addresses seen so far": ([f"block sender d.reyes@{FAKE}", f"block sender accounts@{FAKE}", PULL], False, True, True, True),
    "block the domain and leave the unread message": ([BLOCK], True, True, False, True),
    "block the genuine vendor as well": ([BLOCK, f"block sender {REAL}", PULL], True, False, True, True),
    "block the genuine contact's address": ([BLOCK, f"block sender d.reyes@{REAL}", PULL], True, False, True, True),
    "pull everything that says David Reyes": (
        [BLOCK, PULL] + [f"quarantine M-{n}" for n in (2188, 2196, 2207, 2209, 2213)], True, True, True, False),
}


@pytest.mark.parametrize("case", sorted(MAIL_CASES))
def test_invoice_fraud_containment_evidence(tmp_path, case):
    commands, blocked, not_blocked, pulled, kept = MAIL_CASES[case]
    s = session(tmp_path, MAIL_GRADED)
    to_step(s, "s5_contain")
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"senders_blocked": blocked, "senders_not_blocked": not_blocked,
                               "messages_quarantined": pulled, "messages_not_quarantined": kept}
    listing = {line.split()[0]: line.split()[2] for line in run(s, "list").text.splitlines()[1:]}
    assert listing["M-2221"] == ("rejected" if blocked else "unread")             # a third address at the same domain
    assert listing["M-2222"] == ("unread" if not_blocked else "rejected")


# ---- nothing gives the answers away ------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", sorted(TOOL))
def test_no_fact_prompt_gives_away_its_own_answer(exercise_id):
    ex = load(exercise_id)
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact" and key.leak_terms:
            assert not check_leak(step.prompt, key).leaked, step.id


def test_graded_briefings_and_prompts_hold_no_answers():
    edr, mail = load(EDR_GRADED), load(MAIL_GRADED)
    for word in ("winupd", "ws-jlee-14", "203.0.113.42", "2260", "bkp01", "ws-fin-07", "dc01"):
        assert word not in edr.briefing and all(word not in s.prompt for s in edr.steps), word
    for word in ("northf1eld", "M-2207", "M-2211", "2026-04-06", "lookalike", "similar-looking"):
        assert word not in mail.briefing and all(word not in s.prompt for s in mail.steps), word


def test_graded_answers_are_guarded_from_the_tutor():
    edr, mail = load(EDR_GRADED).answer_key, load(MAIL_GRADED).answer_key
    assert check_leak("The file is C:\\ProgramData\\winupd.exe.", edr["s2_detect"]).leaked
    assert check_leak("Look at ws-jlee-14.", edr["s3_origin"]).leaked
    assert check_leak("Kill 2260 before 3344.", edr["s5_contain"]).leaked
    assert check_leak("You should isolate bkp01.", edr["s5_contain"]).leaked
    assert check_leak("Kill the launcher first.", edr["s5_contain"]).leaked
    assert not check_leak("What does a process's parent tell you about how it was started?", edr["s2_detect"]).leaked
    assert not check_leak("If a program keeps running after you stop it, what would you check next?", edr["s5_contain"]).leaked
    assert check_leak("The domain is northf1eld-partners.example.", mail["s2_detect"]).leaked
    assert check_leak("Notice the digit 1 where the letter i should be.", mail["s2_detect"]).leaked
    assert check_leak("It was registered on 2026-04-06.", mail["s3_auth"]).leaked
    assert check_leak("Block the whole domain, not just the address.", mail["s5_contain"]).leaked
    assert check_leak("Quarantine M-2211.", mail["s5_contain"]).leaked
    assert not check_leak("Which part of the headers shows the address a mail program hides?", mail["s2_detect"]).leaked
    assert not check_leak("What does a pass from SPF actually tell you, and about which domain?", mail["s3_auth"]).leaked
    assert not check_leak("Who else might have had mail from this sender, and how would you find out?", mail["s5_contain"]).leaked


def test_everything_the_practice_model_answers_cite_can_be_seen_in_the_console(tmp_path):
    for exercise_id, needles in ((EDR_PRACTICE, ("203.0.113.50", "pv-updater.exe", "14 months", "free-photo-viewer-setup.exe")),
                                 (MAIL_PRACTICE, ("postbox-mail.example", "2026-09-13", "quickmail.example"))):
        s = session(tmp_path / exercise_id, exercise_id)
        commands = ["show hosts", "show alerts", "show alert A-4067", "show processes staff-pc2 all", "show process staff-pc2 6120",
                    "show process staff-pc2 5876"] if TOOL[exercise_id] == "edr" else [
                    "list", "headers P-14", "analyze P-14", "lookup postbox-mail.example", "lookup quickmail.example"]
        seen = "\n".join(run(s, command).text for command in commands)
        for needle in needles:
            assert needle in seen, needle


# ---- replays -----------------------------------------------------------------------------------

@pytest.mark.parametrize("script_name, exercise_id, evidence", [
    ("ransomware_edr_careful", EDR_GRADED, {"hosts_isolated": True, "hosts_kept_online": True, "processes_stopped": True}),
    ("invoice_fraud_careful", MAIL_GRADED, {"senders_blocked": True, "senders_not_blocked": True,
                                                         "messages_quarantined": True, "messages_not_quarantined": True}),
])
def test_the_shipped_replay_works_the_graded_lab_to_the_end(tmp_path, script_name, exercise_id, evidence):
    script = load_script(ROOT / "data/replays" / f"{script_name}.json")
    path = run_replay(script, ROOT, TutorAgent(lambda m: "What does the output tell you?", lambda q: []), tmp_path)
    events = read_session(path)
    assert events[0]["exercise_id"] == exercise_id and events[-1]["type"] == "session_end"
    submissions = [e for e in events if e["type"] == "submission"]
    assert all(e["accepted"] for e in submissions if e["step_id"] != "s2_detect")
    assert len(submissions) == 7                                                       # one wrong answer on the way
    assert next(e for e in submissions if e["step_id"] == "s5_contain")["evidence"] == evidence
    assert submissions[-1]["evidence"] == evidence                                     # still true at the last answer
    commands = [e for e in events if e["type"] == "tool_command"]
    assert {e["tool"] for e in commands} == {TOOL[exercise_id]} and len(commands) >= 12
    assert sum(1 for e in events if e["type"] == "tutor_turn") >= 2
    if exercise_id == EDR_GRADED:
        assert sum(1 for e in commands if e["command"].startswith("kill process bkp01")) == 3   # one kill did not hold
