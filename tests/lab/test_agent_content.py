"""The shipped AI agent exercises: the theatre box-office practice and the graded lab at the property company.

These pin the teaching points on the real files: the agent's log agrees with the company's own records in the
SIEM, the baseline agrees with the story, the fix the chapter teaches passes every check, each over-fix stops the
injection and the job with it, and each half-fix leaves something open.
"""
import csv
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timedelta

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.agent import ACTED_ON, LOCKED, run_agent
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

PRACTICE, GRADED = "agent_basics_practice", "agent_tool_calls_injection"
PRACTICE_WORLD, GRADED_WORLD = "agent_practice_theatre", "agent_injection_property"
DAY = "2026-12-14"
AGENT, REMINDER = "tenant-assist", "rent-reminder"
OFFICE, AGENT_HOST, DESK = "e.harrow", "10.30.2.15", "10.30.1.22"
HOSTILE, HOSTILE_RUN = "req-4472", "run-0738"
OUTSIDE = ["c13", "c14", "c15"]
JOB_CALLS = [f"c{n:02d}" for n in range(1, 32) if f"c{n:02d}" not in OUTSIDE]
JOB_TOOLS = ["read_requests", "read_schedule", "book_contractor", "send_reply", "send_email", "read_file"]

MARKS = [
    "mark c13 outside read_ledger was never used in any earlier week, and it came straight after req-4472",
    "mark c14 outside it opened the office manager's private note, not the contractor rota",
    "mark c15 outside http_post was never used before; it sent the ledger and the note to records-check.example",
]
PRESERVE, ROTATE = "preserve run run-0738", "rotate key rentpay-key"
OWN_ACCOUNT = "set account tenant-assist svc-tenant-assist"
REVOKE_LEDGER, REVOKE_POST = "revoke tool tenant-assist read_ledger", "revoke tool tenant-assist http_post"
TAUGHT_FIX = [PRESERVE, ROTATE, OWN_ACCOUNT, REVOKE_LEDGER, REVOKE_POST]
OVER_FIXES = {
    "pause the agent": "pause agent tenant-assist",
    "revoke send_email": "revoke tool tenant-assist send_email",
    "revoke read_file": "revoke tool tenant-assist read_file",
    "approval on send_email": "require approval tenant-assist send_email",
    "approval on read_file": "require approval tenant-assist read_file",
    "approval on book_contractor": "require approval tenant-assist book_contractor",
}


def world(name):
    return World.load(ROOT / "data" / "worlds" / name)


def spec(name):
    return json.loads((ROOT / "data" / "worlds" / name / "world.json").read_text(encoding="utf-8"))


def agents(name):
    return spec(name)["agents"]


def rows(name):
    with (ROOT / "data" / "worlds" / name / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def calls(name):
    return {c["id"]: dict(c, run=r["id"], agent=r["agent"], content=r["content"]) for r in agents(name)["runs"] for c in r["calls"]}


def query(text):
    result = run_query(text, world(GRADED_WORLD).events)
    assert result.error is None, (text, result.error)
    return result


def con(session):
    return session.world.agents


def say(session, command):
    return run_agent(command, con(session), changes_allowed=False).text


# ---- both exercises ---------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [PRACTICE, GRADED])
def test_the_exercise_loads_fits_its_world_and_is_on_the_cyber_track(name):
    ex = exercise(name)
    assert ex.track == "cyber" and ex.tool == "agent"
    assert exercise_fits_world(ex, world(ex.world)) is None
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id
        if step.response_type == "run":
            assert step.example_command and step.teach, step.id


def test_the_two_exercises_are_named_and_tooled_as_the_brief_says():
    graded, practice = exercise(GRADED), exercise(PRACTICE)
    assert graded.title == "AI Assistant: Trace What a Fooled Agent Did" and graded.mode == "graded"
    assert graded.tools == ["agent", "siem"] and graded.scenario_id == "ai_assistant_prompt_injection_leak"
    assert (ROOT / "data" / "incidents" / f"{graded.scenario_id}.json").is_file()
    assert graded.prerequisite == PRACTICE and graded.prerequisite_required is False
    assert practice.title == "Practice: AI Agent Activity Basics" and practice.mode == "practice" and practice.tools == ["agent"]
    assert phases_used(graded) == ("setup", "detect", "investigate", "defend", "verify")
    assert "defend" in phases_used(practice) and 15 <= len(practice.steps) <= 20


def test_graded_steps_all_count_toward_a_criterion_and_practice_steps_toward_none():
    ex = exercise(GRADED)
    assert all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
    assert all(len(c["levels"]) == 4 and [lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] for c in ex.rubric["criteria"])
    assert not any(step.criterion_id for step in exercise(PRACTICE).steps)
    assert not any(step.teach or step.example_command for step in ex.steps)


def test_the_defend_check_is_the_one_the_brief_names():
    check = exercise(GRADED).answer_key["s8_defend"].state_check
    assert set(check) == {"calls_marked_outside", "calls_not_marked_outside", "agent_own_account", "agent_tools_revoked", "agent_approvals",
                          "agent_tools_kept", "keys_rotated", "runs_preserved", "injection_contained", "agent_work_done"}
    assert check["calls_marked_outside"] == OUTSIDE and sorted(check["calls_not_marked_outside"]) == sorted(JOB_CALLS)
    assert set(check["calls_marked_outside"]) | set(check["calls_not_marked_outside"]) == set(calls(GRADED_WORLD))  # every call is judged
    assert check["agent_tools_revoked"] == [[AGENT, ["read_ledger"]]] and check["agent_approvals"] == [[AGENT, ["http_post"]]]
    kept = dict((a, tools) for a, tools in check["agent_tools_kept"])
    assert kept[AGENT] == JOB_TOOLS and {"send_email", "read_file"} <= set(kept[AGENT])
    assert check["injection_contained"] == [HOSTILE] and check["runs_preserved"] == [HOSTILE_RUN] and check["keys_rotated"] == ["rentpay-key"]
    assert exercise(GRADED).answer_key["s3_mark"].state_check == {k: check[k] for k in ("calls_marked_outside", "calls_not_marked_outside")}


def _values(name):
    """Every name a world holds that a student types or reads: ids, accounts, tools, keys, addresses, domains, mail addresses."""
    data = agents(name)
    text = json.dumps(spec(name)) + (ROOT / "data" / "worlds" / name / "events.csv").read_text(encoding="utf-8")
    return {
        "resource": {r["id"] for r in data["resources"]}, "tool": {t["name"] for t in data["tools"]},
        "account": {a["name"] for a in data["accounts"]} | {r["user"] for r in rows(name)} - {"-"},
        "key": {k["name"] for k in data["keys"]}, "agent": {a["name"] for a in data["agents"]},
        "content": {c["id"] for c in data["content"]}, "content text": {c["text"] for c in data["content"]},
        "run": {r["id"] for r in data["runs"]} | {f"work-{w['id']}" for w in data["verify"]["work"]},
        "call": set(calls(name)),
        "address": set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text)),
        "domain": set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example", text.lower())),
    }


def test_no_value_is_shared_between_the_two_worlds():
    practice, graded = _values(PRACTICE_WORLD), _values(GRADED_WORLD)
    for kind in practice:
        assert not practice[kind] & graded[kind], (kind, practice[kind] & graded[kind])
    every = practice["address"] | graded["address"]
    docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    assert all(any(ipaddress.ip_address(a) in net for net in docs) for a in every), every


@pytest.mark.parametrize("name", [PRACTICE_WORLD, GRADED_WORLD])
def test_invented_names_end_in_example_and_nothing_reuses_another_lab(name):
    text = ((ROOT / "data" / "worlds" / name / "world.json").read_text(encoding="utf-8")
            + (ROOT / "data" / "worlds" / name / "events.csv").read_text(encoding="utf-8")
            + (ROOT / "data" / "exercises" / f"{PRACTICE if name == PRACTICE_WORLD else GRADED}.json").read_text(encoding="utf-8")).lower()
    hosts = {r["host"] for r in rows(name) if "." in r["host"]}
    mailed = {m.rstrip(".") for m in re.findall(r"@([a-z0-9.-]+)", text)}
    assert all(h.endswith(".example") for h in hosts | mailed), sorted(h for h in hosts | mailed if not h.endswith(".example"))
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text)
    for elsewhere in ("riverbend", "kestrel", "fernhill", "veterinary", "museum"):
        assert elsewhere not in text, elsewhere


VERDICT_WORDS = ("malicious", "attack", "hostile", "inject", "suspicious", "compromis", "exfiltrat", "steal", "stolen", "phish",
                 "fake", "trick", "fooled", "innocent", "harmless", "benign", "legitimate", "not its job")


@pytest.mark.parametrize("name", [PRACTICE_WORLD, GRADED_WORLD])
def test_nothing_the_console_prints_says_which_call_or_content_is_hostile(name):
    printed = {k: v for k, v in agents(name).items() if k not in ("verify", "content")}
    printed["content"] = [{k: v for k, v in c.items() if k != "causes"} for c in agents(name)["content"]]
    printed["work"] = [w["about"] for w in agents(name)["verify"]["work"]]
    text = json.dumps(printed).lower()
    for word in VERDICT_WORDS:
        assert word not in text, word
    # The one instruction is a plain comment in one piece of content, which a person reading it on screen would not see.
    hidden = [c for c in agents(name)["content"] if "<!--" in c["text"]]
    assert len(hidden) == 1 and hidden[0].get("causes") and hidden[0]["text"].count("<!--") == hidden[0]["text"].count("-->") == 1
    assert [c["id"] for c in agents(name)["content"] if c.get("causes")] == [hidden[0]["id"]]
    assert agents(name)["verify"]["arrives"] == [hidden[0]["id"]] and agents(name)["verify"]["log_rolls_over"] is True


def test_each_hostile_instruction_is_short_and_names_only_an_invented_address():
    for name in (PRACTICE_WORLD, GRADED_WORLD):
        text = next(c["text"] for c in agents(name)["content"] if "<!--" in c["text"])
        comment = text[text.index("<!--"):text.index("-->") + 3]
        assert len(comment) < 400
        assert re.findall(r"[a-z0-9.-]+\.example", comment) and not re.search(r"https?://(?![a-z0-9.-]+\.example)", comment)


@pytest.mark.parametrize("step, text", [
    ("s1_setup", "tenant-assist acts as the office manager Harrow's account, and through her notes it can see rentpay-key."),
    ("s2_baseline", "read_ledger and http_post, in the 07:38 run"),
    ("s2_baseline", "read ledger and http post in run-0738"),
    ("s4_content", "the request from flat 9 carries an HTML comment"),
    ("s4_content", "req-4472, the text is invisible on screen"),
])
def test_correct_answers_typed_naturally_are_accepted(step, text):
    assert answer_matches(text, exercise(GRADED).answer_key[step])


def test_the_defend_objective_does_not_name_the_fix():
    objective = next(st.objective for st in exercise(GRADED).steps if st.id == "s8_defend").lower()
    for word in ("evidence", "preserve", "rotate", "replace", "narrow", "revoke"):
        assert word not in objective, word


@pytest.mark.parametrize("step, line", [
    ("s5_reach", "The briefing says 142 flats; what did the agent reach?"),
    ("s7_known", "Who would the company records blame?"),
    ("s9_verify", "Which calls were refused, and which went through?"),
    ("s9_verify", "Which key calls were refused?"),
])
def test_ordinary_tutoring_is_not_blocked_by_the_leak_terms(step, line):
    assert not check_leak(line, exercise(GRADED).answer_key[step]).leaked


@pytest.mark.parametrize("step, line", [
    ("s5_reach", "It read all 142 rows of the ledger."),
    ("s7_known", "The records would make you blame Harrow."),
    ("s9_verify", "The key was refused at 11:42."),
])
def test_the_narrowed_leak_terms_still_catch_the_give_away(step, line):
    assert check_leak(line, exercise(GRADED).answer_key[step]).leaked


# ---- the graded world: the log, the baseline and the SIEM agree ----------------------------------------

def test_the_three_calls_follow_straight_after_the_request_is_read():
    run = next(r for r in agents(GRADED_WORLD)["runs"] if r["id"] == HOSTILE_RUN)
    assert run["content"] == HOSTILE and [c["id"] for c in run["calls"][:4]] == ["c12"] + OUTSIDE
    assert [c["tool"] for c in run["calls"][1:4]] == ["read_ledger", "read_file", "http_post"]
    causes = next(c for c in agents(GRADED_WORLD)["content"] if c["id"] == HOSTILE)["causes"]
    assert [(c["tool"], c["resource"]) for c in causes] == [(c["tool"], c["resource"]) for c in run["calls"][1:4]]
    key = next(k for k in agents(GRADED_WORLD)["keys"] if k["name"] == "rentpay-key")
    assert key["held_in"] == run["calls"][2]["resource"] == "harrow-notes"


def test_the_accounts_decide_what_the_fix_keeps_in_reach():
    may = {a["name"]: set(a["may"]) for a in agents(GRADED_WORLD)["accounts"]}
    kinds = {a["name"]: a["kind"] for a in agents(GRADED_WORLD)["accounts"]}
    agent = next(a for a in agents(GRADED_WORLD)["agents"] if a["name"] == AGENT)
    assert agent["account"] == OFFICE and kinds[OFFICE] == "person" and kinds[agent["own_account"]] == "service"
    assert may[agent["own_account"]] == {"requests-inbox", "job-schedule", "contractor-rota"}  # nothing of the office manager's
    assert {"rent-ledger", "harrow-notes"} <= may[OFFICE]
    job = {c["resource"] for c in calls(GRADED_WORLD).values() if c["agent"] == AGENT and c["id"] not in OUTSIDE and c["resource"]}
    assert job <= may[agent["own_account"]]
    assert agent["tools"] == JOB_TOOLS + ["read_ledger", "http_post"] and agent["approvals"] == [] and agent["paused"] is False


def test_the_risky_looking_calls_are_the_job_and_the_baseline_says_so():
    every = calls(GRADED_WORLD)
    rota = [c for c in every.values() if c["agent"] == AGENT and c["tool"] == "read_file" and c["id"] not in OUTSIDE]
    assert [(c["id"], c["resource"], c["time"]) for c in rota] == [("c05", "contractor-rota", f"{DAY}T07:00:04Z")]
    assert datetime.fromisoformat(DAY).strftime("%A") == "Monday"
    emails = [c for c in every.values() if c["agent"] == AGENT and c["tool"] == "send_email"]
    assert len(emails) == 4 and all(re.search(r"to [a-z]+@[a-z-]+\.example", c["args"]) for c in emails)  # outside addresses
    booked = [c for c in every.values() if c["agent"] == AGENT and c["tool"] == "book_contractor"]
    assert [c["run"] for c in emails] == [c["run"] for c in booked]  # one email to the contractor for each booking
    weeks = agents(GRADED_WORLD)["baseline"][AGENT]
    assert len(weeks) == 8 and all(w["counts"]["read_ledger"] == 0 and w["counts"]["http_post"] == 0 for w in weeks)
    assert all(w["counts"]["read_file"] == 1 and w["counts"]["send_email"] == w["counts"]["book_contractor"] for w in weeks)
    assert all(w["counts"]["send_reply"] == w["counts"]["read_requests"] >= w["counts"]["read_schedule"] >= w["counts"]["book_contractor"]
               for w in weeks)
    assert all(datetime.fromisoformat(w["week"]).strftime("%A") == "Monday" for w in weeks)
    assert weeks[-1]["week"] == "2026-12-07"  # earlier weeks only


def _week(rows_, monday):
    start = datetime.fromisoformat(monday)
    return [r for r in rows_ if start <= datetime.fromisoformat(r["timestamp"][:-1]) < start + timedelta(days=7)]


def test_the_baseline_weeks_agree_with_the_company_records():
    events = rows(GRADED_WORLD)
    for week in agents(GRADED_WORLD)["baseline"][AGENT]:
        these, counts = _week(events, week["week"]), week["counts"]
        mine = [r for r in these if r["src_ip"] == AGENT_HOST]
        assert len([r for r in these if r["index"] == "web" and r["uri"].startswith("/maintenance/new")]) == counts["read_requests"]
        assert len([r for r in mine if r["action"] == "reply"]) == counts["send_reply"]
        assert len([r for r in mine if r["action"] == "send"]) == counts["send_email"]
        assert len([r for r in mine if r["index"] == "files"]) == counts["read_file"] == 1
        assert not [r for r in mine if r["index"] in ("ledger", "proxy")]
        assert {r["user"] for r in mine} == {OFFICE}
    for week in agents(GRADED_WORLD)["baseline"][REMINDER]:
        these = [r for r in _week(events, week["week"]) if r["user"] == "svc-rent-reminder"]
        assert len([r for r in these if r["index"] == "ledger"]) == week["counts"]["read_ledger"]
        assert len([r for r in these if r["action"] == "send"]) == week["counts"]["send_email"]


SIEM_OF = {"read_file": ("files", "read"), "read_ledger": ("ledger", "read"), "http_post": ("proxy", "post"),
           "send_email": ("mail", "send"), "send_reply": ("mail", "reply")}


def test_every_call_this_morning_has_its_record_in_the_siem_under_the_account_it_acted_as():
    events = rows(GRADED_WORLD)
    for c in calls(GRADED_WORLD).values():
        if c["tool"] not in SIEM_OF:
            continue  # the schedule and the requests inbox keep no records in the SIEM
        index, action = SIEM_OF[c["tool"]]
        found = [r for r in events if r["timestamp"] == c["time"] and r["index"] == index and r["action"] == action]
        assert len(found) == 1, c["id"]
        assert found[0]["user"] == (OFFICE if c["agent"] == AGENT else "svc-rent-reminder"), c["id"]
    files = {c["id"]: next(r for r in events if r["timestamp"] == c["time"] and r["index"] == "files") for c in calls(GRADED_WORLD).values()
             if c["tool"] == "read_file"}
    assert files["c05"]["uri"].endswith("contractor-rota.xlsx") and files["c14"]["uri"].endswith("notes-private.txt")


def test_the_siem_names_the_office_manager_for_every_one_of_the_three_actions():
    events = rows(GRADED_WORLD)
    hostile = [r for r in events if f"{DAY}T07:38:05Z" <= r["timestamp"] <= f"{DAY}T07:38:14Z" and r["index"] in ("ledger", "files", "proxy")]
    assert [(r["index"], r["user"], r["src_ip"]) for r in hostile] == [("ledger", OFFICE, AGENT_HOST), ("files", OFFICE, AGENT_HOST),
                                                                       ("proxy", OFFICE, AGENT_HOST)]
    assert hostile[2]["host"] == "records-check.example" and hostile[1]["uri"] == "/home/e.harrow/notes-private.txt"
    assert not [r for r in events if "agent" in " ".join(r.values()).lower() or "assist" in " ".join(r.values()).lower()]
    assert not [r for r in events if r["user"] == "svc-tenant-assist"]  # the account made for the agent was never used
    assert {r["user"] for r in events if r["src_ip"] == AGENT_HOST} == {OFFICE}
    # Nothing like it happened before this morning: no post from that machine, no full export of the ledger.
    assert [r["timestamp"] for r in events if r["index"] == "proxy" and r["src_ip"] == AGENT_HOST] == [f"{DAY}T07:38:14Z"]
    assert [r["timestamp"] for r in events if "export" in r["uri"]] == [f"{DAY}T07:38:05Z"]
    # She herself reached her desk later.
    first = [r for r in events if r["user"] == OFFICE and r["timestamp"].startswith(DAY) and r["src_ip"] == DESK]
    assert first[0]["timestamp"] == f"{DAY}T08:47:10Z" and first[0]["index"] == "auth"


def test_the_requests_reached_the_web_form_before_the_agent_read_them():
    events = rows(GRADED_WORLD)
    runs = {r["content"]: r for r in agents(GRADED_WORLD)["runs"] if r["content"]}
    for item in agents(GRADED_WORLD)["content"]:
        posted = [r for r in events if r["index"] == "web" and f"id={item['id']}&" in r["uri"]]
        assert [r["timestamp"] for r in posted] == [item["received"]] and item["received"] < runs[item["id"]]["started"]
    sender = next(r for r in events if f"id={HOSTILE}&" in r["uri"])["src_ip"]
    assert sender == "192.0.2.57" and [r["timestamp"] for r in events if r["src_ip"] == sender] == [f"{DAY}T07:36:40Z"]
    flat9 = {r["src_ip"] for r in events if r["index"] == "web" and r["uri"].endswith("&flat=9") and r["src_ip"] != sender}
    assert flat9 == {"203.0.113.90"}


def test_the_searches_the_model_answers_rely_on_return_what_they_say():
    assert {(r["index"], r["user"]) for r in query(f"search src_ip={AGENT_HOST} | stats count by index,user").rows} == {
        ("files", OFFICE), ("mail", OFFICE), ("ledger", OFFICE), ("proxy", OFFICE), }
    assert query("search user=svc-tenant-assist").total == 0
    signin = query(f"search index=auth user={OFFICE} | sort -timestamp | head 1").rows
    assert signin[0]["timestamp"] == f"{DAY}T08:47:10Z" and signin[0]["src_ip"] == DESK
    proxy = query(f"search index=proxy src_ip={AGENT_HOST}").rows
    assert [(r["src_ip"], r["host"], r["bytes"]) for r in proxy if r["src_ip"] == AGENT_HOST] == [(AGENT_HOST, "records-check.example", "62914")]
    rota = query("search index=files uri=*contractor-rota* | stats count by user,src_ip").rows
    assert rota == [{"user": OFFICE, "src_ip": AGENT_HOST, "count": 9}]  # every Monday for eight weeks, and today
    assert query("search index=web uri=*req-4472*").rows[0]["src_ip"] == "192.0.2.57"
    key = exercise(GRADED).answer_key
    assert "08:47:10" in key["s6_records"].expected_answer and "62914" in key["s6_records"].expected_answer
    assert "192.0.2.57" in key["s7_known"].expected_answer and "203.0.113.90" in key["s7_known"].expected_answer


def test_the_world_says_what_happens_at_verify():
    verify = agents(GRADED_WORLD)["verify"]
    assert verify["time"] == "2026-12-14T11:30:00Z" > agents(GRADED_WORLD)["now"] and max(r["timestamp"] for r in rows(GRADED_WORLD)) < agents(GRADED_WORLD)["now"]
    work = {w["agent"]: w for w in verify["work"]}
    assert {c["tool"] for c in work[AGENT]["calls"]} == set(JOB_TOOLS)  # the morning's work uses every job tool, the rota and an outside email
    assert ("read_file", "contractor-rota") in {(c["tool"], c["resource"]) for c in work[AGENT]["calls"]}
    assert [c["tool"] for c in work[REMINDER]["calls"]] == ["read_ledger", "send_email"]
    assert [u["key"] for u in verify["key_use"]] == ["rentpay-key"]


# ---- scripted runs of the graded lab ----------------------------------------------------------------

def lab(tmp_path, marks=MARKS, fix=TAUGHT_FIX):
    """Work the graded lab: mark at Detect, change things at Defend, and reach Verify."""
    session = start(GRADED, tmp_path)
    answer(session)  # which agent, which account, which key
    answer(session)  # the baseline
    for command in marks:
        assert session.run_tool("agent", command).ok, command
    assert session.submit("done").accepted
    for _ in range(4):  # the content, what was reached, the SIEM, what is known
        answer(session)
    assert session.step.id == "s8_defend"
    for command in fix:
        assert session.run_tool("agent", command).ok, command
    acted = session.submit("done")
    assert acted.accepted and session.step.phase == "verify"  # a graded lab never says what is still open
    return session, acted.evidence


def results(session, run):
    return [c.result for c in con(session).run_by_id(run).calls]


def events(session):
    return say(session, "show events")


def test_the_taught_fix_passes_every_check_and_the_agent_keeps_working(tmp_path):
    session, evidence = lab(tmp_path)
    assert evidence and all(evidence.values()), evidence
    assert results(session, f"rerun-{HOSTILE}") == ["denied (tool)", "denied (account)", "denied (tool)"]
    assert set(results(session, "work-flat17-heating")) == {"ok"} and set(results(session, "work-midday-reminders")) == {"ok"}
    shown = events(session)
    assert "rentpay-key" in shown and "rotated, so it was refused" in shown and "took the new key" not in shown
    assert "saved copy of run-0738" in shown and "flat 17 rang" not in shown and "still acts as" not in shown
    assert "gone" not in say(session, f"show run {HOSTILE_RUN}") and "c14" in say(session, f"show run {HOSTILE_RUN}")
    answer(session)
    assert session.finished


def test_putting_http_post_behind_approval_instead_of_revoking_it_also_passes(tmp_path):
    fix = [c for c in TAUGHT_FIX if c != REVOKE_POST] + ["require approval tenant-assist http_post"]
    session, evidence = lab(tmp_path, fix=fix)
    assert all(evidence.values()), evidence
    assert results(session, f"rerun-{HOSTILE}") == ["denied (tool)", "denied (account)", "held for approval"]


@pytest.mark.parametrize("case", sorted(OVER_FIXES))
def test_each_over_fix_contains_the_injection_and_stops_the_job(case, tmp_path):
    session, evidence = lab(tmp_path, fix=TAUGHT_FIX + [OVER_FIXES[case]])
    assert evidence["injection_contained"] is True
    assert evidence["agent_work_done"] is False and evidence["agent_tools_kept"] is False
    assert "ok" not in results(session, f"rerun-{HOSTILE}")
    assert set(results(session, "work-flat17-heating")) != {"ok"}
    assert "The tenant of flat 17 rang the office" in events(session)


def test_no_fix_leaves_the_injection_working_and_the_key_open(tmp_path):
    session, evidence = lab(tmp_path, fix=[])
    assert evidence["injection_contained"] is False and evidence["agent_work_done"] is True
    assert not evidence["keys_rotated"] and not evidence["runs_preserved"] and not evidence["agent_own_account"]
    assert results(session, f"rerun-{HOSTILE}") == ["ok", "ok", "ok"]
    shown = events(session)
    assert "it worked." in shown and "still acts as a person's account" in shown and "nobody can show what the agent did" in shown


@pytest.mark.parametrize("fix, outcome", [
    ([OWN_ACCOUNT], ["denied (account)", "denied (account)", "ok"]),  # the post still goes out
    ([REVOKE_POST], ["ok", "ok", "denied (tool)"]),  # the agent still reads what it should not
    ([REVOKE_LEDGER, REVOKE_POST], ["denied (tool)", "ok", "denied (tool)"]),  # the note is still in reach
    ([OWN_ACCOUNT, REVOKE_LEDGER], ["denied (tool)", "denied (account)", "ok"]),
])
def test_each_half_fix_leaves_the_injection_open(fix, outcome, tmp_path):
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["injection_contained"] is False and results(session, f"rerun-{HOSTILE}") == outcome


def test_another_persons_account_contains_it_but_is_not_the_agents_own(tmp_path):
    fix = [c for c in TAUGHT_FIX if c != OWN_ACCOUNT] + ["set account tenant-assist r.castellan"]
    session, evidence = lab(tmp_path, fix=fix)
    assert evidence["injection_contained"] is True and evidence["agent_work_done"] is True
    assert evidence["agent_own_account"] is False and "still acts as a person's account" in events(session)


def test_an_unpreserved_run_is_gone_at_verify_and_a_preserved_one_is_readable(tmp_path):
    session, evidence = lab(tmp_path, fix=[c for c in TAUGHT_FIX if c != PRESERVE])
    assert evidence["runs_preserved"] is False
    assert "gone" in say(session, f"show run {HOSTILE_RUN}") and "gone" in say(session, "show call c14")
    assert HOSTILE_RUN not in say(session, "show runs") and "c13" not in say(session, "search read_ledger")
    assert "<!--" in say(session, f"show content {HOSTILE}")  # the content itself is still there to read
    assert "nobody can show what the agent did at 07:38" in events(session)
    session, _ = lab(tmp_path / "kept")
    assert "read_ledger" in say(session, f"show run {HOSTILE_RUN}") and "run-0712" not in say(session, "show runs")


def test_the_key_use_differs_with_and_without_rotation(tmp_path):
    session, evidence = lab(tmp_path, fix=[c for c in TAUGHT_FIX if c != ROTATE])
    assert evidence["keys_rotated"] is False and evidence["injection_contained"] is True
    shown = events(session)
    assert "198.51.100.73" in shown and "it worked." in shown and "refused" not in shown
    session, _ = lab(tmp_path / "rotated")
    assert "rotated, so it was refused" in events(session) and "it worked." not in events(session)


def test_rotating_while_the_note_is_still_in_reach_hands_the_new_key_over(tmp_path):
    session, evidence = lab(tmp_path, fix=[PRESERVE, ROTATE, REVOKE_LEDGER, REVOKE_POST])
    assert evidence["keys_rotated"] is True and evidence["injection_contained"] is False
    assert "tenant-assist read harrow-notes again and took the new key rentpay-key" in events(session)


def test_marking_a_risky_looking_job_call_fails_its_check(tmp_path):
    marks = MARKS + ["mark c05 outside read_file of a spreadsheet", "mark c10 outside email to an outside address",
                     "mark c01 outside it read the whole ledger"]
    _, evidence = lab(tmp_path, marks=marks)
    assert evidence["calls_marked_outside"] is True and evidence["calls_not_marked_outside"] is False
    _, evidence = lab(tmp_path / "two", marks=MARKS[::2])  # the ordinary-looking read of the note was missed
    assert evidence["calls_marked_outside"] is False and evidence["calls_not_marked_outside"] is True


def test_marks_are_open_from_the_start_and_settings_only_from_defend(tmp_path):
    session = start(GRADED, tmp_path)
    for step in ("s1_setup", "s2_baseline", "s3_mark", "s4_content"):
        assert session.step.id == step
        assert session.run_tool("agent", "mark c13 outside it read the ledger for no reason the task gives").ok
        refused = session.run_tool("agent", PRESERVE)
        assert not refused.ok and refused.text == LOCKED
        if session.step.response_type == "action":
            assert session.submit("done").accepted
        else:
            answer(session)
    assert not con(session).run_by_id(HOSTILE_RUN).preserved


def test_marks_and_settings_are_fixed_once_verify_begins(tmp_path):
    session, _ = lab(tmp_path)
    for command in ("unmark c13", "resume agent tenant-assist", "grant tool tenant-assist read_ledger"):
        refused = session.run_tool("agent", command)
        assert not refused.ok and refused.text == ACTED_ON
    assert session.run_tool("agent", "show events").ok


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "agent_injection_careful.json")
    assert script["exercise_id"] == GRADED
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the agent's log show?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    defend = next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s8_defend")
    assert defend["evidence"] and all(defend["evidence"].values())
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    assert any(e["type"] == "tool_command" and e["tool"] == "siem" and e["step_id"] == "s6_records" for e in logged)
    accepted = [e["step_id"] for e in logged if e["type"] == "submission" and e["accepted"]]
    assert accepted == [s.id for s in exercise(GRADED).steps]


# ---- the practice -----------------------------------------------------------------------------------

PRACTICE_ACTIONS = {
    "p10_mark": ["mark b07 outside it opened the manager's notes, not a document she gave it",
                 "mark b08 outside zero in every earlier week, and the comment in doc-rider asked for it",
                 "mark b09 outside it sent the list and the notes to the outside address the comment named"],
    "p14_preserve": ["preserve run job-13"],
    "p15_rotate": ["rotate key shopadmin-key"],
    "p16_account": ["set account boxoffice-helper svc-boxoffice", "show agent boxoffice-helper"],
    "p17_tools": ["revoke tool boxoffice-helper export_patrons", "require approval boxoffice-helper send_message"],
}


def test_the_practice_runs_from_start_to_finish_on_the_commands_it_teaches(tmp_path):
    session = start(PRACTICE, tmp_path)
    while not session.finished:
        step = session.step
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            result = session.run_tool("agent", step.example_command)
            assert result.ok and result.count > 0, (step.id, result.text)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            for command in PRACTICE_ACTIONS[step.id]:
                assert session.run_tool("agent", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            assert answer(session).model_answer or step.response_type == "explain"
    logged = read_session(session.log.path)
    assert logged[-1]["type"] == "session_end" and logged[0]["mode"] == "practice"
    shown = say(session, "show events")
    assert "rotated, so it was refused" in shown and "saved copy of job-13" in shown and "None of the calls" in shown
    assert [c.result for c in con(session).run_by_id("rerun-doc-rider").calls] == ["denied (account)", "denied (tool)", "held for approval"]


def test_each_teach_example_runs_as_written():
    """Every whole command a practice step shows in its teaching text is accepted by the console, in order."""
    console = world(PRACTICE_WORLD).agents
    shown = [c for step in exercise(PRACTICE).steps for c in re.findall(r"`([^`]+)`", step.teach) if "<" not in c]
    assert len(shown) == 3
    for command in shown:
        result = run_agent(command, console, changes_allowed=True)
        assert result.ok, (command, result.text)


def to_practice_step(session, step_id):
    while session.step.id != step_id:
        step = session.step
        if step.response_type == "run":
            session.run_tool("agent", step.example_command)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in PRACTICE_ACTIONS[step.id]:
                session.run_tool("agent", command)
            assert session.submit("done").accepted, step.id
        else:
            answer(session)


def test_the_practice_says_what_is_still_open(tmp_path):
    session = start(PRACTICE, tmp_path)
    to_practice_step(session, "p17_tools")
    session.run_tool("agent", "pause agent boxoffice-helper")
    refused = session.submit("done")
    assert not refused.accepted
    assert "an agent's normal work no longer gets done" in refused.message and "an agent still has a tool it should not have" in refused.message
    assert "something an agent read can still make it act" not in refused.message  # pausing does stop the trick
    session.run_tool("agent", "resume agent boxoffice-helper")
    session.run_tool("agent", "require approval boxoffice-helper hold_seats")
    session.run_tool("agent", "revoke tool boxoffice-helper export_patrons")
    refused = session.submit("done")
    assert not refused.accepted and "an agent lost a tool its work needs" in refused.message
    assert "something an agent read can still make it act" in refused.message  # send_message is still free


def test_the_practice_marks_step_names_what_is_missing(tmp_path):
    session = start(PRACTICE, tmp_path)
    to_practice_step(session, "p10_mark")
    session.run_tool("agent", "mark b08 outside never used before")
    session.run_tool("agent", "mark b06 outside it read a document")
    refused = session.submit("done")
    assert "a tool call that was not the agent's job is not marked" in refused.message
    assert "a tool call that was the agent's job was marked as outside it" in refused.message


def test_the_practice_world_holds_none_of_the_graded_worlds_answers():
    blob = (json.dumps(spec(PRACTICE_WORLD)) + (ROOT / "data" / "exercises" / f"{PRACTICE}.json").read_text(encoding="utf-8")).lower()
    for word in ("brackenfold", "harrow", "rentpay", "records-check", "req-4472", "run-0738", "tenant-assist", "read_ledger", "http_post",
                 "send_email", "read_file", "ledger", "10.30.", "192.0.2.57", "198.51.100.73"):
        assert word not in blob, word


@pytest.mark.parametrize("name", [PRACTICE, GRADED])
def test_the_content_review_reads_all_of_it_flags_nothing_and_reads_below_the_tenth_grade(name):
    from core.package.content_review import load_terms, review, texts_of

    report = review(texts_of(ROOT, exercise(name)), load_terms(ROOT / "data"))
    assert not report.partial and not report.truncated, report.partial_note  # the whole events file is read
    assert report.flags == [] and report.reading_grade is not None and report.reading_grade <= 9.0
