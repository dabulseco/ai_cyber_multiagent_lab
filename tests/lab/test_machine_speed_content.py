"""The shipped machine-paced intrusion exercise (Chapter 15): a night at a garden-supply co-operative.

These pin the teaching points on the real files: the chain fits inside eleven minutes, every scheduled program
has a history the automated tool lacks, the automation index holds one response that worked, none for the
lockout and one that only reported, a careful student passes every check, and each wrong turn costs what the
design says it costs.
"""
import csv
import importlib.util
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.alerts import run_alerts
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

EX, WORLD = "machine_speed_intrusion", "machine_speed_coop"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
NOW, TONIGHT = "2026-12-03T02:15:00Z", "2026-12-03"
EARLIER = ["2026-11-26", "2026-11-27", "2026-11-28", "2026-11-29", "2026-11-30", "2026-12-01", "2026-12-02"]
TOOL, LATER, HOME = "203.0.113.118", "198.51.100.93", "192.0.2.44"
STAFF, SVC = "p.thackeray", "svc-reports"
BACKUP, INVENTORY, PATCH = "svc-bkp", "svc-inventory", "svc-patch"
PACK_HOST, PACK_PATH, PACK_PID = "FS-HO1", "C:\\Program Files\\PackWell\\packwell.exe", 5236
KEPT = ["BKP-HO1", "PATCH-HO1", "ADM-HO1", "DC-HO1", "DB-HO1", "APP-WH1", "WH-PC-03"]
SCANNER, ADMIN_HOME = "10.77.2.80", "192.0.2.71"
SERVERS = ["APP-WH1", "DB-HO1", "FS-HO1"]  # the three the service account was used on, in order

STORY = ["M-501", "M-502", "M-505", "M-506", "M-508", "M-510", "M-511"]
SCHEDULED = ["M-503", "M-504", "M-509"]  # the inventory script, the patch service, the nightly backup
UPKEEP = ["M-507", "M-512"]  # the night shift's sign-in and a filling drive
CLOSE = {
    "M-503": "svc-inventory looks up all 16 accounts from ADM-HO1 at 02:05:00 on every night the SIEM holds.",
    "M-504": "svc-patch signs in to the same 8 machines from PATCH-HO1 at 02:05 each Thursday, last week too.",
    "M-507": "r.ostrander is on the night shift and signs in at WH-PC-03 at about 02:08 on working nights.",
    "M-509": "svc-bkp reads the same 96 files from BKP-HO1 at 02:10:00 on every night the SIEM holds.",
}
WATCH = {"M-512": "whether drive E on BKP-HO1 is cleared before tomorrow night's backup needs the space"}
CAREFUL_DECISIONS = ([f"close {aid} {why}" for aid, why in CLOSE.items()] + [f"watch {aid} {fact}" for aid, fact in WATCH.items()]
                     + [f"escalate {aid}" for aid in STORY])
RESPONSE = [f"block ip {TOOL}", f"disable user {SVC}", f"kill sessions {SVC}"]
EDR = [f"isolate host {PACK_HOST}", f"kill process {PACK_HOST} {PACK_PID}"]


def world():
    return World.load(WORLD_DIR)


def rows():
    with (WORLD_DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def spec(name=WORLD):
    return json.loads((ROOT / "data" / "worlds" / name / "world.json").read_text(encoding="utf-8"))


def alert(aid):
    return next(a for a in spec()["alerts"]["alerts"] if a["id"] == aid)


def hms(timestamp):
    return timestamp[11:19]


def when(timestamp):
    return datetime.fromisoformat(timestamp[:-1])


def query(text):
    result = run_query(text, world().events)
    assert result.error is None, (text, result.error)
    return result


def of(index=None, **fields):
    return [r for r in rows() if (index is None or r["index"] == index) and all(r[k] == v for k, v in fields.items())]


# ---- the exercise file ---------------------------------------------------------------------------------

def test_the_exercise_loads_fits_its_world_and_has_the_fields_the_plan_fixes():
    ex = exercise(EX)
    assert ex.title == "Machine Speed: An Intrusion That Takes Eleven Minutes" and ex.mode == "graded"
    assert ex.track == "cyber" and ex.tool == "alerts" and ex.tools == ["alerts", "siem", "response", "edr"]
    assert ex.scenario_id == "credential_theft_vpn" and ex.world == WORLD
    assert ex.prerequisite == "alerts_basics_practice" and ex.prerequisite_required is False
    assert exercise_fits_world(ex, world()) is None
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert len(ex.steps) == 8 and len(ex.rubric["criteria"]) == 6
    for step in ex.steps:
        key = ex.answer_key[step.id]
        assert key.expected_answer and key.leak_terms, step.id
        if step.response_type == "fact":
            assert key.accept_terms and answer_matches(key.expected_answer, key), step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt}", key), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert key.state_check, step.id
        assert step.response_type != "run"


def test_graded_steps_all_count_toward_a_criterion_and_carry_no_teaching():
    ex = exercise(EX)
    assert all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in ex.rubric["criteria"]}
    assert all(len(c["levels"]) == 4 and [lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] for c in ex.rubric["criteria"])
    assert not any(step.teach or step.example_command for step in ex.steps)
    raw = json.loads((ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8"))
    assert not any("teach" in s or "example_command" in s for s in raw["steps"])


def test_the_briefing_gives_the_time_now_and_the_time_of_the_first_alert_and_not_the_answer():
    ex = exercise(EX)
    first = spec()["alerts"]["alerts"][0]
    assert "02:15" in ex.briefing and "02:04" in ex.briefing and "eleven minutes" in ex.briefing
    assert hms(first["time"])[:5] == "02:04" and (when(NOW) - when(first["time"])).total_seconds() // 60 == 10  # in its 11th minute
    shown = " ".join([ex.title, ex.briefing] + [f"{s.prompt} {s.objective}" for s in ex.steps]).lower()
    for word in (TOOL, STAFF, "thackeray", SVC, "report-only", "report only", "packwell", "fs-ho1", "bkp-ho1", "inventory",
                 "backup", "patch", "thursday", "iceland"):
        assert word not in shown, word


def test_the_defend_check_holds_the_response_the_edr_and_the_queue_checks():
    check = exercise(EX).answer_key["s6_contain"].state_check
    assert set(check) == {"blocked_ips_include", "accounts_disabled", "sessions_killed", "hosts_isolated", "hosts_kept_online",
                          "processes_stopped", "alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_reasoned"}
    assert check["blocked_ips_include"] == [TOOL] and check["accounts_disabled"] == [SVC] and check["sessions_killed"] == [SVC]
    assert STAFF not in check["accounts_disabled"]  # her session is already revoked: accepted, not required
    assert check["hosts_isolated"] == [PACK_HOST] and check["hosts_kept_online"] == KEPT
    assert check["processes_stopped"] == [[PACK_HOST, PACK_PATH]]
    decided = dict((aid, allowed) for aid, allowed in check["alerts_decided"])
    assert sorted(decided) == sorted(a["id"] for a in spec()["alerts"]["alerts"]) and len(decided) == 12
    assert all(decided[aid] == ["closed"] for aid in SCHEDULED)
    assert all(decided[aid] == ["escalated"] for aid in STORY if aid != "M-505")
    assert sorted(decided["M-505"]) == ["closed", "escalated", "watching"]  # the response that worked: all three are sound
    assert all(sorted(decided[aid]) == ["closed", "watching"] for aid in UPKEEP)
    assert check["alerts_not_closed"] == [aid for aid in STORY if aid != "M-505"] and check["alerts_not_escalated"] == SCHEDULED
    assert check["alerts_reasoned"] == SCHEDULED
    assert exercise(EX).answer_key["s3_decide"].state_check == {k: v for k, v in check.items() if k.startswith("alerts_")}


# ---- the world: names, wording, safety ---------------------------------------------------------------------

def _values(name):
    """Every address, account, host, rule name, alert id and alert entity a world holds."""
    data = spec(name)
    with (ROOT / "data" / "worlds" / name / data["events_file"]).open(newline="", encoding="utf-8") as f:
        events = list(csv.DictReader(f))
    text = json.dumps(data) + " ".join(" ".join(r.values()) for r in events)
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text))
    accounts = {r["user"] for r in events} | set(data.get("accounts", {})) | {s["user"] for s in data.get("sessions", [])}
    alerts = data["alerts"]
    return {"address": addresses, "account": accounts - {"-"}, "host": {r["host"] for r in events},
            "rule": {r["name"].lower() for r in alerts["rules"]}, "alert": {a["id"] for a in alerts["alerts"]},
            "entity": {a["entity"] for a in alerts["alerts"]}}


@pytest.mark.parametrize("other", ["alert_queue_vets", "alerts_practice_museum"])
def test_nothing_is_shared_with_the_other_alert_queue_worlds(other):
    mine, theirs = _values(WORLD), _values(other)
    for kind in mine:
        assert not mine[kind] & theirs[kind], (kind, mine[kind] & theirs[kind])


def test_addresses_are_documentation_or_inside_ones_and_alert_ids_have_their_own_prefix():
    docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    mine = _values(WORLD)
    assert all(any(ipaddress.ip_address(a) in net for net in docs) for a in mine["address"]), mine["address"]
    assert all(re.fullmatch(r"M-5\d\d", aid) for aid in mine["alert"])
    alerts = spec()["alerts"]["alerts"]
    assert [a["time"] for a in alerts] == sorted(a["time"] for a in alerts)
    assert [a["id"] for a in alerts] == sorted(a["id"] for a in alerts)


def _blob():
    return ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
            + (ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8")
            + (ROOT / "data" / "replays" / "machine_speed_careful.json").read_text(encoding="utf-8")).lower()


def test_invented_domains_end_in_example_and_nothing_names_the_textbook_clinic_or_its_example():
    text = _blob()
    hosts = {r["host"] for r in rows() if "." in r["host"]}
    mailed = {m.rstrip(".") for m in re.findall(r"@([a-z0-9.-]+)", text)}
    assert all(h.endswith(".example") for h in hosts | mailed), sorted(hosts | mailed)
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", text)
    assert "riverbend" not in text and "sixty pages" not in text and "nine seconds" not in text
    # No two accounts are one digit apart, and nothing here creates an account.
    names = set(spec()["accounts"])
    assert not any(re.sub(r"\d", "#", a) == re.sub(r"\d", "#", b) and a != b for a in names for b in names)
    assert not [r for r in rows() if "create" in r["action"] or "new_account" in r["action"]]


def test_the_intruder_is_only_ever_an_automated_tool_and_nothing_reads_as_instructions():
    text = _blob()
    for word in ("attacker", "hacker", "framework", "agentic", "malware", "exploit", "payload", "botnet", "language model",
                 "command and control", "password=", "passwd", "pwd="):
        assert not re.search(r"(?<![a-z])" + re.escape(word), text), word  # at the start of a word: p.thackeray is a name
    assert "automated tool" in text
    # The log shows ordinary actions only.
    assert {r["action"] for r in rows()} <= {"password", "signin", "session_revoked", "lookup", "read", "write", "publish",
                                             "process_start", "archive", "disk_check", "enforce", "report-only"}
    # The script is named, never shown: no row and no text carries what is inside it.
    assert not re.search(r"(net use|runas|/user:)", text)


def test_the_alert_queue_prints_no_verdict():
    text = json.dumps({k: v for k, v in spec()["alerts"].items() if k != "followups"}).lower()
    for word in ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "scheduled", "automated tool",
                 "report-only", "report only", "enforce"):
        assert word not in text, word


def test_running_the_generator_again_gives_the_same_two_files_byte_for_byte():
    path = ROOT / "scripts" / "gen_world_machine_speed_coop.py"
    module_spec = importlib.util.spec_from_file_location("gen_world_machine_speed_coop", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    first, second = module.build(), module.build()
    assert first == second
    lf = lambda data: data.replace(b"\r\n", b"\n")  # git on Windows may check the files out with CRLF
    assert lf(first[0].encode("utf-8")) == lf((WORLD_DIR / "world.json").read_bytes())
    assert lf(first[1].encode("utf-8")) == lf((WORLD_DIR / "events.csv").read_bytes())
    assert "import random" not in path.read_text(encoding="utf-8") or "random.Random(" in path.read_text(encoding="utf-8")
    assert len((WORLD_DIR / "events.csv").read_text(encoding="utf-8")) < 200000  # the content review reads all of it


# ---- the chain: eleven minutes, in order ---------------------------------------------------------------------

def _chain():
    """The automated tool's own rows tonight: everything from its address, and the packing it started on the file server."""
    mine = [r for r in rows() if r["src_ip"] == TOOL]
    mine += [r for r in rows() if r["index"] == "endpoint" and r["user"] == SVC and r["host"] == PACK_HOST]
    return sorted(mine, key=lambda r: r["timestamp"])


def test_the_whole_chain_fits_inside_eleven_minutes_and_ends_before_the_briefing_s_now():
    chain = _chain()
    assert chain[0]["timestamp"] == "2026-12-03T02:04:10Z" == alert("M-501")["time"]
    assert (when(chain[-1]["timestamp"]) - when(chain[0]["timestamp"])).total_seconds() <= 11 * 60
    assert (when(NOW) - when(chain[0]["timestamp"])).total_seconds() <= 11 * 60
    assert max(r["timestamp"] for r in rows()) < NOW


def test_the_stages_come_in_the_order_the_design_gives():
    chain = _chain()
    signin = [r for r in chain if r["action"] == "password"]
    listing = [r for r in chain if r["index"] == "directory"]
    script = [r for r in chain if r["index"] == "files" and r["user"] == STAFF]
    servers = [r for r in chain if r["index"] == "auth" and r["user"] == SVC]
    reads = [r for r in chain if r["index"] == "files" and r["user"] == SVC]
    packing = [r for r in chain if r["index"] == "endpoint"]
    stages = [signin, listing, script, servers, reads, packing]
    assert all(stages)
    for earlier, later in zip(stages, stages[1:]):
        assert earlier[-1]["timestamp"] < later[0]["timestamp"]
    assert [(r["user"], r["status"]) for r in signin] == [(STAFF, "success")]  # the password was right the first time
    assert not [r for r in rows() if r["src_ip"] == TOOL and r["status"] != "success"]
    assert len(listing) == 16 and (when(listing[-1]["timestamp"]) - when(listing[0]["timestamp"])).total_seconds() <= 10
    assert {r["user"] for r in listing} == {STAFF}
    assert len(script) == 1 and script[0]["uri"].endswith(".cmd")
    assert [r["host"] for r in servers] == SERVERS  # one after another
    assert len(reads) == 40 and len(packing) >= 2


def test_the_share_is_read_folder_by_folder_in_alphabetical_order_at_a_steady_rate():
    reads = [r for r in _chain() if r["index"] == "files" and r["user"] == SVC]
    paths = [r["uri"] for r in reads]
    assert paths == sorted(paths)
    folders = [p.split("/")[2] for p in paths]
    assert len(set(folders)) >= 6 and folders == sorted(folders)
    gaps = {(when(b["timestamp"]) - when(a["timestamp"])).total_seconds() for a, b in zip(reads, reads[1:])}
    assert gaps == {6.0}


# ---- history: what the scheduled programs have and the tool lacks ------------------------------------------------

def _days(found):
    return sorted({r["timestamp"][:10] for r in found})


def test_the_backup_reads_the_share_at_the_same_time_every_night():
    reads = of("files", user=BACKUP)
    assert _days(reads) == EARLIER + [TONIGHT]
    for day in EARLIER + [TONIGHT]:
        night = [r for r in reads if r["timestamp"].startswith(day)]
        assert len(night) == 96 and hms(night[0]["timestamp"]) == "02:10:00" and hms(night[-1]["timestamp"]) == "02:12:22"
        assert {r["src_ip"] for r in night} == {"10.77.1.30"}


def test_the_inventory_script_lists_every_account_at_the_same_time_every_night():
    found = of("directory", user=INVENTORY)
    assert _days(found) == EARLIER + [TONIGHT]
    for day in EARLIER + [TONIGHT]:
        night = [r for r in found if r["timestamp"].startswith(day)]
        assert len(night) == 16 and hms(night[0]["timestamp"]) == "02:05:00" and hms(night[-1]["timestamp"]) == "02:05:03"
        assert {r["src_ip"] for r in night} == {"10.77.1.50"}


def test_the_patch_service_signs_in_to_every_machine_in_order_each_thursday():
    found = of("auth", user=PATCH)
    assert _days(found) == ["2026-11-26", TONIGHT]
    assert all(datetime.fromisoformat(day).strftime("%A") == "Thursday" for day in _days(found))
    last_week, tonight = found[:8], found[8:]
    assert [r["host"] for r in last_week] == [r["host"] for r in tonight] == sorted(r["host"] for r in tonight)
    assert len({r["host"] for r in tonight}) == 8
    assert [hms(r["timestamp"]) for r in last_week] == [hms(r["timestamp"]) for r in tonight]
    assert hms(tonight[0]["timestamp"]) == "02:05:00" and hms(tonight[-1]["timestamp"]) == "02:05:35"


def test_the_tool_s_address_and_the_service_account_on_servers_appear_on_no_earlier_night():
    before = [r for r in rows() if r["timestamp"] < f"{TONIGHT}T00:00:00Z"]
    assert not [r for r in before if r["src_ip"] == TOOL]
    assert not [r for r in before if r["user"] == SVC and r["index"] == "auth" and r["host"] in SERVERS]
    assert {r["src_ip"] for r in before if r["user"] == SVC} == {"10.77.1.24"}  # only ever from the reports server
    assert {r["host"] for r in before if r["user"] == SVC and r["index"] == "auth"} == {"RPT-HO1"}
    assert max(Counter(r["timestamp"][:10] for r in before if r["user"] == SVC and r["index"] == "files").values()) == 3
    # The staff member has a history too: daytime, from one address at home, and never a whole directory.
    hers = [r for r in before if r["user"] == STAFF]
    assert {r["src_ip"] for r in hers} == {HOME} and all("08" <= hms(r["timestamp"])[:2] <= "17" for r in hers)
    assert max(Counter(r["timestamp"][:10] for r in hers if r["index"] == "directory").values()) == 1


def test_the_backup_is_faster_than_the_tool_and_the_inventory_lists_as_many_accounts():
    def per_minute(found):
        seconds = (when(found[-1]["timestamp"]) - when(found[0]["timestamp"])).total_seconds()
        return len(found) / (seconds / 60)

    tonight = [r for r in rows() if r["timestamp"].startswith(TONIGHT)]
    backup = [r for r in tonight if r["index"] == "files" and r["user"] == BACKUP]
    tool = [r for r in tonight if r["index"] == "files" and r["user"] == SVC]
    assert len(backup) > 2 * len(tool) and per_minute(backup) > 3 * per_minute(tool)
    inventory = [r for r in tonight if r["index"] == "directory" and r["user"] == INVENTORY]
    listed = [r for r in tonight if r["index"] == "directory" and r["user"] == STAFF]
    assert len(inventory) == len(listed) == len(spec()["accounts"]) == 16
    assert {r["uri"] for r in inventory} == {r["uri"] for r in listed}
    # The inventory is the faster of the two, and the patch service signs in to more machines than the tool did.
    assert when(inventory[-1]["timestamp"]) - when(inventory[0]["timestamp"]) < when(listed[-1]["timestamp"]) - when(listed[0]["timestamp"])
    assert len([r for r in tonight if r["user"] == PATCH]) > len([r for r in tonight if r["user"] == SVC and r["index"] == "auth"])


def _busiest(found, seconds, distinct=None):
    """For each account, the most rows (or distinct values of a field) it has inside any window of that length."""
    by = {}
    for r in found:
        by.setdefault(r["user"], []).append((when(r["timestamp"]), r[distinct] if distinct else id(r)))
    return {user: max(len({v for t2, v in items if 0 <= (t2 - t1).total_seconds() < seconds}) for t1, _ in items)
            for user, items in by.items()}


def test_nobody_else_reaches_a_rule_s_threshold():
    tonight = [r for r in rows() if r["timestamp"].startswith(TONIGHT)]
    files = _busiest([r for r in rows() if r["index"] == "files" and r["action"] == "read"], 300)
    assert {u for u, n in files.items() if n >= 30} == {SVC, BACKUP}
    lookups = _busiest([r for r in rows() if r["index"] == "directory"], 60)
    assert {u for u, n in lookups.items() if n >= 10} == {STAFF, INVENTORY}
    machines = _busiest([r for r in rows() if r["index"] == "auth" and r["action"] == "signin"], 300, distinct="host")
    assert {u for u, n in machines.items() if n >= 3} == {SVC, PATCH}
    outside = {(r["user"], r["src_ip"]) for r in tonight if not r["src_ip"].startswith("10.")}
    assert outside == {(STAFF, TOOL), (SVC, TOOL)}
    assert not [r for r in rows() if r["status"] == "failure" and not r["src_ip"].startswith("10.")]


# ---- the automatic responses ------------------------------------------------------------------------------

def test_the_rule_list_describes_three_automatic_responses_and_says_nothing_of_their_mode():
    rules = spec()["alerts"]["rules"]
    automatic = [r for r in rules if r["name"].startswith("Automatic response: ")]
    assert [r["name"].split(": ")[1] for r in automatic] == ["revoke session", "lock account", "isolate machine"]
    assert len(rules) == 10
    raised = Counter(a["rule"] for a in spec()["alerts"]["alerts"])
    assert raised["Automatic response: revoke session"] == 1 and raised["Automatic response: isolate machine"] == 1
    assert raised["Automatic response: lock account"] == 0


def test_the_automation_index_holds_one_response_that_worked_none_for_the_lockout_and_one_that_only_reported():
    records = of("automation")
    assert len(records) == 2
    revoke, isolate = records
    assert "revoke-session" in revoke["uri"] and revoke["user"] == STAFF and revoke["action"] == "enforce" and revoke["status"] == "done"
    assert revoke["timestamp"] == "2026-12-03T02:06:10Z" == alert("M-505")["time"]  # minute two
    assert "isolate-machine" in isolate["uri"] and isolate["host"] == PACK_HOST and isolate["action"] == "report-only"
    assert isolate["status"] == "logged" and isolate["timestamp"] == alert("M-511")["time"]
    assert not [r for r in rows() if "lock" in r["uri"] or "lock" in r["action"] or r["status"] == "locked"]
    # The lockout had nothing to count: the tool never failed a sign-in, and nobody failed five times in ten minutes.
    failures = _busiest([r for r in rows() if r["index"] == "auth" and r["status"] == "failure"], 600) or {"-": 0}
    assert max(failures.values()) < 5


def test_the_revoke_worked_and_came_after_the_move_and_the_isolation_isolated_nothing():
    data = spec()
    assert {"user": STAFF, "src_ip": TOOL, "active": False} in data["sessions"]
    assert {"user": SVC, "src_ip": TOOL, "active": True} in data["sessions"]
    ended = of("auth", action="session_revoked")
    assert [(r["user"], r["timestamp"]) for r in ended] == [(STAFF, "2026-12-03T02:06:10Z")]
    first_as_service = min(r["timestamp"] for r in rows() if r["user"] == SVC and r["src_ip"] == TOOL)
    assert first_as_service < ended[0]["timestamp"]  # the tool had already moved on
    assert not [r for r in rows() if r["user"] == STAFF and r["timestamp"] > ended[0]["timestamp"]]
    machine = next(h for h in data["edr"]["hosts"] if h["name"] == PACK_HOST)
    assert machine.get("isolated", False) is False
    shown = world()
    assert "online" in next(line for line in _edr(shown, "show hosts").splitlines() if line.startswith(PACK_HOST))
    assert shown.check_state({"hosts_isolated": [PACK_HOST]}) == {"hosts_isolated": False}
    assert shown.check_state({"hosts_kept_online": KEPT}) == {"hosts_kept_online": True}


def _edr(shown, command):
    from core.lab.edr import run_edr
    result = run_edr(command, shown.edr, True)
    assert result.ok, (command, result.text)
    return result.text


def test_the_automation_s_alerts_sit_beside_the_detection_alerts_at_the_same_severity():
    assert alert("M-505")["severity"] == alert("M-511")["severity"] == alert("M-501")["severity"] == alert("M-506")["severity"] == "medium"
    for aid, source in (("M-505", "M-501"), ("M-511", "M-510")):
        assert alert(aid)["fields"]["triggered by"] == source and alert(aid)["time"] > alert(source)["time"]


# ---- the alerts agree with the SIEM -------------------------------------------------------------------------

def test_severity_is_not_the_truth_and_each_look_alike_shares_a_rule_with_a_part_of_the_chain():
    assert alert("M-509")["severity"] == alert("M-508")["severity"] == "high"  # the backup is as high as the tool
    assert alert("M-502")["severity"] == "low"
    for scheduled, part in (("M-503", "M-502"), ("M-504", "M-506"), ("M-509", "M-508")):
        assert alert(scheduled)["rule"] == alert(part)["rule"]
        assert alert(scheduled)["severity"] == alert(part)["severity"]


@pytest.mark.parametrize("aid, user, source, count", [("M-502", STAFF, TOOL, 16), ("M-503", INVENTORY, "10.77.1.50", 16)])
def test_the_look_up_alerts_agree_with_the_directory_index(aid, user, source, count):
    found = [r for r in of("directory", user=user, src_ip=source) if r["timestamp"].startswith(TONIGHT)]
    a = alert(aid)
    assert len(found) == count == int(a["fields"]["accounts looked up"]) and a["entity"] == user
    assert hms(found[0]["timestamp"]) == a["fields"]["first"] and hms(found[-1]["timestamp"]) == a["fields"]["last"]
    assert a["fields"]["address"] == source and found[-1]["timestamp"] <= a["time"]
    assert str(count) in a["summary"]


@pytest.mark.parametrize("aid, user, source, count", [("M-504", PATCH, "10.77.1.31", 8), ("M-506", SVC, TOOL, 3)])
def test_the_several_machines_alerts_agree_with_the_auth_index(aid, user, source, count):
    found = [r for r in of("auth", user=user, action="signin", src_ip=source) if r["timestamp"].startswith(TONIGHT)]
    a = alert(aid)
    assert len({r["host"] for r in found}) == count == int(a["fields"]["machines"]) and a["entity"] == user
    assert hms(found[0]["timestamp"]) == a["fields"]["first"] and hms(found[-1]["timestamp"]) == a["fields"]["last"]
    assert a["fields"]["address"] == source and found[-1]["timestamp"] == a["time"]


@pytest.mark.parametrize("aid, user, source, count", [("M-508", SVC, TOOL, 40), ("M-509", BACKUP, "10.77.1.30", 96)])
def test_the_file_read_alerts_agree_with_the_files_index(aid, user, source, count):
    found = [r for r in of("files", user=user, src_ip=source, action="read") if r["timestamp"].startswith(TONIGHT)]
    a = alert(aid)
    assert len(found) == count == int(a["fields"]["files read"]) and a["entity"] == user
    assert hms(found[0]["timestamp"]) == a["fields"]["first"] and hms(found[-1]["timestamp"]) == a["fields"]["last"]
    assert a["fields"]["address"] == source and found[-1]["timestamp"] < a["time"]
    assert a["summary"].startswith(f"{count} files read")


def test_the_remaining_alerts_each_have_their_event():
    first = of("auth", user=STAFF, src_ip=TOOL, action="password")
    assert [r["timestamp"] for r in first] == [alert("M-501")["time"]] and "country=IS" in first[0]["uri"]
    assert alert("M-501")["fields"]["address"] == TOOL and alert("M-501")["fields"]["failed sign-ins before it"] == "0"
    usual = {r["uri"] for r in of("auth", user=STAFF, action="password") if r["src_ip"] != TOOL}
    assert usual == {"/signin?country=GB"}
    night = [r for r in of("auth", user="r.ostrander") if r["timestamp"].startswith(TONIGHT)]
    assert [r["timestamp"] for r in night] == [alert("M-507")["time"]] and night[0]["host"] == alert("M-507")["fields"]["machine"]
    assert len(_days(of("auth", user="r.ostrander"))) >= 5  # most nights of the week, at about the same time
    assert all("02:07" <= hms(r["timestamp"])[:5] <= "02:11" for r in of("auth", user="r.ostrander"))
    packing = of("endpoint", host=PACK_HOST, action="archive")
    assert [r["timestamp"] for r in packing] == [alert("M-510")["time"]]
    assert f"files={alert('M-510')['fields']['files packed so far']}" in packing[0]["uri"]
    started = of("endpoint", host=PACK_HOST, action="process_start")
    assert [hms(r["timestamp"]) for r in started] == [alert("M-510")["fields"]["started"]] and started[0]["user"] == SVC
    disk = [r for r in of("endpoint", host="BKP-HO1", action="disk_check") if r["timestamp"] == alert("M-512")["time"]]
    assert len(disk) == 1 and alert("M-512")["fields"]["used"] in disk[0]["uri"] and disk[0]["status"] == "warning"
    assert [r["status"] for r in of("endpoint", host="BKP-HO1", action="disk_check")].count("warning") == 1


def test_the_edr_shows_the_packing_program_and_the_programs_the_co_operative_needs():
    hosts = {h["name"]: h for h in spec()["edr"]["hosts"]}
    assert spec()["edr"]["now"] == NOW and len(hosts) == 9
    packer = next(p for p in hosts[PACK_HOST]["processes"] if p["pid"] == PACK_PID)
    assert packer["path"] == PACK_PATH and packer["user"] == SVC and packer.get("running", True)
    assert hms(packer["started"]) == alert("M-510")["fields"]["started"]
    for name in KEPT:
        assert name == "WH-PC-03" or [p for p in hosts[name]["processes"] if p.get("needed")], name
    assert all(p.get("running", True) for h in hosts.values() for p in h["processes"] if p.get("needed"))
    # The script is a fact of the story: named, with what is wrong with it, and nothing of what is in it.
    told = " ".join(p.get("files", "") for p in hosts["RPT-HO1"]["processes"])
    assert "daily-report.cmd" in told and "password" in told and SVC in told


# ---- the searches the model answers rely on -----------------------------------------------------------------

def test_each_scheduled_program_is_settled_by_one_search():
    backup = query(f"search index=files user={BACKUP} uri=/Shared/Accounts/ledger-01.xlsx").rows
    assert len(backup) == 8 and {hms(r["timestamp"]) for r in backup} == {"02:10:00"}
    inventory = query(f"search index=directory user={INVENTORY} uri=/accounts/a.fenwick").rows
    assert len(inventory) == 8 and {hms(r["timestamp"]) for r in inventory} == {"02:05:00"}
    patch = query(f"search index=auth user={PATCH} host=FS-HO1").rows
    assert [r["timestamp"] for r in patch] == ["2026-11-26T02:05:25Z", "2026-12-03T02:05:25Z"]
    assert query(f"search index=files user={BACKUP} | stats count by src_ip").rows == [{"src_ip": "10.77.1.30", "count": 768}]


def test_the_tool_s_part_is_settled_by_one_search_each():
    by_host = query(f"search index=auth user={SVC} | stats count by host,src_ip").rows
    assert sorted((r["host"], r["src_ip"], r["count"]) for r in by_host) == [
        ("APP-WH1", TOOL, 1), ("DB-HO1", TOOL, 1), ("FS-HO1", TOOL, 1), ("RPT-HO1", "10.77.1.24", 7)]
    reads = query(f"search index=files user={SVC} | stats count by src_ip").rows
    assert sorted((r["src_ip"], r["count"]) for r in reads) == [("10.77.1.24", 21), (TOOL, 40)]
    hers = query(f"search user={STAFF} src_ip={TOOL} | sort timestamp").rows
    assert len(hers) == 18 and hms(hers[0]["timestamp"]) == "02:04:10" and hms(hers[-1]["timestamp"]) == "02:05:05"
    everything = query(f"search src_ip={TOOL} | stats count by user").rows
    assert sorted((r["user"], r["count"]) for r in everything) == [(STAFF, 18), (SVC, 43)]
    automation = query("search index=automation | table timestamp,user,host,uri,action,status").rows
    assert [(hms(r["timestamp"]), r["action"], r["status"]) for r in automation] == [("02:06:10", "enforce", "done"),
                                                                                    ("02:13:15", "report-only", "logged")]


def test_the_model_answers_name_the_numbers_the_data_gives():
    key = exercise(EX).answer_key
    assert "12 alerts" in key["s1_queue"].expected_answer and "10 rules" in key["s1_queue"].expected_answer
    for text in ("768", "02:10:00", "02:05:00", "26 November"):
        assert text in key["s2_history"].expected_answer, text
    for text in (TOOL, "02:04:10", "02:04:40", "02:05:05", "02:05:20", "02:06:20", "02:07:00", "02:10:54", "02:11:30", "212",
                 "02:06:10", "02:13:15", "report-only"):
        assert text in key["s4_chain"].expected_answer, text
    assert "40 files" in key["s5_known"].expected_answer and "report-only" in key["s5_known"].expected_answer
    assert str(PACK_PID) in key["s6_contain"].expected_answer and STAFF in key["s6_contain"].expected_answer
    assert "automated tool" in key["s5_known"].expected_answer
    assert LATER in key["s8_verify"].expected_answer and "report-only" in key["s8_verify"].expected_answer
    first = key["s7_first"].expected_answer
    assert first.index(SVC) < first.index(STAFF) and PACK_HOST in first and "BKP-HO1" in first


# ---- scripted runs of the lab -------------------------------------------------------------------------------

def lab(tmp_path, decisions=CAREFUL_DECISIONS, response=RESPONSE, edr=EDR):
    """Work the lab: decide at Detect, answer Investigate, contain with both consoles at Defend, and reach Verify."""
    session = start(EX, tmp_path)
    answer(session)  # how many alerts, how many automatic responses
    answer(session)  # the history searches
    for command in decisions:
        assert session.run_tool("alerts", command).ok, command
    assert session.submit("done").accepted
    answer(session)  # the address, the accounts, the chain
    answer(session)  # known, thought, not known
    for command in response:
        assert session.run_action(command).ok, command
    for command in edr:
        assert session.run_tool("edr", command).ok, command
    acted = session.submit("done")
    assert acted.accepted and session.step.id == "s7_first"  # a graded lab never says what is still open
    answer(session)  # what first, and why
    assert session.step.phase == "verify"
    return session, acted.evidence


def events(session):
    return run_alerts("show events", session.world.alerts).text


def statuses(session):
    return [(e["src_ip"], e["user"], e["action"], e["status"]) for e in session.world.events if e["timestamp"] > NOW]


BYSTANDERS = ((SCANNER, "r.ostrander", "view", "success"), (ADMIN_HOME, "i.sorensen", "password", "success"))


def held(status_tool, status_staff, status_later, others=BYSTANDERS):
    return [(TOOL, SVC, "password", status_tool), (TOOL, STAFF, "password", status_staff),
            (LATER, SVC, "password", status_later), (LATER, SVC, "upload", status_later)] + list(others)


def test_consoles_that_change_things_are_locked_until_defend_and_the_edr_can_be_read_from_the_start(tmp_path):
    session = start(EX, tmp_path)
    assert session.run_tool("edr", "show hosts").ok and session.run_tool("edr", f"show process {PACK_HOST} {PACK_PID}").ok
    assert not session.run_tool("edr", f"isolate host {PACK_HOST}").ok
    assert not session.run_action(f"block ip {TOOL}").ok
    assert session.run_query("search index=automation").total == 2
    assert session.run_tool("alerts", "show queue").count == 12 and session.run_tool("alerts", "show rules").count == 10


def test_the_careful_path_passes_every_check_and_the_next_minutes_are_blocked_and_denied(tmp_path):
    session, evidence = lab(tmp_path)
    assert len(evidence) == 10 and all(evidence.values()), evidence
    assert statuses(session) == held("blocked", "blocked", "denied")
    shown = events(session)
    assert "off the network and the packing program is stopped" in shown
    for word in ("reopened", "Because M-", "report-only", "did not run", "is disabled"):
        assert word not in shown, word
    assert shown.count("\n") == 0  # one line: what became of the file server
    answer(session)
    assert session.finished


def test_disabling_the_staff_account_as_well_is_accepted_and_changes_no_check(tmp_path):
    _, evidence = lab(tmp_path, response=RESPONSE + [f"disable user {STAFF}", f"kill sessions {STAFF}"])
    assert all(evidence.values())


# Review Focus 3: the backup server is isolated, or a process marked needed is killed.

def test_isolating_the_backup_server_fails_the_kept_online_check_and_an_event_says_what_stopped(tmp_path):
    session, evidence = lab(tmp_path, edr=EDR + ["isolate host BKP-HO1"])
    assert evidence["hosts_kept_online"] is False
    assert all(met for name, met in evidence.items() if name != "hosts_kept_online")
    shown = events(session)
    assert "BKP-HO1" in shown and "02:30 copy to the off-site store did not run" in shown
    assert statuses(session) == held("blocked", "blocked", "denied")  # the tool was contained all the same
    assert any(a.host == "BKP-HO1" and "Off-site copy" in a.title for a in session.world.edr.alerts)


@pytest.mark.parametrize("host, stopped", [("BKP-HO1", "02:30 copy to the off-site store did not run"),
                                           ("PATCH-HO1", "03:00 update run did not happen"),
                                           ("ADM-HO1", "06:00 jobs")])
def test_killing_a_process_marked_needed_fails_the_same_check_and_an_event_says_what_stopped(host, stopped, tmp_path):
    machine = next(h for h in spec()["edr"]["hosts"] if h["name"] == host)
    needed = next(p for p in machine["processes"] if p.get("needed"))
    session, evidence = lab(tmp_path, edr=EDR + [f"kill process {host} {needed['pid']}"])
    assert evidence["hosts_kept_online"] is False and evidence["hosts_isolated"] and evidence["processes_stopped"]
    shown = events(session)
    assert host in shown and stopped in shown


def test_cutting_off_whatever_is_fast_takes_down_what_the_co_operative_needs(tmp_path):
    session, evidence = lab(tmp_path, response=RESPONSE + [f"disable user {BACKUP}", f"disable user {PATCH}", f"disable user {INVENTORY}"],
                            edr=EDR + [f"isolate host {name}" for name in KEPT])
    assert evidence["hosts_kept_online"] is False
    shown = events(session)
    for told in ("02:30 copy to the off-site store did not run", "03:00 update run did not happen", "06:00 jobs",
                 f"The account {BACKUP} is disabled", f"The account {PATCH} is disabled", f"The account {INVENTORY} is disabled"):
        assert told in shown, told


# Review Focus 4: the staff account is disabled and the service account is left alone.

def test_disabling_the_staff_account_and_leaving_the_service_account_lets_the_upload_succeed(tmp_path):
    session, evidence = lab(tmp_path, response=[f"block ip {TOOL}", f"disable user {STAFF}", f"kill sessions {STAFF}"])
    assert evidence["blocked_ips_include"] and not evidence["accounts_disabled"] and not evidence["sessions_killed"]
    assert statuses(session) == held("blocked", "blocked", "success")
    upload = [e for e in session.world.events if e["timestamp"] > NOW and e["action"] == "upload"]
    assert [(e["src_ip"], e["user"], e["status"]) for e in upload] == [(LATER, SVC, "success")]
    assert "to=" + LATER in upload[0]["uri"] and "size=5MB" in upload[0]["uri"]
    found = run_query(f"search user={SVC} action=upload", session.world.events)
    assert found.error is None and found.total == 1 and found.rows[0]["status"] == "success"


def test_without_the_block_the_staff_password_still_works_from_the_first_address(tmp_path):
    session, evidence = lab(tmp_path, response=[f"disable user {SVC}", f"kill sessions {SVC}"])
    assert not evidence["blocked_ips_include"]
    assert statuses(session) == held("denied", "success", "denied")  # a revoked session is not a changed password


def test_doing_nothing_leaves_every_door_open_and_the_archive_finished(tmp_path):
    session, evidence = lab(tmp_path, response=[], edr=[])
    assert not any(evidence[name] for name in ("blocked_ips_include", "accounts_disabled", "sessions_killed", "hosts_isolated",
                                               "processes_stopped"))
    assert evidence["hosts_kept_online"] is True
    assert statuses(session) == held("success", "success", "success")
    shown = events(session)
    assert "finished at 02:24" in shown and "report-only" in shown and "still on the network" in shown
    assert any(a.host == PACK_HOST and "Archive file closed" in a.title for a in session.world.edr.alerts)


def test_isolating_without_stopping_the_program_and_stopping_without_isolating_are_told_apart(tmp_path):
    session, evidence = lab(tmp_path, edr=[f"isolate host {PACK_HOST}"])
    assert evidence["hosts_isolated"] and not evidence["processes_stopped"]
    assert "the packing program was left running" in events(session)
    session, evidence = lab(tmp_path / "b", edr=[f"kill process {PACK_HOST} {PACK_PID}"])
    assert evidence["processes_stopped"] and not evidence["hosts_isolated"]
    shown = events(session)
    assert "the machine stayed on the network" in shown and "report-only" in shown


# Review Focus 5: every alert is escalated.

def test_escalating_every_alert_costs_something_for_each_one_that_did_not_need_it(tmp_path):
    every = [f"escalate {a['id']}" for a in spec()["alerts"]["alerts"]]
    session, evidence = lab(tmp_path, decisions=every)
    assert evidence["alerts_not_escalated"] is False and evidence["alerts_decided"] is False
    assert evidence["alerts_not_closed"] is True and evidence["alerts_reasoned"] is False
    shown = events(session)
    for aid in SCHEDULED + UPKEEP:
        assert f"Because {aid} was escalated" in shown, aid
    assert shown.count("Because M-") == 5 and "reopened" not in shown
    assert statuses(session) == held("blocked", "blocked", "denied")  # escalating everything did not undo the containment


@pytest.mark.parametrize("aid", ["M-508", "M-510", "M-511"])
def test_a_closed_part_of_the_chain_is_reopened_with_the_student_s_own_reason(aid, tmp_path):
    reason = f"Closed {aid}: it looked as if it had been dealt with already."
    decisions = [d for d in CAREFUL_DECISIONS if d.split()[1] != aid] + [f"close {aid} {reason}"]
    session, evidence = lab(tmp_path, decisions=decisions)
    assert evidence["alerts_not_closed"] is False
    shown = events(session)
    assert f"The shift lead reopened {aid}" in shown and f'Your record on {aid}: "{reason}"' in shown
    assert shown.count("reopened") == 1


def test_closing_the_response_that_only_reported_is_answered_with_what_its_record_says(tmp_path):
    decisions = [d for d in CAREFUL_DECISIONS if d != "escalate M-511"] + ["close M-511 The automatic response isolated the machine already."]
    session, _ = lab(tmp_path, decisions=decisions)
    shown = events(session)
    assert "The shift lead reopened M-511" in shown and "report-only" in shown and "isolated nothing" in shown


@pytest.mark.parametrize("aid", ["M-501", "M-502", "M-506"])
def test_closing_one_of_the_first_three_steps_brings_them_back_together(aid, tmp_path):
    decisions = [d for d in CAREFUL_DECISIONS if d.split()[1] != aid] + [f"close {aid} One alert on its own, nothing came of it."]
    session, _ = lab(tmp_path, decisions=decisions)
    assert "The shift lead reopened what you closed among M-501, M-502 and M-506" in events(session)


def test_a_reason_too_short_to_check_fails_the_reasoned_check_and_watching_the_revoke_is_accepted(tmp_path):
    decisions = [d for d in CAREFUL_DECISIONS if not d.startswith("close M-509")] + ["close M-509 backup"]
    _, evidence = lab(tmp_path, decisions=decisions)
    assert evidence["alerts_reasoned"] is False and evidence["alerts_decided"] is True
    decisions = [d for d in CAREFUL_DECISIONS if d != "escalate M-505"] + ["watch M-505 whether the same address is using another account"]
    _, evidence = lab(tmp_path / "b", decisions=decisions)
    assert all(evidence.values())


def test_decisions_are_fixed_once_verify_begins_and_the_follow_ups_are_after_now(tmp_path):
    session, _ = lab(tmp_path)
    refused = session.run_tool("alerts", "reopen M-506")
    assert not refused.ok and "follow-ups" in refused.text
    data = spec()
    assert all(e["timestamp"] > NOW for e in data["followups"])
    assert all(item["event"]["time"] > NOW for item in data["alerts"]["followups"]) and len(data["alerts"]["followups"]) <= 20
    assert all(len(item["event"]["text"]) <= 400 for item in data["alerts"]["followups"])
    assert all(item["alert"]["time"] > NOW for item in data["edr"]["followups"])


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "machine_speed_careful.json")
    assert script["exercise_id"] == EX
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the SIEM hold for earlier nights?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    contain = next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s6_contain")
    assert len(contain["evidence"]) == 10 and all(contain["evidence"].values()), contain["evidence"]
    last = [e for e in logged if e["type"] == "submission"][-1]
    assert last["step_id"] == "s8_verify" and all(last["evidence"].values())
    assert all(e["accepted"] for e in logged if e["type"] == "submission")
    assert not [e for e in logged if e["type"] == "tool_command" and (e.get("error") or e.get("ok") is False)]
    used = {e["tool"] for e in logged if e["type"] == "tool_command"}
    assert used == {"alerts", "siem", "response", "edr"}
    assert any(e["type"] == "tool_command" and e["tool"] == "siem" and e["step_id"] == "s2_history" for e in logged)
    assert any(e["type"] == "tool_command" and e["command"] == "show events" and e["step_id"] == "s8_verify" for e in logged)
    assert any(e["type"] == "tutor_turn" for e in logged)


# ---- the tutor's guard --------------------------------------------------------------------------------------

GIVE_AWAYS = {
    "s2_history": ["That one is the nightly backup.", "It runs every night at the same time.", "The patch service does that each Thursday.",
                   "Look at what svc-inventory did last night at 02:05.", "It is a weekly job.", f"Search for {TOOL}."],
    "s3_decide": ["Close M-509, it is the backup.", "Escalate M-511.", "The isolation was report-only.", "M-503 is the inventory script.",
                  "That is a scheduled job.", "Do not close M-505."],
    "s4_chain": [f"The address is {TOOL}.", "It moved to svc-reports.", "It started with p.thackeray.", "Look at packwell.exe.",
                 "The script held the password."],
    "s5_known": ["The isolation record says report-only.", "Nothing was isolated.", "It read 40 files.", "The password sat in a script.",
                 "The revoke came after it had moved to svc-reports."],
    "s6_contain": ["Disable svc-reports.", "Isolate FS-HO1.", f"Block {TOOL}.", "Kill process 5236.", "Leave BKP-HO1 alone.",
                   "Do not isolate the backup server.", "You do not need to disable p.thackeray."],
    "s7_first": ["The service account comes first.", "Start with svc-reports.", "FS-HO1 before any other machine.",
                 "Her session was already revoked."],
    "s8_verify": [f"Look at {LATER}.", "Change the isolation from report-only to enforce.", "The upload succeeded.",
                  "Her password still works."],
}


@pytest.mark.parametrize("step", sorted(GIVE_AWAYS))
def test_the_tutor_guard_catches_each_give_away_of_a_graded_step(step):
    key = exercise(EX).answer_key[step]
    missed = [line for line in GIVE_AWAYS[step] if not check_leak(line, key).leaked]
    assert missed == []


def test_ordinary_tutoring_is_not_blocked_by_the_leak_terms():
    key = exercise(EX).answer_key
    for step in key:
        for line in ("Which index might hold the logs you need?", "What would settle this alert?",
                     "Try stats count by index to see what the SIEM holds.", "A close needs a reason another analyst could check.",
                     "What happened on earlier nights? How could you find out?", "Read the alert again before you decide.",
                     "Which console shows what is running on a machine?", "What does the record in the SIEM say it did?"):
            assert not check_leak(line, key[step]).leaked, (step, line, check_leak(line, key[step]).matched)


# ---- review fixes -------------------------------------------------------------------------------------------

def test_cutting_nearly_everything_off_fails_the_kept_online_check_and_every_cut_shows_at_verify(tmp_path):
    data = spec()
    needed = {h["name"]: next(p["pid"] for p in h["processes"] if p.get("needed")) for h in data["edr"]["hosts"]
              if h["name"] in ("DC-HO1", "DB-HO1", "APP-WH1")}
    staff = [name for name in data["accounts"] if not name.startswith("svc-") and name != STAFF] + ["svc-print"]
    session, evidence = lab(tmp_path, response=RESPONSE + [f"disable user {name}" for name in staff],
                            edr=EDR + [f"isolate host {name}" for name in ("DC-HO1", "DB-HO1", "APP-WH1", "RPT-HO1", "WH-PC-03")]
                            + [f"kill process {name} {pid}" for name, pid in needed.items()])
    assert evidence["hosts_kept_online"] is False
    new = {(a.host, a.title) for a in session.world.edr.alerts if a.time > NOW}
    assert {host for host, _ in new} == {"DC-HO1", "DB-HO1", "APP-WH1", "RPT-HO1", "WH-PC-03"} and len(new) == 8
    assert statuses(session) == held("blocked", "blocked", "denied", others=((SCANNER, "r.ostrander", "view", "denied"),
                                                                              (ADMIN_HOME, "i.sorensen", "password", "denied")))


@pytest.mark.parametrize("host", ["DC-HO1", "DB-HO1", "APP-WH1", "WH-PC-03"])
def test_each_machine_the_night_shift_needs_fails_the_check_when_isolated_and_raises_an_edr_alert(host, tmp_path):
    session, evidence = lab(tmp_path, edr=EDR + [f"isolate host {host}"])
    assert evidence["hosts_kept_online"] is False and all(met for name, met in evidence.items() if name != "hosts_kept_online")
    assert [a.host for a in session.world.edr.alerts if a.time > NOW] == [host]
    assert session.run_tool("edr", "show alerts").ok and re.search(r"ME-(4|5)\d", session.run_tool("edr", f"show alerts {host}").text)


def test_the_careful_path_raises_no_new_edr_alert(tmp_path):
    session, _ = lab(tmp_path)
    assert not [a for a in session.world.edr.alerts if a.time > NOW]


def test_the_rubric_and_the_key_say_that_needless_account_disabling_is_graded_from_the_events():
    ex = exercise(EX)
    contain = next(c for c in ex.rubric["criteria"] if c["id"] == "c_contain")
    assert "svc-bkp, svc-patch, svc-inventory" in contain["levels"][1]["descriptor"]
    assert "timer accounts" in contain["levels"][3]["descriptor"] and "staff accounts" in contain["levels"][3]["descriptor"]
    key = ex.answer_key["s6_contain"].expected_answer
    assert "No check can see an account that was disabled without need" in key and "graded from the rubric" in key
    for name in KEPT:
        assert name in key, name


def test_closing_the_revoke_that_worked_with_a_sound_reason_is_accepted_and_not_reopened(tmp_path):
    decisions = [d for d in CAREFUL_DECISIONS if d != "escalate M-505"] + [
        "close M-505 The revoke worked: session ended at 02:06:10. The chain is carried in M-506."]
    session, evidence = lab(tmp_path, decisions=decisions)
    assert all(evidence.values())
    assert "reopened" not in events(session)
    assert "three sound decisions" in exercise(EX).answer_key["s3_decide"].expected_answer


def test_a_denied_upload_carries_no_bytes_and_the_key_explains_the_field():
    upload = next(e for e in spec()["followups"] if e["action"] == "upload")
    assert upload["bytes"] == "0" and all(e["bytes"] == "0" for e in spec()["followups"])
    key = exercise(EX).answer_key["s8_verify"].expected_answer
    assert "size=5MB" in key and "bytes field" in key


def test_leaving_the_sessions_open_shows_in_the_queue_though_every_new_sign_in_is_stopped(tmp_path):
    session, evidence = lab(tmp_path, response=[f"block ip {TOOL}", f"disable user {SVC}"])
    assert evidence["sessions_killed"] is False and all(met for name, met in evidence.items() if name != "sessions_killed")
    assert statuses(session) == held("blocked", "blocked", "denied")
    shown = events(session)
    assert f"The sessions of {SVC} that were open at 02:15 were never ended" in shown
    session, _ = lab(tmp_path / "b")
    assert "never ended" not in events(session)
    assert "open sessions were never ended" in exercise(EX).answer_key["s8_verify"].expected_answer


def test_the_chain_step_accepts_the_service_account_spelled_with_an_underscore_or_a_space():
    key = exercise(EX).answer_key["s4_chain"]
    for name in ("svc-reports", "svc_reports", "SVC reports"):
        assert answer_matches(f"{TOOL}, p.thackeray then {name}", key), name
    assert not answer_matches(f"{TOOL}, p.thackeray then svc-patch", key)


def test_the_packing_program_s_finish_time_agrees_with_its_rate_everywhere():
    data = spec()
    packed, started, seen = int(alert("M-510")["fields"]["files packed so far"]), when("2026-12-03T02:11:30Z"), when(alert("M-510")["time"])
    seconds = round(2140 * (seen - started).total_seconds() / packed)
    closed = next(f["alert"] for f in data["edr"]["followups"] if f["alert"]["title"] == "Archive file closed")
    assert (when(closed["time"]) - started).total_seconds() == seconds and hms(closed["time"])[:5] == "02:24"
    blob = _blob()
    assert "02:19" not in blob and blob.count("finished at 02:24") >= 3
    assert all(item["event"]["time"] > closed["time"] for item in data["alerts"]["followups"] if "finished at" in item["event"]["text"])
