"""Generate data/worlds/machine_speed_coop/: the world behind the machine-paced intrusion lab (Chapter 15).

Writes both world.json and events.csv. Deterministic (seeded): running it twice produces the same two files,
byte for byte. The output is committed, so students and instructors all see identical events. The numbers and
times in the alerts are read from the rows this script writes, and tests/lab/test_machine_speed_content.py
checks that they agree.

The story: a garden-supply co-operative at night. One outside address signs in with a staff member's password,
lists the directory, moves to a service account, reads a file share and starts packing files, all inside
eleven minutes. Three programs on a timer (the nightly backup, the account inventory, the weekly patch
service) do things that look the same, and each has a week of history that the outside address lacks.

Run from the repo root:  python scripts/gen_world_machine_speed_coop.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import io
import json
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT_DIR = Path(__file__).resolve().parents[1] / "data" / "worlds" / "machine_speed_coop"

GATEWAY = "remote.thistledown-coop.example"
REPORTS = "reports.thistledown-coop.example"
DC, FS, DB, APP, RPT, BKP, PATCH, ADM, WHPC = ("DC-HO1", "FS-HO1", "DB-HO1", "APP-WH1", "RPT-HO1", "BKP-HO1", "PATCH-HO1",
                                               "ADM-HO1", "WH-PC-03")
IPS = {DC: "10.77.1.10", FS: "10.77.1.21", DB: "10.77.1.22", RPT: "10.77.1.24", BKP: "10.77.1.30", PATCH: "10.77.1.31",
       ADM: "10.77.1.50", APP: "10.77.2.21", WHPC: "10.77.2.63"}
RESPONDER_IP = "10.77.1.12"  # the service that runs the automatic responses
TOOL_IP = "203.0.113.118"  # the automated tool
LATER_IP = "198.51.100.93"  # where it comes back from after Verify begins
HOME_IP = "192.0.2.44"  # where p.thackeray works from on an ordinary day
OFFSITE_IP = "192.0.2.200"  # the off-site backup store
ADMIN_HOME_IP = "192.0.2.71"  # where the IT administrator signs in from when phoned at night
SCANNER_IP = "10.77.2.80"  # the night shift's handheld scanner: not a machine the EDR console covers

STAFF, SVC = "p.thackeray", "svc-reports"
BACKUP, INVENTORY, PATCHER, NIGHT = "svc-bkp", "svc-inventory", "svc-patch", "r.ostrander"
DESKS = {"a.fenwick": "10.77.3.11", "b.lachance": "10.77.3.12", "c.oyelaran": "10.77.3.13", "d.whitcombe": "10.77.3.14",
         "e.brightwater": "10.77.3.15", "f.zielinski": "10.77.3.16", "g.maddox": "10.77.3.17", "h.pennington": "10.77.3.18",
         "i.sorensen": IPS[ADM]}
ACCOUNTS = sorted(list(DESKS) + [STAFF, NIGHT, BACKUP, INVENTORY, PATCHER, "svc-print", SVC])  # 16: all the directory holds
NO_MFA = {STAFF, BACKUP, INVENTORY, PATCHER, "svc-print", SVC}

WIN = "Mozilla/5.0 (Windows NT 10.0)"
MAC = "Mozilla/5.0 (Macintosh)"
LINUX = "Mozilla/5.0 (X11; Linux x86_64)"

# The Shared drive on FS-HO1 holds 2,140 files in twelve folders. The backup's nightly list names eight files in each
# folder, and the backup reads all 96 of them every night.
FOLDERS = [("Accounts", "ledger", "xlsx"), ("Board", "minutes", "docx"), ("Contracts", "contract", "pdf"),
           ("Deliveries", "route", "xlsx"), ("Growers", "grower", "docx"), ("IT", "note", "txt"),
           ("Members", "member-list", "xlsx"), ("Payroll", "pay-run", "xlsx"), ("Sales", "orders", "csv"),
           ("Seeds", "seed-order", "xlsx"), ("Suppliers", "supplier", "pdf"), ("Warehouse", "rota", "xlsx")]
SHARE = [f"/Shared/{folder}/{stem}-{n:02d}.{ext}" for folder, stem, ext in FOLDERS for n in range(1, 9)]
SCRIPT = "/Shared/IT/Scripts/daily-report.cmd"
PACKER_PATH = "C:\\Program Files\\PackWell\\packwell.exe"
PACKER_PID = 5236
PACKED_SO_FAR = 212  # in the 75 seconds from 02:11:30 to 02:12:45
ALL_FILES = 2140
# At that rate the whole drive takes 757 seconds: the program would finish at 02:24:07.
PACK_DONE = (datetime(2026, 12, 3, 2, 11, 30) + timedelta(seconds=round(ALL_FILES * 75 / PACKED_SO_FAR))).strftime("%H:%M:%S")

FIRST_DAY = datetime(2026, 11, 26)  # a Thursday
NIGHTS = [FIRST_DAY + timedelta(days=n) for n in range(8)]  # 26 November to 3 December
TONIGHT = NIGHTS[-1]
WORKDAYS = [NIGHTS[n] for n in (0, 1, 4, 5, 6)]  # Thursday, Friday, Monday, Tuesday, Wednesday
NOW = "2026-12-03T02:15:00Z"
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def at(day: datetime, hms: str, seconds: int = 0) -> str:
    hour, minute, second = (int(part) for part in hms.split(":"))
    return (day + timedelta(hours=hour, minutes=minute, seconds=second + seconds)).strftime(STAMP)


def size(path: str) -> str:
    """A file's size: the same every time the file is read."""
    return str(18000 + sum(ord(ch) for ch in path) * 37 % 240000)


# ---- the SIEM ----------------------------------------------------------------------------------------------

def timers() -> list[tuple]:
    """The programs on a timer, on every night the SIEM holds, tonight included."""
    rows: list[tuple] = []
    for n, night in enumerate(NIGHTS):
        # 02:05:00, every night: the account inventory looks up every account, five a second.
        for i, name in enumerate(ACCOUNTS):
            rows.append((at(night, "02:05:00", i // 5), "directory", IPS[ADM], INVENTORY, DC, f"/accounts/{name}", "lookup", "success", "0", "-"))
        # 02:10:00, every night: the backup reads the 96 files on its nightly list, two files every three seconds.
        for i, path in enumerate(SHARE):
            rows.append((at(night, "02:10:00", i * 3 // 2), "files", IPS[BKP], BACKUP, FS, path, "read", "success", size(path), "-"))
        # After each backup the agent checks the drive the backup sets are kept on. It fills by a point a night.
        used = 84 + n
        rows.append((at(night, "02:13:40"), "endpoint", IPS[BKP], "-", BKP, f"/disk/E?used={used}%", "disk_check",
                     "warning" if used > 90 else "ok", "0", "-"))
        # 02:05:00, each Thursday: the patch service signs in to every other machine, in name order, five seconds apart.
        if night.strftime("%A") == "Thursday":
            for i, machine in enumerate(sorted(m for m in IPS if m != PATCH)):
                rows.append((at(night, "02:05:00", i * 5), "auth", IPS[PATCH], PATCHER, machine, "/signin", "signin", "success", "0", "-"))
        # The night shift at the warehouse: r.ostrander signs in again after the 02:00 break, except at the weekend.
        if n not in (2, 3):
            rows.append((at(night, "02:07:00", (n * 3 % 5) * 60 + n * 17 % 60), "auth", IPS[WHPC], NIGHT, WHPC, "/signin", "signin",
                         "success", "0", WIN))
    # 06:00, every morning: the reports job signs in on its own server, reads three sales files and publishes the daily report.
    for morning in NIGHTS[:-1]:
        rows.append((at(morning, "06:00:00"), "auth", IPS[RPT], SVC, RPT, "/signin", "signin", "success", "0", "-"))
        for i in range(3):
            path = f"/Shared/Sales/orders-{i + 1:02d}.csv"
            rows.append((at(morning, "06:00:05", i * 4), "files", IPS[RPT], SVC, FS, path, "read", "success", size(path), "-"))
        rows.append((at(morning, "06:01:00"), "reports", IPS[RPT], SVC, REPORTS, "/reports/daily-orders", "publish", "success", "48200", "-"))
    return rows


def chain() -> list[tuple]:
    """Tonight, from one outside address: sign in, list, move to a second account, read, pack. And what the automation did."""
    rows: list[tuple] = []
    # 02:04:10. The staff member's password is right the first time.
    rows.append((at(TONIGHT, "02:04:10"), "auth", TOOL_IP, STAFF, GATEWAY, "/signin?country=IS", "password", "success", "0", LINUX))
    # 02:04:40 to 02:04:46. Every account in the directory, in name order.
    for i, name in enumerate(ACCOUNTS):
        rows.append((at(TONIGHT, "02:04:40", i * 6 // 15), "directory", TOOL_IP, STAFF, DC, f"/accounts/{name}", "lookup", "success", "0", "-"))
    # 02:05:05. One file from the IT folder: the script the reports job runs.
    rows.append((at(TONIGHT, "02:05:05"), "files", TOOL_IP, STAFF, FS, SCRIPT, "read", "success", "412", "-"))
    # 02:05:20, 02:05:50, 02:06:20. The service account on three servers, one after another.
    for i, machine in enumerate((APP, DB, FS)):
        rows.append((at(TONIGHT, "02:05:20", i * 30), "auth", TOOL_IP, SVC, machine, "/signin", "signin", "success", "0", "-"))
    # 02:06:10. Automatic response one: the staff account's remote session is ended. It works, and it is too late.
    rows.append((at(TONIGHT, "02:06:10"), "automation", RESPONDER_IP, STAFF, GATEWAY, "/response/revoke-session?trigger=M-501",
                 "enforce", "done", "0", "responder/3.1"))
    rows.append((at(TONIGHT, "02:06:10"), "auth", RESPONDER_IP, STAFF, GATEWAY, "/session", "session_revoked", "success", "0", "responder/3.1"))
    # 02:07:00 to 02:10:54. The first five files of the first eight folders, in name order, one every six seconds.
    wanted = [f"/Shared/{folder}/{stem}-{n:02d}.{ext}" for folder, stem, ext in FOLDERS[:8] for n in range(1, 6)]
    for i, path in enumerate(wanted):
        rows.append((at(TONIGHT, "02:07:00", i * 6), "files", TOOL_IP, SVC, FS, path, "read", "success", size(path), "-"))
    # 02:11:30. A packing program is started on the file server; by 02:12:45 it has packed 212 files.
    rows.append((at(TONIGHT, "02:11:30"), "endpoint", IPS[FS], SVC, FS, "/process/packwell.exe", "process_start", "success", "0", "-"))
    rows.append((at(TONIGHT, "02:12:45"), "endpoint", IPS[FS], SVC, FS, f"/archive/shared-copy.pkz?files={PACKED_SO_FAR}", "archive",
                 "running", "0", "-"))
    # 02:13:15. Automatic response three is triggered for the file server. Its mode is report-only: nothing is isolated.
    rows.append((at(TONIGHT, "02:13:15"), "automation", RESPONDER_IP, "-", FS, "/response/isolate-machine?trigger=M-510",
                 "report-only", "logged", "0", "responder/3.1"))
    return rows


def days(rng: random.Random) -> list[tuple]:
    """Ordinary working days: staff sign in at their desks, read and save a few files, look a colleague up now and then."""
    rows: list[tuple] = []
    for k, day in enumerate(WORKDAYS):
        for user, desk in DESKS.items():
            start = day + timedelta(hours=8, seconds=rng.randrange(50 * 60))
            agent = rng.choice([WIN, WIN, MAC])
            if rng.random() < 0.15:  # an ordinary typing mistake
                rows.append((start.strftime(STAMP), "auth", desk, user, DC, "/signin", "signin", "failure", "0", agent))
                start += timedelta(seconds=rng.randrange(20, 60))
            rows.append((start.strftime(STAMP), "auth", desk, user, DC, "/signin", "signin", "success", "0", agent))
            for _ in range(rng.randrange(2, 5)):
                later = start + timedelta(seconds=rng.randrange(600, 8 * 3600))
                path = rng.choice(SHARE)
                rows.append((later.strftime(STAMP), "files", desk, user, FS, path, rng.choice(["read", "read", "read", "write"]),
                             "success", size(path), "-"))
            if rng.random() < 0.3:
                later = start + timedelta(seconds=rng.randrange(600, 8 * 3600))
                rows.append((later.strftime(STAMP), "directory", desk, user, DC, f"/accounts/{rng.choice(sorted(DESKS))}", "lookup",
                             "success", "0", "-"))
        # p.thackeray buys stock and works from home: one address, office hours, a handful of supplier files.
        rows.append((at(day, "08:50:10", k * 180), "auth", HOME_IP, STAFF, GATEWAY, "/signin?country=GB", "password", "success", "0", WIN))
        for i, hms in enumerate(("09:15:00", "10:40:00", "13:05:00", "15:30:00")):
            path = f"/Shared/{'Suppliers/supplier' if i % 2 == 0 else 'Contracts/contract'}-{(k + i) % 8 + 1:02d}.pdf"
            rows.append((at(day, hms, k * 60), "files", HOME_IP, STAFF, FS, path, "read", "success", size(path), "-"))
        if k in (0, 3):
            rows.append((at(day, "11:00:00", k * 60), "directory", HOME_IP, STAFF, DC, "/accounts/c.oyelaran", "lookup", "success", "0", "-"))
    return rows


def events() -> list[tuple]:
    rows = timers() + chain() + days(random.Random(1203))
    rows = [row for row in rows if row[0] < NOW]  # the SIEM is read at 02:15: tonight's backup has finished, the 06:00 job has not run
    rows.sort()
    return rows


# ---- what the alerts say, read from the rows ---------------------------------------------------------------

def _tonight(rows, index, user, action=None):
    day = TONIGHT.strftime("%Y-%m-%d")
    return [r for r in rows if r[0].startswith(day) and r[1] == index and r[3] == user and (action is None or r[6] == action)]


def _span(found) -> dict:
    return {"first": found[0][0][11:19], "last": found[-1][0][11:19]}


def _seconds(found) -> int:
    return int((datetime.strptime(found[-1][0], STAMP) - datetime.strptime(found[0][0], STAMP)).total_seconds())


RULES = [
    {"name": "Sign-in from an unfamiliar country", "about": "Remote sign-ins by staff from a country they have not used",
     "counts": "Successful remote sign-ins by a staff account from a country it has not signed in from in the last 90 days",
     "window": "Each sign-in on its own", "threshold": "1"},
    {"name": "Many directory look-ups", "about": "Accounts looked up in the staff directory",
     "counts": "Different accounts looked up in the directory by one account", "window": "1 minute", "threshold": "10 or more"},
    {"name": "One account on several machines", "about": "One account signing in to machine after machine",
     "counts": "Different machines that one account signs in to", "window": "5 minutes", "threshold": "3 or more"},
    {"name": "Many files read from a share", "about": "Files read from the Shared drive",
     "counts": "Files read from the Shared drive by one account", "window": "5 minutes", "threshold": "30 or more"},
    {"name": "Archive made from many files", "about": "Programs that pack many files into one file",
     "counts": "Files packed into one archive file by a program other than the backup agent", "window": "10 minutes",
     "threshold": "200 or more"},
    {"name": "Sign-in during the night", "about": "Sign-ins by staff accounts at night",
     "counts": "Sign-ins by any staff account at a desk between 22:00 and 06:00", "window": "Each sign-in on its own", "threshold": "1"},
    {"name": "Backup drive filling up", "about": "Free space on the drive that holds the backup sets",
     "counts": "Checks that find the backup drive more than 90% full", "window": "Checked after each backup", "threshold": "1"},
    {"name": "Automatic response: revoke session", "about": "Acts without a person: ends an account's remote session",
     "counts": "Alerts from the rule 'Sign-in from an unfamiliar country'", "window": "Runs 2 minutes after the alert",
     "threshold": "1"},
    {"name": "Automatic response: lock account", "about": "Acts without a person: locks an account",
     "counts": "Failed sign-ins for one account", "window": "10 minutes", "threshold": "5 or more"},
    {"name": "Automatic response: isolate machine", "about": "Acts without a person: cuts a machine off the network",
     "counts": "Alerts from the rule 'Archive made from many files'", "window": "Runs 30 seconds after the alert", "threshold": "1"},
]


def alerts(rows) -> list[dict]:
    listed, inventory = _tonight(rows, "directory", STAFF), _tonight(rows, "directory", INVENTORY)
    patched = _tonight(rows, "auth", PATCHER, "signin")
    servers = [r for r in _tonight(rows, "auth", SVC, "signin") if r[2] == TOOL_IP]
    reads = [r for r in _tonight(rows, "files", SVC, "read") if r[2] == TOOL_IP]
    backup = _tonight(rows, "files", BACKUP, "read")
    night = _tonight(rows, "auth", NIGHT)[0]
    disk = [r for r in rows if r[1] == "endpoint" and r[6] == "disk_check" and r[7] == "warning"][0]
    record = "index=automation in the SIEM"

    def minutes(found) -> int:
        return round(_seconds(found) / 60)

    return [
        {"id": "M-501", "time": at(TONIGHT, "02:04:10"), "rule": "Sign-in from an unfamiliar country", "severity": "medium",
         "entity": STAFF, "summary": f"{STAFF} signed in from Iceland",
         "fields": {"address": TOOL_IP, "country": "Iceland", "countries used in the last 90 days": "United Kingdom",
                    "result": "success", "failed sign-ins before it": "0"}},
        {"id": "M-502", "time": listed[-1][0], "rule": "Many directory look-ups", "severity": "low", "entity": STAFF,
         "summary": f"{len(listed)} accounts looked up in {_seconds(listed)} seconds by {STAFF}",
         "fields": {"accounts looked up": str(len(listed)), **_span(listed), "address": TOOL_IP}},
        {"id": "M-503", "time": inventory[-1][0], "rule": "Many directory look-ups", "severity": "low", "entity": INVENTORY,
         "summary": f"{len(inventory)} accounts looked up in {_seconds(inventory)} seconds by {INVENTORY}",
         "fields": {"accounts looked up": str(len(inventory)), **_span(inventory), "address": IPS[ADM]}},
        {"id": "M-504", "time": patched[-1][0], "rule": "One account on several machines", "severity": "medium", "entity": PATCHER,
         "summary": f"{PATCHER} signed in to {len(patched)} machines in {_seconds(patched)} seconds",
         "fields": {"machines": str(len(patched)), **_span(patched), "address": IPS[PATCH]}},
        {"id": "M-505", "time": at(TONIGHT, "02:06:10"), "rule": "Automatic response: revoke session", "severity": "medium",
         "entity": STAFF, "summary": f"Automatic response triggered for {STAFF}",
         "fields": {"response": "revoke session", "triggered by": "M-501", "record": record}},
        {"id": "M-506", "time": servers[-1][0], "rule": "One account on several machines", "severity": "medium", "entity": SVC,
         "summary": f"{SVC} signed in to {len(servers)} machines in {_seconds(servers)} seconds",
         "fields": {"machines": str(len(servers)), **_span(servers), "address": TOOL_IP}},
        {"id": "M-507", "time": night[0], "rule": "Sign-in during the night", "severity": "low", "entity": NIGHT,
         "summary": f"Sign-in at {night[0][11:16]} by {NIGHT}",
         "fields": {"machine": WHPC, "address": IPS[WHPC], "result": "success"}},
        {"id": "M-508", "time": at(TONIGHT, "02:11:00"), "rule": "Many files read from a share", "severity": "high", "entity": SVC,
         "summary": f"{len(reads)} files read in {minutes(reads)} minutes by {SVC}",
         "fields": {"files read": str(len(reads)), **_span(reads), "share": f"Shared on {FS}", "address": TOOL_IP}},
        {"id": "M-509", "time": at(TONIGHT, "02:12:30"), "rule": "Many files read from a share", "severity": "high", "entity": BACKUP,
         "summary": f"{len(backup)} files read in {minutes(backup)} minutes by {BACKUP}",
         "fields": {"files read": str(len(backup)), **_span(backup), "share": f"Shared on {FS}", "address": IPS[BKP]}},
        {"id": "M-510", "time": at(TONIGHT, "02:12:45"), "rule": "Archive made from many files", "severity": "high", "entity": FS,
         "summary": f"{PACKED_SO_FAR} files packed into one archive on {FS}",
         "fields": {"program": "packwell.exe", "run by": SVC, "files packed so far": str(PACKED_SO_FAR), "started": "02:11:30"}},
        {"id": "M-511", "time": at(TONIGHT, "02:13:15"), "rule": "Automatic response: isolate machine", "severity": "medium",
         "entity": FS, "summary": f"Automatic response triggered for {FS}",
         "fields": {"response": "isolate machine", "triggered by": "M-510", "record": record}},
        {"id": "M-512", "time": disk[0], "rule": "Backup drive filling up", "severity": "info", "entity": BKP,
         "summary": f"Drive E on {BKP} is 91% full", "fields": {"drive": "E", "used": "91%"}},
    ]


def _event(when, time: str, text: str, quote: str = "") -> dict:
    assert len(text) <= 400, (len(text), text)
    item = {"when": when, "event": {"time": at(TONIGHT, time), "text": text}}
    if quote:
        item["quote"] = quote
    return item


def queue_followups() -> list[dict]:
    """What the queue shows at Verify. Each depends on a decision, or on the state the two consoles were left in."""
    isolated, stopped = {"hosts_isolated": [FS]}, {"processes_stopped": [[FS, PACKER_PATH]]}
    finished = f"It finished at {PACK_DONE[:5]} with all 2,140 files of the Shared drive in one archive"
    only_reported = "The automatic response in M-511 isolated nothing: its record says report-only."
    items = [
        # The file server: what isolating it and stopping the program each did.
        _event([{"met": isolated}, {"met": stopped}], PACK_DONE[:6] + "10",
               f"{FS} is off the network and the packing program is stopped. The part-made archive is still on drive D, where it can "
               "be studied. Nobody can fetch it while the machine is isolated."),
        _event([{"met": isolated}, {"not_met": stopped}], PACK_DONE[:6] + "10",
               f"{FS} is off the network, but the packing program was left running. {finished}. The file cannot leave while the "
               "machine is isolated. It is ready to go the moment the machine is released."),
        _event([{"not_met": isolated}, {"met": stopped}], PACK_DONE[:6] + "10",
               f"The packing program on {FS} is stopped, but the machine stayed on the network. Any account that can sign in to it "
               f"can still fetch the part-made archive. {only_reported}"),
        _event([{"not_met": isolated}, {"not_met": stopped}], PACK_DONE[:6] + "10",
               f"Nobody cut off {FS} and nobody stopped the packing program. {finished}, on a machine that is still on the network. "
               f"{only_reported}"),
        # Disabling an account does not end what is already open.
        _event({"not_met": {"sessions_killed": [SVC]}}, "02:26:00",
               f"The sessions of {SVC} that were open at 02:15 were never ended. Disabling an account stops new sign-ins. It does "
               "not end a session that is already open, and an open session can go on working on any machine that is still on "
               "the network. The new events in the SIEM show sign-ins only, so they do not show this."),
        # A part of the chain that was closed comes back, with the student's own reason quoted.
        _event({"not_met": {"alerts_not_closed": ["M-501", "M-502", "M-506"]}}, "02:40:00",
               "The shift lead reopened what you closed among M-501, M-502 and M-506. They are the first three steps of one chain "
               f"from {TOOL_IP}: a sign-in as {STAFF}, a look-up of all 16 accounts, and sign-ins to three servers as {SVC}. "
               "Two minutes and ten seconds from first to last."),
        _event({"not_met": {"alerts_not_closed": ["M-508"]}}, "02:41:00",
               f"The shift lead reopened M-508. In the week the SIEM holds, {SVC} read three files a day, at 06:00, from its own "
               "server. Tonight it read 40 in four minutes from an outside address.", quote="M-508"),
        _event({"not_met": {"alerts_not_closed": ["M-510"]}}, "02:41:30",
               f"The shift lead reopened M-510. The packing program was started by {SVC} 36 seconds after that account finished "
               "reading the share from an outside address. The backup agent was not the program packing.", quote="M-510"),
        _event({"not_met": {"alerts_not_closed": ["M-511"]}}, "02:42:00",
               "The shift lead reopened M-511. The alert says the response was triggered. Its record in the automation index says "
               f"report-only: it isolated nothing, and {FS} stayed online until a person acted.", quote="M-511"),
        # An alert that did not need escalating costs somebody something.
        _event({"not_met": {"alerts_not_escalated": ["M-503"]}}, "02:44:00",
               "Because M-503 was escalated, the IT administrator, i.sorensen, was phoned at home. The look-ups were the account "
               f"inventory, which runs on {ADM} at 02:05 every night. Ten minutes of the incident lead's time went on a timer."),
        _event({"not_met": {"alerts_not_escalated": ["M-504"]}}, "02:45:00",
               f"Because M-504 was escalated, the update run was put on hold while it was checked. {PATCHER} signs in to the same "
               "8 machines at 02:05 each Thursday. This week's security fixes went on a day late."),
        _event({"not_met": {"alerts_not_escalated": ["M-509"]}}, "02:46:00",
               "Because M-509 was escalated, the incident lead spent the next quarter of an hour on the backup server. The reads "
               f"were the nightly backup: {BACKUP} reads the same 96 files at 02:10 every night."),
        _event({"not_met": {"alerts_not_escalated": ["M-507"]}}, "02:47:00",
               f"Because M-507 was escalated, the warehouse supervisor was phoned at home. {NIGHT} works the night shift and signs "
               "in at about this time on every working night."),
        _event({"not_met": {"alerts_not_escalated": ["M-512"]}}, "02:48:00",
               "Because M-512 was escalated, the incident lead read a notice about disk space in the middle of an incident. It was "
               "a job for the IT desk in the morning."),
        # What the co-operative needs: cut it off and something stops.
        _event({"not_met": {"hosts_kept_online": [BKP]}}, "02:31:00",
               f"{BKP} was cut off from the network, or its backup agent was stopped. The 02:30 copy to the off-site store did not "
               "run, so tonight's backup exists in one place only. The backup was doing what it does every night."),
        _event({"not_met": {"hosts_kept_online": [PATCH]}}, "03:01:00",
               f"{PATCH} was cut off from the network, or its update service was stopped. The 03:00 update run did not happen, and "
               "this week's security fixes reached no machine. The service was doing what it does every Thursday."),
        _event({"not_met": {"hosts_kept_online": [ADM]}}, "06:01:00",
               f"{ADM} was cut off from the network, or its task scheduler was stopped. The 06:00 jobs that start from it did not "
               "run, and the IT administrator could not use it to help with the incident."),
        _event({"met": {"accounts_disabled": [BACKUP]}}, "02:30:30",
               f"The account {BACKUP} is disabled. The backup agent could not sign in for the copy to the off-site store, and it "
               "will not be able to run tomorrow night's backup either. The account had done nothing new tonight."),
        _event({"met": {"accounts_disabled": [PATCHER]}}, "03:00:30",
               f"The account {PATCHER} is disabled. The update service could not sign in to any machine, so nothing was updated "
               "this week. The account had done nothing new tonight."),
        _event({"met": {"accounts_disabled": [INVENTORY]}}, "06:00:30",
               f"The account {INVENTORY} is disabled. The morning account report is empty, on the one morning somebody needs to "
               "know which accounts exist. The account had done nothing new tonight."),
    ]
    assert len(items) <= 20
    return items


def siem_followups() -> list[dict]:
    """The next minutes in the SIEM. Each line's status depends on whether its address is blocked and its account disabled."""
    def line(time, index, src, user, host, uri, action, size="0"):
        return {"timestamp": at(TONIGHT, time), "index": index, "src_ip": src, "user": user, "host": host, "uri": uri,
                "action": action, "bytes": size, "user_agent": LINUX}

    return [
        line("02:17:30", "auth", TOOL_IP, SVC, REPORTS, "/signin", "password"),
        line("02:18:20", "auth", TOOL_IP, STAFF, GATEWAY, "/signin?country=IS", "password"),
        line("02:21:10", "auth", LATER_IP, SVC, REPORTS, "/signin", "password"),
        line("02:22:05", "reports", LATER_IP, SVC, REPORTS, f"/outbox/member-list-2026-11.csv?to={LATER_IP}&size=5MB", "upload"),
        # Two people who had no part in it. Each line is denied only if that person's account was disabled.
        line("02:30:10", "reports", SCANNER_IP, NIGHT, REPORTS, "/reports/night-pick-list", "view"),
        line("02:35:40", "auth", ADMIN_HOME_IP, "i.sorensen", GATEWAY, "/signin?country=GB", "password"),
    ]


# ---- the EDR console ---------------------------------------------------------------------------------------

def _machine(name, system, role, booted, extra, user="") -> dict:
    windows = "Microsoft Windows"
    base = [
        {"pid": 4, "ppid": 0, "name": "System", "user": "SYSTEM", "started": booted, "signer": windows, "protected": True},
        {"pid": 620, "ppid": 4, "name": "services.exe", "user": "SYSTEM", "started": booted, "path": "C:\\Windows\\System32\\services.exe",
         "signer": windows, "cmdline": "services.exe", "protected": True},
        {"pid": 760, "ppid": 4, "name": "winlogon.exe", "user": "SYSTEM", "started": booted, "path": "C:\\Windows\\System32\\winlogon.exe",
         "signer": windows, "cmdline": "winlogon.exe", "protected": True},
        {"pid": 812, "ppid": 620, "name": "svchost.exe", "user": "SYSTEM", "started": booted, "path": "C:\\Windows\\System32\\svchost.exe",
         "signer": windows, "cmdline": "svchost.exe -k netsvcs -p -s Schedule"},
    ]
    return {"name": name, "ip": IPS[name], "os": system, "role": role, "user": user, "processes": base + extra}


def _desktop(pid, user, started) -> dict:
    return {"pid": pid, "ppid": 760, "name": "explorer.exe", "user": user, "started": started, "path": "C:\\Windows\\explorer.exe",
            "signer": "Microsoft Windows", "cmdline": "explorer.exe"}


def _needs(alert_id, when, time, host, title, detail) -> dict:
    """An EDR alert that appears at Verify when a machine the co-operative needs was cut off or its service stopped."""
    return {"when": when, "alert": {"id": alert_id, "time": at(TONIGHT, time), "host": host, "severity": "high", "title": title,
                                    "detail": detail}}


def edr() -> dict:
    server, desk = "Windows Server 2022", "Windows 11"
    hosts = [
        _machine(DC, server, "Directory server (every sign-in goes through it)", "2026-11-15T03:10:12Z", [
            {"pid": 1480, "ppid": 620, "name": "dns.exe", "user": "SYSTEM", "started": "2026-11-15T03:10:40Z",
             "path": "C:\\Windows\\System32\\dns.exe", "signer": "Microsoft Windows", "cmdline": "dns.exe", "needed": True}]),
        _machine(FS, server, "Head office file server (the Shared drive)", "2026-11-15T03:14:02Z", [
            _desktop(4820, SVC, at(TONIGHT, "02:06:22")),
            {"pid": PACKER_PID, "ppid": 4820, "name": "packwell.exe", "user": SVC, "started": at(TONIGHT, "02:11:30"),
             "path": PACKER_PATH, "signer": "PackWell Software Ltd", "cmdline": "packwell.exe a D:\\Temp\\shared-copy.pkz D:\\Shared",
             "files": f"Packing the files under D:\\Shared into D:\\Temp\\shared-copy.pkz. {PACKED_SO_FAR} of 2,140 files packed by "
                      "02:12:45. Still writing."}]),
        _machine(DB, server, "Stock and orders database", "2026-11-15T03:18:30Z", [
            {"pid": 1760, "ppid": 620, "name": "sqlservr.exe", "user": "svc-sql", "started": "2026-11-15T03:19:01Z",
             "path": "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe",
             "signer": "Microsoft Corporation", "cmdline": "sqlservr.exe", "needed": True},
            _desktop(4712, SVC, at(TONIGHT, "02:05:52"))]),
        _machine(APP, server, "Warehouse order system (pick lists for the night shift)", "2026-11-22T03:05:44Z", [
            {"pid": 1690, "ppid": 620, "name": "orderdesk-server.exe", "user": "svc-orders", "started": "2026-11-22T03:06:10Z",
             "path": "D:\\OrderDesk\\orderdesk-server.exe", "signer": "OrderDesk Systems Ltd", "cmdline": "orderdesk-server.exe",
             "needed": True, "connections": [{"dst": IPS[DB], "port": 1433, "sent": "212 MB", "received": "1.4 GB"}]},
            _desktop(4644, SVC, at(TONIGHT, "02:05:22"))]),
        _machine(RPT, server, "Reports server (the daily reports job)", "2026-11-15T03:22:19Z", [
            {"pid": 1830, "ppid": 812, "name": "report-runner.exe", "user": SVC, "started": "2026-11-15T03:23:00Z",
             "path": "D:\\Reports\\report-runner.exe", "signer": "", "cmdline": "report-runner.exe",
             "files": f"Runs \\\\{FS}\\Shared\\IT\\Scripts\\daily-report.cmd at 06:00 each day. The script signs in as {SVC}, and "
                      "the password of that account is written in the script in plain text. Any account that can read the IT "
                      "folder can read it."}]),
        _machine(BKP, server, "Backup server", "2026-11-08T03:02:51Z", [
            {"pid": 1920, "ppid": 620, "name": "backup-agent.exe", "user": BACKUP, "started": "2026-11-08T03:03:20Z",
             "path": "C:\\Program Files\\StoreSafe\\backup-agent.exe", "signer": "StoreSafe Software Ltd", "cmdline": "backup-agent.exe",
             "needed": True, "connections": [{"dst": IPS[FS], "port": 445, "sent": "2 MB", "received": "11 MB"},
                                             {"dst": OFFSITE_IP, "port": 443, "sent": "38 GB", "received": "120 MB"}],
             "files": f"Read the 96 files on its list under \\\\{FS}\\Shared between 02:10:00 and 02:12:22 and packed them into "
                      "tonight's backup set on drive E. Next task: copy the set to the off-site store at 02:30."}]),
        _machine(PATCH, server, "Update server", "2026-11-08T03:06:15Z", [
            {"pid": 1874, "ppid": 620, "name": "update-service.exe", "user": PATCHER, "started": "2026-11-08T03:06:50Z",
             "path": "C:\\Program Files\\FleetPatch\\update-service.exe", "signer": "FleetPatch Ltd", "cmdline": "update-service.exe",
             "needed": True,
             "files": "Signed in to 8 machines between 02:05:00 and 02:05:35 and listed the updates each one is missing. Next task: "
                      "install them at 03:00."}]),
        _machine(ADM, desk, "IT administrator's PC (timed jobs start here)", "2026-12-01T07:58:03Z", [
            {"pid": 1402, "ppid": 620, "name": "taskhostw.exe", "user": "SYSTEM", "started": "2026-12-01T07:58:09Z",
             "path": "C:\\Windows\\System32\\taskhostw.exe", "signer": "Microsoft Windows", "cmdline": "taskhostw.exe (task scheduler)",
             "needed": True},
            {"pid": 6012, "ppid": 1402, "name": "account-inventory.exe", "user": INVENTORY, "started": at(TONIGHT, "02:05:00"),
             "path": "C:\\Tools\\AccountInventory\\account-inventory.exe", "signer": "", "cmdline": "account-inventory.exe",
             "running": False, "ended": at(TONIGHT, "02:05:04"),
             "files": "Looked up 16 accounts in the directory and wrote C:\\Tools\\AccountInventory\\accounts-2026-12-03.csv."}],
            user="i.sorensen"),
        _machine(WHPC, desk, "Warehouse night desk", "2026-12-02T21:55:40Z", [
            _desktop(3310, NIGHT, "2026-12-03T02:08:59Z"),
            {"pid": 3982, "ppid": 3310, "name": "orderdesk.exe", "user": NIGHT, "started": "2026-12-03T02:09:20Z",
             "path": "C:\\Program Files\\OrderDesk\\orderdesk.exe", "signer": "OrderDesk Systems Ltd", "cmdline": "orderdesk.exe",
             "connections": [{"dst": IPS[APP], "port": 8443, "sent": "1 MB", "received": "6 MB"}]}], user=NIGHT),
    ]
    return {
        "now": NOW,
        "hosts": hosts,
        "alerts": [
            {"id": "ME-41", "time": at(TONIGHT, "02:12:45"), "host": FS, "severity": "high", "title": "Archive made from many files",
             "pid": PACKER_PID, "detail": f"packwell.exe has packed {PACKED_SO_FAR} files from D:\\Shared into one archive file since 02:11:30."},
        ],
        "followups": [
            {"when": {"process_running": [FS, PACKER_PATH]},
             "alert": {"id": "ME-42", "time": at(TONIGHT, PACK_DONE), "host": FS, "severity": "high", "title": "Archive file closed",
                       "detail": "packwell.exe finished. All 2,140 files under D:\\Shared are in D:\\Temp\\shared-copy.pkz (1.3 GB)."}},
            {"when": {"host_isolated": BKP},
             "alert": {"id": "ME-43", "time": at(TONIGHT, "02:30:20"), "host": BKP, "severity": "high", "title": "Off-site copy failed",
                       "detail": "backup-agent.exe could not reach the off-site store. Tonight's backup set has not been copied."}},
            _needs("ME-44", {"host_isolated": DC}, "02:26:10", DC, "Sign-in requests are not reaching this machine",
                   "Every sign-in in the co-operative goes through this machine. The night shift cannot sign in to anything."),
            _needs("ME-45", {"process_stopped": [DC, "C:\\Windows\\System32\\dns.exe"]}, "02:26:20", DC, "Name lookups are failing",
                   "dns.exe is not running. Machines cannot find the order system or each other by name."),
            _needs("ME-46", {"host_isolated": DB}, "02:26:30", DB, "No client has connected for 10 minutes",
                   "The order system cannot reach the stock and orders database. No order can be read or saved."),
            _needs("ME-47", {"process_stopped": [DB, "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe"]},
                   "02:26:40", DB, "Database service is not running",
                   "sqlservr.exe is not running. The order system cannot read or save orders."),
            _needs("ME-48", {"host_isolated": APP}, "02:26:50", APP, "No client has connected for 10 minutes",
                   "The warehouse night shift cannot open the order system. Lorries due out at 04:00 have no pick lists."),
            _needs("ME-49", {"process_stopped": [APP, "D:\\OrderDesk\\orderdesk-server.exe"]}, "02:27:00", APP,
                   "Order system service is not running",
                   "orderdesk-server.exe is not running. The night shift has no pick lists for the lorries due out at 04:00."),
            _needs("ME-50", {"host_isolated": WHPC}, "02:27:10", WHPC, "This machine cannot reach the order system",
                   "The warehouse night desk is cut off. The person on the night shift has gone back to paper."),
            _needs("ME-51", {"host_isolated": RPT}, "06:01:10", RPT, "Daily reports job failed",
                   "report-runner.exe could not reach the Shared drive at 06:00. Nothing ran on this machine tonight but its own job."),
        ],
    }


# ---- the files ---------------------------------------------------------------------------------------------

def build() -> tuple[str, str]:
    """The text of world.json and of events.csv."""
    rows = events()
    night = TONIGHT.strftime("%Y-%m-%d")
    assert _tonight(rows, "auth", NIGHT)[0][0] == f"{night}T02:08:59Z"  # the EDR's sign-in time for the night desk
    world = {
        "id": "machine_speed_coop",
        "events_file": "events.csv",
        "accounts": {name: {"enabled": True, "mfa": name not in NO_MFA} for name in ACCOUNTS},
        "sessions": [
            {"user": STAFF, "src_ip": TOOL_IP, "active": False},  # ended by the automatic response at 02:06:10
            {"user": SVC, "src_ip": TOOL_IP, "active": True},
            {"user": BACKUP, "src_ip": IPS[BKP], "active": True},
            {"user": PATCHER, "src_ip": IPS[PATCH], "active": True},
            {"user": NIGHT, "src_ip": IPS[WHPC], "active": True},
        ],
        "blocked_ips": [],
        "followups": siem_followups(),
        "edr": edr(),
        "alerts": {"rules": RULES, "alerts": alerts(rows), "followups": queue_followups()},
    }
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    writer.writerows(rows)
    return json.dumps(world, indent=1, ensure_ascii=False) + "\n", buffer.getvalue()


def main() -> None:
    world_text, events_text = build()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, text in (("world.json", world_text), ("events.csv", events_text)):
        with (OUT_DIR / name).open("w", newline="\n", encoding="utf-8") as f:
            f.write(text)
    print(f"wrote {events_text.count(chr(10)) - 1} rows and {len(world_text)} characters of world to {OUT_DIR}")


if __name__ == "__main__":
    main()
