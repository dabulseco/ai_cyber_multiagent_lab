"""Generate data/worlds/quiet_hunt_watersports: the world behind the hunt exercise (quiet_app_hunt).

Mereside Water Sports Trust is a charity with three lakeside centres and twelve staff. There is no alert in
this world. Three sources hold the story, each for a different length of time:

  the SIEM      index=signin    the identity log: 30 days
                index=mail      who opened which mailbox: six weeks
                index=firewall  connections from the server network: six weeks
                                (host is the destination, uri is how long the connection lasted, in minutes)
                index=changes   the IT administrator's change tickets
  the apps      sign-ins and activity for 30 days; a key's record (made when, by whom) for good; activity says
  console       that mail was read and how much, never whose; a permission the app did not ask for when it was
                approved is listed apart, as given after approval; each earlier week is the sum of what show
                activity would count for it
  the firewall  the rules, and which inside machine last used each

What happened: late on 6 November someone signed in once as the operations manager, made a second key for the
booking app, gave the app leave to read one mailbox (the chief executive's), and set the head-office file
server to hold a connection open to one outside address. Since then the app has read that mailbox at about
02:00 on most nights. The sign-in is older than the identity log, so the SIEM does not hold it. In the same
weeks the IT administrator did three things that look alike, each with a ticket: a firewall rule for a
supplier's monthly upload, a new key for a different app, and a listing of every account for an audit.

Deterministic (seeded): running it twice produces the same two files, and the files are committed.
tests/lab/test_quiet_hunt_content.py compares them with what build() returns.

Run from the repo root:  python scripts/gen_world_quiet_hunt_watersports.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import io
import json
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "quiet_hunt_watersports"
STAMP = "%Y-%m-%dT%H:%M:%SZ"

NOW = datetime(2026, 12, 17, 9, 0, 0)  # Thursday morning: the briefing's "now"
KEEPS_DAYS = 30  # the identity log and the apps console
IDENTITY_FROM = NOW - timedelta(days=KEEPS_DAYS)
LOGS_FROM = datetime(2026, 11, 5)  # the mail-access log and the firewall log: six weeks
BASELINE_FROM = datetime(2026, 10, 5)  # Monday of week 41: ten earlier weeks, 41 to 50
VERIFY = datetime(2026, 12, 20, 10, 0, 0)  # Sunday morning, three nights on: after everything Verify shows
REFUSED_TRIES = 31  # how often the file server had tried the outside address by midnight, once the firewall refused it

ID_HOST, MAIL_HOST = "id.meresidetrust.example", "mail.meresidetrust.example"

# Where each centre reaches the internet from, and three homes.
HEAD_OFFICE, THORNSEA, REEDHAM = "203.0.113.103", "203.0.113.105", "203.0.113.106"
HOME = {"t.ibbotson": "192.0.2.107", "h.quennell": "192.0.2.108", "m.pellow": "192.0.2.111"}
FAR = "198.51.100.114"  # the one outside address
PHONE_PROVIDER, BACKUP_STORE, UPDATES, SUPPLIER, OFFICE_SERVICE = ("203.0.113.115", "192.0.2.116", "198.51.100.117",
                                                                   "198.51.100.119", "198.51.100.139")
FILES, PHONES, STAFF_PC, ANALYST_PC = "10.93.10.20", "10.93.10.30", "10.93.20.14", "10.93.20.50"

CHIEF, ASSISTANT, OPERATIONS, ADMIN = "h.quennell", "r.entwistle", "o.drewett", "t.ibbotson"
STAFF = {  # account: (where they work, how they read mail)
    CHIEF: (HEAD_OFFICE, "desktop app"), ASSISTANT: (HEAD_OFFICE, "desktop app"), OPERATIONS: (HEAD_OFFICE, "desktop app"),
    ADMIN: (HEAD_OFFICE, "desktop app"), "f.gathercole": (HEAD_OFFICE, "desktop app"), "m.pellow": (HEAD_OFFICE, "webmail"),
    "b.hallworth": (HEAD_OFFICE, "desktop app"), "j.caldbeck": (HEAD_OFFICE, "webmail"), "c.yarrow": (HEAD_OFFICE, "desktop app"),
    "d.trewin": (THORNSEA, "webmail"), "a.munro": (THORNSEA, "phone app"), "s.okonjo": (REEDHAM, "webmail"),
}
SHARED = {"b.hallworth": "bookings", "f.gathercole": "donations", ASSISTANT: CHIEF}  # who else's mail each of these opens
MAILBOXES = sorted(STAFF) + ["bookings", "donations"]
AWAY = {("c.yarrow", "2026-11-13"), ("d.trewin", "2026-11-20"), ("s.okonjo", "2026-11-27"), ("j.caldbeck", "2026-12-04"),
        ("a.munro", "2026-12-11"), ("m.pellow", "2026-11-18"), ("b.hallworth", "2026-12-01"), (OPERATIONS, "2026-11-23"),
        (OPERATIONS, "2026-12-08"), ("f.gathercole", "2026-11-11"), (ASSISTANT, "2026-12-14"), (CHIEF, "2026-11-30")}
MISTYPED = {("d.trewin", "2026-11-25"), ("j.caldbeck", "2026-12-07"), ("a.munro", "2026-12-10")}
EVENINGS = [(ADMIN, "2026-11-18", "20:11:35"), (ADMIN, "2026-11-30", "21:02:09"), (ADMIN, "2026-12-02", "19:38:44"),
            (ADMIN, "2026-12-09", "20:30:18"), (CHIEF, "2026-11-22", "18:40:27"), (CHIEF, "2026-12-06", "19:05:51")]

BOOKING, GIFTS, ARCHIVE, ROTA = "PaddleBook", "GiftLedger", "MailVault", "RotaBoard"
CALENDAR, SEND_AS, READ_ONE, READ_ALL, LEDGER, STAFF_CALENDAR = (
    "read and write the bookings calendar", "send mail as one mailbox", "read one mailbox", "read every mailbox",
    "write to the gift ledger", "read the staff calendar")
BOOKING_FROM, GIFTS_FROM, ARCHIVE_FROM, ROTA_FROM = "192.0.2.122", "203.0.113.128", "198.51.100.134", "192.0.2.136"
ADMIN_NAME, OPERATIONS_NAME = f"{ADMIN} (IT administrator)", f"{OPERATIONS} (operations manager)"

KEY_MADE = datetime(2026, 11, 6, 23, 21, 40)  # 41 days before NOW
FIRST_HELD = datetime(2026, 11, 6, 23, 40, 12)
SKIPPED_NIGHTS = {"2026-11-11", "2026-11-19", "2026-11-26", "2026-12-03", "2026-12-09", "2026-12-13"}
HELD_MINUTES = [4312, 5765, 7193, 2884, 6481, 5047, 7204, 4323, 6013, 5760]  # each connection that has ended
ADMIN_KEY_MADE = datetime(2026, 11, 24, 10, 12, 0)
LISTED = datetime(2026, 12, 2, 19, 42, 10)
UPLOAD = datetime(2026, 11, 19, 10, 5, 22)

TICKETS = [  # (opened, number, what it changes, in words)
    ("2026-11-05T11:20:00Z", "CHG-0409", "hq-pc-09", "Set up a laptop for the new volunteer lead"),
    ("2026-11-10T14:05:00Z", "CHG-0412", ROTA, "Add the winter sessions calendar to RotaBoard"),
    ("2026-11-12T09:30:00Z", "CHG-0415", "hq-fw01",
     f"Firewall rule 40 for the monthly payroll file from hq-files01 to Tallyford Payroll {SUPPLIER} port 22"),
    ("2026-11-24T09:55:00Z", "CHG-0419", GIFTS, "New key gl-2026 for GiftLedger because key gl-2025 runs out on 30 November"),
    ("2026-12-02T16:10:00Z", "CHG-0423", "staff-accounts", "List every account for the trustees' yearly audit. To be run from home this evening"),
    ("2026-12-08T10:40:00Z", "CHG-0426", "hq-phones01", "Phone system update booked for Tuesday night"),
    ("2026-12-11T15:15:00Z", "CHG-0428", ARCHIVE, "Bring one person's mail back from the Sunday archive as a yearly check"),
    ("2026-12-15T09:10:00Z", "CHG-0430", "hq-pc-14", "Swap the screen on the front desk computer"),
]


def stamp(moment: datetime) -> str:
    return moment.strftime(STAMP)


def at(day: datetime, hms: str) -> datetime:
    return datetime.strptime(f"{day:%Y-%m-%d} {hms}", "%Y-%m-%d %H:%M:%S")


def days(first: datetime, last: datetime) -> list:
    return [first + timedelta(days=n) for n in range((last.date() - first.date()).days + 1)]


def week(moment: datetime) -> str:
    year, number, _ = moment.isocalendar()
    return f"{year}-W{number:02d}"


def row(moment, index, src, user, host, uri, action, status, size, agent) -> list:
    return [stamp(moment), index, src, user, host, uri, action, status, str(size), agent]


# ---- the people ---------------------------------------------------------------------------------------

def staff_rows(rng: random.Random) -> list:
    """One sign-in and one read of their own mailbox for each person on each working day, and the shared mailboxes."""
    rows = []
    for day in days(LOGS_FROM, NOW):
        if day.weekday() >= 5:
            continue
        for user, (site, client) in STAFF.items():
            seconds = rng.randrange(8 * 3600, 9 * 3600 + 1800)
            read_after = rng.randrange(180, 2400)
            size = rng.randrange(21000, 410000)
            if (user, f"{day:%Y-%m-%d}") in AWAY:
                continue
            address = HOME[user] if user == "m.pellow" and day.weekday() == 4 else site
            signed = day + timedelta(seconds=seconds)
            if (user, f"{day:%Y-%m-%d}") in MISTYPED:
                rows.append(row(signed - timedelta(seconds=27), "signin", address, user, ID_HOST, "/signin", "signin", "failure", 0, "browser"))
            rows.append(row(signed, "signin", address, user, ID_HOST, "/signin", "signin", "success", 0, "browser"))
            opened = signed + timedelta(seconds=read_after)
            rows.append(row(opened, "mail", address, user, MAIL_HOST, f"/mailbox/{user}", "read", "ok", size, client))
            if user in SHARED:
                later = opened + timedelta(seconds=rng.randrange(900, 5400))
                rows.append(row(later, "mail", address, user, MAIL_HOST, f"/mailbox/{SHARED[user]}", "read", "ok",
                                rng.randrange(9000, 160000), client))
    for user, day, hms in EVENINGS:
        moment = at(datetime.strptime(day, "%Y-%m-%d"), hms)
        rows.append(row(moment, "signin", HOME[user], user, ID_HOST, "/signin", "signin", "success", 0, "browser"))
        if user == CHIEF:
            rows.append(row(moment + timedelta(seconds=95), "mail", HOME[user], user, MAIL_HOST, f"/mailbox/{user}", "read", "ok",
                            rng.randrange(8000, 60000), "phone app"))
    # What the administrator did besides signing in, as the identity log records it.
    rows.append(row(ADMIN_KEY_MADE, "signin", HEAD_OFFICE, ADMIN, ID_HOST, f"/apps/{GIFTS}/keys/gl-2026", "add_app_key", "success", 0, "browser"))
    rows.append(row(LISTED, "signin", HOME[ADMIN], ADMIN, ID_HOST, "/admin/accounts", "list_accounts", "success", 6120, "browser"))
    return rows


def ticket_rows() -> list:
    return [[opened, "changes", "-", ADMIN, target, number, "change", "approved", "0", words] for opened, number, target, words in TICKETS]


# ---- the apps -----------------------------------------------------------------------------------------

def app_days(rng: random.Random) -> dict:
    """What each app did on each day from the first baseline week to now. Everything else is built from this."""
    plan = {}
    for day in days(BASELINE_FROM, NOW):
        name = f"{day:%Y-%m-%d}"
        booked = rng.choice([0, 0, 1, 1, 2, 3])
        entry = {
            "sync": at(day, "06:30:00") + timedelta(seconds=rng.randrange(2, 9)), "entries": rng.randrange(18, 64), "booked": booked,
            "sent_bytes": booked * rng.randrange(2100, 2900),
            "gifts": at(day, "03:00:00") + timedelta(seconds=rng.randrange(20, 380)), "receipts": rng.randrange(2, 17),
            "rota": at(day, "07:00:00") + timedelta(seconds=rng.randrange(1, 6)), "sessions": rng.randrange(4, 15),
            "night": at(day, "02:00:00") + timedelta(seconds=rng.randrange(25, 590)), "messages": rng.randrange(3, 20),
            "archive": at(day, "01:00:00") + timedelta(seconds=rng.randrange(3, 9)),
            "archive_sizes": [rng.randrange(400000, 9000000) for _ in MAILBOXES],
        }
        entry["night_read"] = day >= datetime(2026, 11, 7) and name not in SKIPPED_NIGHTS
        plan[name] = entry
    return plan


def app_mail_rows(plan: dict) -> list:
    """The mail-access log's view of the apps, for the six weeks it keeps."""
    rows = []
    for name, entry in plan.items():
        if name < f"{LOGS_FROM:%Y-%m-%d}":
            continue
        day = datetime.strptime(name, "%Y-%m-%d")
        rows.append(row(entry["gifts"] + timedelta(seconds=4), "mail", GIFTS_FROM, GIFTS, MAIL_HOST, "/mailbox/donations", "read", "ok",
                        entry["receipts"] * 7400 + 310, "app key"))
        if entry["booked"]:
            rows.append(row(entry["sync"] + timedelta(seconds=21), "mail", BOOKING_FROM, BOOKING, MAIL_HOST, "/mailbox/bookings", "send", "ok",
                            entry["sent_bytes"], "app key"))
        if entry["night_read"]:
            rows.append(row(entry["night"] + timedelta(seconds=3), "mail", FAR, BOOKING, MAIL_HOST, f"/mailbox/{CHIEF}", "read", "ok",
                            entry["messages"] * 11300 + 870, "app key"))
        if day.weekday() == 6:  # the Sunday archive works through every mailbox, six minutes apart, past two o'clock
            for n, (mailbox, size) in enumerate(zip(MAILBOXES, entry["archive_sizes"])):
                rows.append(row(entry["archive"] + timedelta(seconds=10 + n * 372), "mail", ARCHIVE_FROM, ARCHIVE, MAIL_HOST,
                                f"/mailbox/{mailbox}", "read", "ok", size, "app key"))
    return rows


def app_records(plan: dict) -> tuple:
    """The apps console's sign-ins and activity, for the 30 days it keeps."""
    found = []  # (time, app, address, key, [activity])
    for name, entry in plan.items():
        day = datetime.strptime(name, "%Y-%m-%d")
        gift_key = "gl-2026" if entry["gifts"] >= datetime(2026, 11, 28) else "gl-2025"
        found.append((entry["gifts"], GIFTS, GIFTS_FROM, gift_key, [
            (4, "read mail", READ_ONE, entry["receipts"], "new messages since the last read"),
            (19, "wrote gifts to the ledger", LEDGER, entry["receipts"], "")]))
        morning = [(5, "read the calendar", CALENDAR, entry["entries"], "the next 14 days")]
        if entry["booked"]:
            morning += [(12, "wrote bookings", CALENDAR, entry["booked"], ""), (21, "sent mail", SEND_AS, entry["booked"], "confirmations")]
        found.append((entry["sync"], BOOKING, BOOKING_FROM, "pb-main", morning))
        if entry["night_read"]:
            found.append((entry["night"], BOOKING, FAR, "pb-2", [(3, "read mail", READ_ONE, entry["messages"], "new messages since the last read")]))
        if day.weekday() < 5:
            found.append((entry["rota"], ROTA, ROTA_FROM, "rb-main", [(3, "read the staff calendar", STAFF_CALENDAR, entry["sessions"], "")]))
        if day.weekday() == 6:
            found.append((entry["archive"], ARCHIVE, ARCHIVE_FROM, "mv-main", [
                (10, "read mail", READ_ALL, sum(entry["archive_sizes"]) // 61000, f"all {len(MAILBOXES)} mailboxes")]))
    signins, activity = [], []
    for moment, app, address, key, did in sorted(f for f in found if IDENTITY_FROM <= f[0] < NOW):
        sid = f"S-{len(signins) + 1:03d}"
        signins.append({"id": sid, "time": stamp(moment), "app": app, "address": address, "key": key, "result": "accepted"})
        for after, what, permission, count, detail in did:
            activity.append({"signin": sid, "time": stamp(moment + timedelta(seconds=after)), "what": what, "permission": permission,
                             "count": count, "detail": detail})
    return signins, activity


def baseline(plan: dict) -> list:
    """Each earlier week, weeks 41 to 50, as the sum of the counts show activity gives. The week in progress is not one of them."""
    weeks = sorted({week(datetime.strptime(name, "%Y-%m-%d")) for name in plan} - {week(NOW)})
    by_week = {name: [(datetime.strptime(day, "%Y-%m-%d"), entry) for day, entry in plan.items()
                      if week(datetime.strptime(day, "%Y-%m-%d")) == name] for name in weeks}
    rows = []
    for name in weeks:
        mine = [entry for _, entry in by_week[name]]
        booked = sum(e["booked"] for e in mine)
        nights = [e for e in mine if e["night_read"]]
        did = {"read the calendar": sum(e["entries"] for e in mine), "wrote bookings": booked, "sent mail": booked}
        if nights:
            did["read mail"] = sum(e["messages"] for e in nights)
        rows.append({"app": BOOKING, "week": name, "addresses": [BOOKING_FROM] + ([FAR] if nights else []),
                     "hours": "02:00-02:10 and 06:30-06:40" if nights else "06:30-06:40", "activity": did})
    for name in weeks:
        receipts = sum(entry["receipts"] for _, entry in by_week[name])
        rows.append({"app": GIFTS, "week": name, "addresses": [GIFTS_FROM], "hours": "03:00-03:10",
                     "activity": {"read mail": receipts, "wrote gifts to the ledger": receipts}})
    for name in weeks:
        archived = sum(sum(entry["archive_sizes"]) // 61000 for day, entry in by_week[name] if day.weekday() == 6)
        rows.append({"app": ARCHIVE, "week": name, "addresses": [ARCHIVE_FROM], "hours": "Sunday 01:00-02:30", "activity": {"read mail": archived}})
    for name in weeks:
        sessions = sum(entry["sessions"] for day, entry in by_week[name] if day.weekday() < 5)
        rows.append({"app": ROTA, "week": name, "addresses": [ROTA_FROM], "hours": "07:00-07:05", "activity": {"read the staff calendar": sessions}})
    return rows


def verify() -> dict:
    attempts = [{"id": f"T-{n}", "time": moment, "app": BOOKING, "address": FAR, "key": "stolen:pb-2", "permission": READ_ONE,
                 "what": "read the new mail in the mailbox it is set to", "adds_key": None}
                for n, moment in enumerate(("2026-12-18T02:03:11Z", "2026-12-19T02:01:47Z", "2026-12-20T02:06:30Z"), start=1)]
    work, jobs = [], []
    for day in ("2026-12-18", "2026-12-19", "2026-12-20"):
        jobs += [(f"{day}T03:02:10Z", GIFTS, GIFTS_FROM, "gl-2026", READ_ONE, "the night's gift receipts, read from the mailbox it is set to"),
                 (f"{day}T03:02:25Z", GIFTS, GIFTS_FROM, "gl-2026", LEDGER, "the night's gifts, added to the ledger"),
                 (f"{day}T06:30:05Z", BOOKING, BOOKING_FROM, "pb-main", CALENDAR, "the morning's new bookings, added to the calendar"),
                 (f"{day}T06:30:21Z", BOOKING, BOOKING_FROM, "pb-main", SEND_AS, "the morning's booking confirmations")]
    jobs.append(("2026-12-18T07:00:03Z", ROTA, ROTA_FROM, "rb-main", STAFF_CALENDAR, "the instructors' sessions for Friday"))
    jobs.append(("2026-12-20T01:00:10Z", ARCHIVE, ARCHIVE_FROM, "mv-main", READ_ALL, f"the Sunday archive of all {len(MAILBOXES)} mailboxes"))
    for n, (moment, app, address, key, permission, what) in enumerate(sorted(jobs), start=1):
        work.append({"id": f"W-{n:02d}", "time": moment, "app": app, "address": address, "key": f"current:{key}", "permission": permission,
                     "what": what})
    return {"time": stamp(VERIFY), "attempts": attempts, "work": work}


def followups(rows: list) -> list:
    """What Verify shows besides each attempt and each piece of work. Each is decided by the state the student left."""
    held = ["tcp", FILES, FAR, 443]
    open_since = datetime.strptime(max(r[0] for r in rows if r[1] == "firewall" and r[4] == FAR), STAMP)
    weeks_old = (datetime(2026, 12, 18) - ADMIN_KEY_MADE).days // 7
    in_words = {3: "three"}[weeks_old]
    stopped = {"app_attempts_stopped": ["T-1", "T-2", "T-3"]}

    def lost(flow, moment, text):
        return {"when": {"not_met": {"needed_connections_kept": [flow]}}, "event": {"time": moment, "text": text}}

    def idle(app, moment, text):
        return {"when": {"not_met": {"app_work_done": [app]}}, "event": {"time": moment, "text": text}}

    def changed(app, key, moment, text):
        """A key that was to be left alone has been replaced, and the app still does its work with the new one."""
        return {"when": [{"not_met": {"app_keys_kept": [[app, [key]]]}}, {"met": {"app_work_done": [app]}}],
                "event": {"time": moment, "text": text}}

    return [
        {"when": {"not_met": {"exposure_closed": [held]}}, "event": {"time": "2026-12-20T08:00:00Z", "text": (
            f"The connection from hq-files01 ({FILES}) to {FAR} on port 443 was still open on {VERIFY.day} December, as it had been "
            f"since {open_since.day} December. Whoever is at the far end could still reach the head-office file server.")}},
        {"when": {"met": {"exposure_closed": [held]}}, "event": {"time": "2026-12-18T00:05:00Z", "text": (
            f"By midnight on {NOW.day} December hq-files01 ({FILES}) had tried {REFUSED_TRIES} times to reach {FAR} on port 443. The "
            "firewall refused every try. Something on that server is still trying, and nobody has yet looked at the server itself.")}},
        lost(["tcp", FILES, SUPPLIER, 22], "2026-12-19T10:40:00Z", (
            f"The month's payroll file did not reach Tallyford Payroll: at {UPLOAD:%H:%M} the firewall refused the upload from hq-files01 on port 22. "
            "December's pay cannot be run until the finance officer gets the file there by hand.")),
        changed(GIFTS, "gl-2026", "2026-12-18T11:30:00Z", (
            f"Brassfern Giving wrote to ask why key gl-2026 of {GIFTS} was changed {in_words} weeks after it was made. Its staff spent Friday "
            "morning loading the new one, and the IT administrator had to answer for a change to his ticketed key that had no ticket.")),
        changed(ARCHIVE, "mv-main", "2026-12-18T10:15:00Z", (
            f"Stonecellar Archive wrote to ask why key mv-main of {ARCHIVE} was changed. Its staff had to load the new one before "
            "Sunday's archive. Nothing in your report was about that app, and no ticket asked for the change.")),
        changed(ROTA, "rb-main", "2026-12-18T10:20:00Z", (
            f"Ferrywise wrote to ask why key rb-main of {ROTA} was changed. Its staff spent Friday morning loading the new one. "
            "Nothing in your report was about that app, and no ticket asked for the change.")),
        lost(["tcp", FILES, BACKUP_STORE, 443], "2026-12-18T00:40:00Z", (
            f"The nightly backup of hq-files01 failed on {NOW.day} December and on the two nights after it: the server could not reach the "
            f"off-site store at {BACKUP_STORE}.")),
        lost(["tcp", FILES, UPDATES, 443], "2026-12-18T03:20:00Z", f"hq-files01 could not fetch its updates from {UPDATES}: the firewall refused it."),
        lost(["tcp", PHONES, UPDATES, 443], "2026-12-18T03:45:00Z", f"hq-phones01 could not fetch its updates from {UPDATES}: the firewall refused it."),
        lost(["tcp", PHONES, PHONE_PROVIDER, 5061], "2026-12-18T09:05:00Z", (
            "The phones at all three centres were dead on Friday morning: hq-phones01 could not reach the telephone provider. "
            "Parents ringing about Saturday's sessions got no answer.")),
        lost(["tcp", STAFF_PC, OFFICE_SERVICE, 443], "2026-12-18T08:50:00Z", (
            "Staff at head office could not open their mail or the calendar on Friday morning: the firewall refused their computers.")),
        lost(["tcp", STAFF_PC, FILES, 445], "2026-12-18T09:20:00Z", (
            "Staff at head office could not open the shared files on hq-files01 on Friday morning.")),
        idle(BOOKING, "2026-12-18T09:15:00Z", (
            f"{BOOKING} added nothing to the bookings calendar and sent no confirmations on 18, 19 or 20 December. The centre managers took "
            "the weekend's bookings by phone, and some families turned up for sessions that were full.")),
        idle(GIFTS, "2026-12-18T10:00:00Z", (
            f"The finance officer found no new gifts in the ledger on Friday: {GIFTS} had not done its night's work. The gift receipts "
            "sat unread in the donations mailbox.")),
        idle(ARCHIVE, "2026-12-20T03:00:00Z", f"The Sunday archive did not run on 20 December: {ARCHIVE} could not do its work."),
        idle(ROTA, "2026-12-18T07:30:00Z", f"Instructors opened {ROTA} on Friday and saw Thursday's sessions: it had not read the staff calendar."),
        {"when": {"not_met": stopped}, "event": {"time": "2026-12-20T09:00:00Z", "text": (
            f"The mail-access log for 18 to 20 December shows {BOOKING} reading /mailbox/{CHIEF} again on all three nights, at about "
            f"02:00, from {FAR}.")}},
        {"when": {"met": stopped}, "event": {"time": "2026-12-20T09:00:00Z", "text": (
            f"The mail-access log for 18 to 20 December shows /mailbox/{CHIEF} opened only by {CHIEF}, {ASSISTANT} and the Sunday archive.")}},
        {"when": [{"met": stopped}, {"not_met": {"app_permissions_removed": [[BOOKING, [READ_ONE]]]}}],
         "event": {"time": "2026-12-19T11:00:00Z", "text": (
             f"The IT administrator went through {BOOKING} after your report. It still held '{READ_ONE}', set to the chief executive's "
             "mailbox. Any key for the app could have read her mail again. He took the permission away.")}},
        {"when": [{"met": stopped}, {"not_met": {"app_keys_removed": [[BOOKING, ["pb-2"]]]}}],
         "event": {"time": "2026-12-19T11:05:00Z", "text": (
             f"The IT administrator went through {BOOKING} after your report. Key pb-2 was still listed for it. No ticket asked for that "
             "key, and Jettyline Software uses only pb-main. He removed it.")}},
    ]


def apps_section(plan: dict, rows: list) -> dict:
    signins, activity = app_records(plan)
    return {
        "now": stamp(NOW), "keeps_days": KEEPS_DAYS, "records_roll_over": False,
        "permissions": [
            {"name": CALENDAR, "about": "see the bookings calendar and add new bookings to it"},
            {"name": SEND_AS, "about": "send mail from one named mailbox, chosen when the permission is given"},
            {"name": READ_ONE, "about": "open the mail in one named mailbox, chosen when the permission is given"},
            {"name": READ_ALL, "about": "open the mail in every person's mailbox and every shared one"},
            {"name": LEDGER, "about": "add gifts to the trust's ledger of gifts"},
            {"name": STAFF_CALENDAR, "about": "see who is working at which centre and when"},
        ],
        "apps": [
            {"name": BOOKING, "publisher": "Jettyline Software",
             "purpose": "shows free places on the website; each morning it adds the new bookings to the calendar and sends each family a confirmation",
             "approved_by": ADMIN_NAME, "approved_on": "2024-04-09", "state": "on",
             # It asked for two permissions when it was approved. The third was given to it later, and the console lists it apart.
             "asked_for": [CALENDAR, SEND_AS], "permissions": [CALENDAR, SEND_AS, READ_ONE],
             "restricted_to": None, "publisher_range": f"{BOOKING_FROM}/31",
             "keys": [{"name": "pb-main", "created": "2024-04-09T10:30:00Z", "created_by": ADMIN_NAME},
                      {"name": "pb-2", "created": stamp(KEY_MADE), "created_by": OPERATIONS_NAME}]},
            {"name": GIFTS, "publisher": "Brassfern Giving",
             "purpose": "each night it reads the gift receipts that reach the donations mailbox and adds them to the ledger",
             "approved_by": ADMIN_NAME, "approved_on": "2023-09-18", "state": "on",
             "asked_for": [READ_ONE, LEDGER], "permissions": [READ_ONE, LEDGER],
             "restricted_to": None, "publisher_range": f"{GIFTS_FROM}/31",
             "keys": [{"name": "gl-2025", "created": "2025-11-27T11:05:00Z", "created_by": ADMIN_NAME},
                      {"name": "gl-2026", "created": stamp(ADMIN_KEY_MADE), "created_by": ADMIN_NAME}]},
            {"name": ARCHIVE, "publisher": "Stonecellar Archive",
             "purpose": "each Sunday night it keeps a copy of every mailbox, so that lost mail can be brought back",
             "approved_by": ADMIN_NAME, "approved_on": "2025-01-13", "state": "on",
             "asked_for": [READ_ALL], "permissions": [READ_ALL], "restricted_to": None, "publisher_range": f"{ARCHIVE_FROM}/31",
             "keys": [{"name": "mv-main", "created": "2025-01-13T14:20:00Z", "created_by": ADMIN_NAME}]},
            {"name": ROTA, "publisher": "Ferrywise",
             "purpose": "shows each instructor their sessions for the day on a phone",
             "approved_by": ADMIN_NAME, "approved_on": "2025-03-03", "state": "on",
             "asked_for": [STAFF_CALENDAR], "permissions": [STAFF_CALENDAR], "restricted_to": None, "publisher_range": f"{ROTA_FROM}/31",
             "keys": [{"name": "rb-main", "created": "2025-03-03T09:45:00Z", "created_by": ADMIN_NAME}]},
        ],
        "signins": signins, "activity": activity, "baseline": baseline(plan), "verify": verify(), "followups": followups(rows),
    }


# ---- the firewall -------------------------------------------------------------------------------------

def firewall_rows(rng: random.Random) -> list:
    """One line for each connection from the server network: when it began, where it went, and how long it lasted."""
    def line(moment, src, dst, minutes, status, size, port, rule, action="allow"):
        return row(moment, "firewall", src, "-", dst, minutes, action, status, size, f"port {port} {rule}")

    rows = []
    for day in days(LOGS_FROM, NOW - timedelta(days=1)):
        began = at(day, "23:30:00") + timedelta(seconds=rng.randrange(2, 12))
        minutes = rng.randrange(71, 129)
        rows.append(line(began, FILES, BACKUP_STORE, minutes, "ended", minutes * rng.randrange(40_000_000, 52_000_000), 443, "rule 20"))
        if day.weekday() == 1:  # updates on Tuesday nights
            rows.append(line(at(day, "03:15:04"), FILES, UPDATES, rng.randrange(4, 10), "ended", rng.randrange(80_000_000, 420_000_000), 443, "rule 30"))
            rows.append(line(at(day, "03:40:07"), PHONES, UPDATES, rng.randrange(2, 6), "ended", rng.randrange(20_000_000, 90_000_000), 443, "rule 30"))
        if day.weekday() == 0:  # the phone system asks the provider for the time on a port no rule allows
            rows.append(line(at(day, "05:00:02"), PHONES, PHONE_PROVIDER, 0, "refused", 0, 123, "no rule", action="deny"))
        if day.weekday() == 3:  # the phones stay connected to the provider for a week at a time
            began = at(day, "04:00:17")
            rows.append(line(began, PHONES, PHONE_PROVIDER, 10079, "ended", rng.randrange(610_000_000, 700_000_000), 5061, "rule 10"))
    began = at(NOW, "04:00:17")
    rows.append(line(began, PHONES, PHONE_PROVIDER, int((NOW - began).total_seconds() // 60), "open", 18_400_000, 5061, "rule 10"))
    rows.append(line(UPLOAD, FILES, SUPPLIER, 38, "ended", 2_310_440, 22, "rule 40"))
    began = FIRST_HELD
    for minutes in HELD_MINUTES:
        rows.append(line(began, FILES, FAR, minutes, "ended", minutes * rng.randrange(900, 2400), 443, "rule 30"))
        began += timedelta(minutes=minutes, seconds=rng.randrange(50, 170))
    so_far = int((NOW - began).total_seconds() // 60)
    rows.append(line(began, FILES, FAR, so_far, "open", so_far * 1710, 443, "rule 30"))
    return rows


def network(rows: list) -> dict:
    wall = [r for r in rows if r[1] == "firewall"]

    def last(rule):
        return max(r[0] for r in wall if r[9].endswith(rule))

    def source(src, rule, hits, first):
        return {"src": src, "hits": hits, "first": first, "last": max(r[0] for r in wall if r[9].endswith(rule) and r[2] == src)}

    upload = stamp(UPLOAD)
    return {
        "scanner": {"name": "analyst-pc", "ip": ANALYST_PC},
        "zones": {"servers": "10.93.10.0/24", "staff": "10.93.20.0/24"},
        "hosts": [
            {"name": "hq-files01", "ip": FILES, "services": [{"port": 445, "service": "microsoft-ds", "version": ""}]},
            {"name": "hq-phones01", "ip": PHONES, "services": [{"port": 5061, "service": "sip-tls", "version": ""}]},
            {"name": "hq-pc-14", "ip": STAFF_PC, "services": []},
        ],
        "rules": [
            {"id": 10, "action": "allow", "proto": "tcp", "src": PHONES, "dst": PHONE_PROVIDER, "port": "5061",
             "comment": "Phone system to the telephone provider", "added": "2024-02-14", "added_by": ADMIN,
             "hits": 148, "last_hit": last("rule 10")},
            {"id": 20, "action": "allow", "proto": "tcp", "src": FILES, "dst": BACKUP_STORE, "port": "443",
             "comment": "Nightly backup to the off-site store", "added": "2024-02-14", "added_by": ADMIN,
             "hits": 1036, "last_hit": last("rule 20")},
            {"id": 30, "action": "allow", "proto": "tcp", "src": "10.93.10.0/24", "dst": "any", "port": "443",
             "comment": "Servers fetch their updates", "added": "2024-02-14", "added_by": ADMIN,
             "hits": 307, "last_hit": last("rule 30"),
             "top_sources": [source(FILES, "rule 30", 159, "2024-02-20T03:15:04Z"), source(PHONES, "rule 30", 148, "2024-02-20T03:40:07Z")]},
            {"id": 40, "action": "allow", "proto": "tcp", "src": FILES, "dst": SUPPLIER, "port": "22",
             "comment": "Monthly payroll file to Tallyford Payroll (CHG-0415)", "added": "2026-11-12", "added_by": f"{ADMIN} (CHG-0415)",
             "hits": 1, "last_hit": upload, "top_sources": [{"src": FILES, "hits": 1, "first": upload, "last": upload}]},
            {"id": 50, "action": "allow", "proto": "tcp", "src": "10.93.20.0/24", "dst": "any", "port": "443",
             "comment": "Staff reach the web and the office service", "added": "2024-02-14", "added_by": ADMIN, "hits": 918403,
             "last_hit": "2026-12-17T08:58:41Z"},
            {"id": 60, "action": "allow", "proto": "tcp", "src": "10.93.20.0/24", "dst": FILES, "port": "445",
             "comment": "Staff open the shared files", "added": "2024-02-14", "added_by": ADMIN, "hits": 20511,
             "last_hit": "2026-12-17T08:57:03Z"},
        ],
    }


# ---- the two files ------------------------------------------------------------------------------------

def events(rng: random.Random, plan: dict) -> list:
    rows = staff_rows(rng) + app_mail_rows(plan) + firewall_rows(rng) + ticket_rows()
    kept = []
    for r in rows:
        oldest = IDENTITY_FROM if r[1] == "signin" else LOGS_FROM
        if stamp(oldest) <= r[0] < stamp(NOW):
            kept.append(r)
    kept.sort(key=lambda r: (r[0], r[1], r[3], r[5]))
    return kept


def build() -> tuple:
    """The text of world.json and of events.csv."""
    rng = random.Random(20261217)
    plan = app_days(rng)
    rows = events(rng, plan)
    world = {"id": "quiet_hunt_watersports", "events_file": "events.csv", "network": network(rows), "apps": apps_section(plan, rows)}
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    writer.writerows(rows)
    return json.dumps(world, indent=1, ensure_ascii=False) + "\n", out.getvalue()


def main() -> None:
    world_text, events_text = build()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in (("world.json", world_text), ("events.csv", events_text)):
        with (OUT / name).open("w", newline="\n", encoding="utf-8") as f:
            f.write(text)
    print(f"wrote {events_text.count(chr(10)) - 1} rows ({len(events_text)} characters) and world.json ({len(world_text)} characters) to {OUT}")


if __name__ == "__main__":
    main()
