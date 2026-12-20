"""Generate data/worlds/alert_queue_vets/events.csv: the SIEM behind the alert queue lab.

Deterministic (seeded): running it twice produces the same file. The output is
committed, so students and instructors all see identical events. The alerts in
world.json are written by hand; tests/lab/test_alerts_content.py checks that
every number and time in them agrees with the rows this script writes.

Run from the repo root:  python scripts/gen_world_alert_queue_vets.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "alert_queue_vets" / "events.csv"

SIGNIN = "signin.kestrelvale.example"
MAIL = "mail.kestrelvale.example"
RECORDS = "records.kestrelvale.example"
JOBS = "sched.kestrelvale.example"
WEB = "www.kestrelvale.example"

WIN = "Mozilla/5.0 (Windows NT 10.0)"
MAC = "Mozilla/5.0 (Macintosh)"
LINUX = "Mozilla/5.0 (X11; Linux x86_64)"
SCHED = "scheduler/2.4"

SPRAY_IP = "203.0.113.77"
TRAVEL_IP = "198.51.100.24"
JOB_IP = "10.20.1.15"

# Staff accounts and the desk each one normally signs in from. Accounts with MFA off sign in with a password only.
DESKS = {
    "a.brennan": "10.20.1.31", "b.castillo": "10.20.2.21", "c.dunmore": "10.20.3.41", "e.fairweather": "10.20.3.42",
    "f.goh": "10.20.4.11", "g.ellison": "10.20.4.12", "h.iqbal": "10.20.2.22", "l.kowalski": "10.20.3.43",
    "m.osei": "10.20.1.44", "n.lindgren": "10.20.4.13", "p.moreau": "10.20.2.23", "s.nakamura": "10.20.3.44",
    "w.quigley": "10.20.1.32", "y.rahman": "10.20.4.14",
    "i.lund": "10.20.2.24", "u.serrano": "10.20.3.45", "q.hart": "10.20.4.15", "v.adler": "10.20.1.33",
    "x.borg": "10.20.2.25", "z.keane": "10.20.3.46", "e.pryce": "10.20.6.40", "s.okafor": "10.20.1.50",
    "d.adeyemi": "10.20.1.21", "j.mwangi": "10.20.3.31", "r.haldane": "10.20.2.14", "t.varga": "10.20.3.12",
    "k.jansen": "10.20.5.22",
}
NO_MFA = {"m.osei", "c.dunmore", "w.quigley"}
# The order the spray goes through the accounts: m.osei last, so the attempt that works is the last one.
SPRAYED = ["a.brennan", "b.castillo", "c.dunmore", "e.fairweather", "f.goh", "g.ellison", "h.iqbal", "l.kowalski",
           "n.lindgren", "p.moreau", "s.nakamura", "w.quigley", "y.rahman", "m.osei"]
# People who read client records in the ordinary way this morning (vets, nurses, reception), never near the threshold.
READERS = ["c.dunmore", "e.fairweather", "l.kowalski", "s.nakamura", "u.serrano", "z.keane", "b.castillo", "h.iqbal",
           "p.moreau", "x.borg", "j.mwangi", "k.jansen"]
VISITORS = ["203.0.113.9", "203.0.113.204", "198.51.100.47", "198.51.100.163", "192.0.2.61", "192.0.2.230"]
PUBLIC_PAGES = ["/", "/opening-hours", "/emergency", "/book", "/our-vets", "/pet-insurance", "/contact"]
MISSING_PAGES = ["/backup.zip", "/admin/", "/old/", "/config.bak", "/.git/config", "/db.sql", "/test/", "/upload/",
                 "/site.tar.gz", "/phpinfo", "/private/", "/staff/login.old"]

DAY = "2026-11-10"
MONDAY = "2026-11-09"
END = "2026-11-10T09:20:00Z"


def t(day: str, hms: str) -> str:
    return f"{day}T{hms}Z"


def at(start: datetime, seconds: int) -> str:
    return (start + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def signin(ts, ip, user, status, agent, rows):
    rows.append((ts, "auth", ip, user, SIGNIN, "/signin", "password", status, "0", agent))


def mfa(ts, ip, user, agent, rows):
    rows.append((ts, "auth", ip, user, SIGNIN, "/signin/mfa", "mfa", "success", "0", agent))


def story() -> list[tuple]:
    """The rows every alert in the queue rests on."""
    rows: list[tuple] = []
    # Monday afternoon: t.varga sets an auto-reply before she leaves for the congress.
    signin(t(MONDAY, "16:55:12"), "10.20.3.12", "t.varga", "success", MAC, rows)
    mfa(t(MONDAY, "16:55:20"), "10.20.3.12", "t.varga", MAC, rows)
    rows.append((t(MONDAY, "17:40:03"), "mail", "10.20.3.12", "t.varga", MAIL, "/settings/auto-reply?until=2026-11-13&note=away-at-the-small-animal-congress",
                 "auto_reply_on", "success", "0", MAC))

    # The scheduler's own log: the nightly backup every night, the reminder job every Tuesday at 06:00.
    first = datetime(2026, 10, 13)
    reminders = {"2026-10-13": 118, "2026-10-20": 121, "2026-10-27": 119, "2026-11-03": 122, "2026-11-10": 120}
    for n in range(29):
        day = (first + timedelta(days=n)).strftime("%Y-%m-%d")
        rows.append((t(day, "02:00:00"), "jobs", "10.20.1.16", "svc_backup", JOBS, "/jobs/nightly-backup", "run", "success", "0", SCHED))
        if day in reminders:
            rows.append((t(day, "06:00:00"), "jobs", JOB_IP, "d.adeyemi", JOBS, f"/jobs/weekly-vaccination-reminders?records={reminders[day]}",
                         "run", "success", "0", SCHED))
    rows.append((t("2026-11-01", "03:00:00"), "jobs", JOB_IP, "d.adeyemi", JOBS, "/jobs/monthly-statements", "run", "success", "0", SCHED))

    # A-101: the emergency hospital's night vet signs in before 06:00.
    signin(t(DAY, "05:52:14"), "10.20.5.22", "k.jansen", "success", WIN, rows)
    mfa(t(DAY, "05:52:21"), "10.20.5.22", "k.jansen", WIN, rows)

    # A-102: this Tuesday's run of the reminder job reads 120 client records.
    rows.append((t(DAY, "06:00:02"), "records", JOB_IP, "d.adeyemi", RECORDS, "/signin", "signin", "success", "0", SCHED))
    start = datetime(2026, 11, 10, 6, 0, 5)
    for i in range(120):
        rows.append((at(start, i * 420 // 119), "records", JOB_IP, "d.adeyemi", RECORDS, f"/clients/C-{20100 + i * 7}", "read",
                     "success", str(2100 + (i * 37) % 900), SCHED))

    # A-103: j.mwangi mistypes her password five times at her own desk, then gets it right.
    for hms in ("06:44:10", "06:44:52", "06:45:40", "06:46:31", "06:47:30"):
        signin(t(DAY, hms), "10.20.3.31", "j.mwangi", "failure", WIN, rows)
    signin(t(DAY, "06:48:02"), "10.20.3.31", "j.mwangi", "success", WIN, rows)
    mfa(t(DAY, "06:48:10"), "10.20.3.31", "j.mwangi", WIN, rows)

    # A-104: r.haldane at reception is locked out after six failures in half an hour; the help desk unlocks the account.
    for hms in ("06:40:10", "06:45:30", "06:51:02", "06:56:15", "07:00:40", "07:04:40"):
        signin(t(DAY, hms), "10.20.2.14", "r.haldane", "failure", WIN, rows)
    rows.append((t(DAY, "07:04:41"), "auth", "10.20.2.14", "r.haldane", SIGNIN, "/signin", "lockout", "locked", "0", WIN))
    rows.append((t(DAY, "07:27:00"), "auth", "10.20.1.50", "s.okafor", SIGNIN, "/admin/unlock?account=r.haldane", "unlock", "success", "0", WIN))
    signin(t(DAY, "07:28:10"), "10.20.2.14", "r.haldane", "success", WIN, rows)
    mfa(t(DAY, "07:28:18"), "10.20.2.14", "r.haldane", WIN, rows)

    # A-105: t.varga signs in from the congress: her own laptop, MFA approved, no failures.
    signin(t(DAY, "07:08:20"), TRAVEL_IP, "t.varga", "success", MAC, rows)
    mfa(t(DAY, "07:08:34"), TRAVEL_IP, "t.varga", MAC, rows)
    rows.append((t(DAY, "07:09:10"), "mail", TRAVEL_IP, "t.varga", MAIL, "/inbox", "read", "success", "48210", MAC))
    rows.append((t(DAY, "07:12:40"), "records", TRAVEL_IP, "t.varga", RECORDS, "/signin", "signin", "success", "0", MAC))
    rows.append((t(DAY, "07:13:05"), "records", TRAVEL_IP, "t.varga", RECORDS, "/clients/C-31877", "read", "success", "3320", MAC))
    rows.append((t(DAY, "07:14:12"), "records", TRAVEL_IP, "t.varga", RECORDS, "/clients/C-31902", "read", "success", "2890", MAC))

    # A-106 and A-107: one outside address tries three passwords on each of 14 accounts. The last attempt works.
    start = datetime(2026, 11, 10, 6, 58, 5)
    attempt = 0
    for round_ in range(3):
        for user in SPRAYED:
            if round_ == 2 and user == "m.osei":
                signin(at(start, attempt * 25), SPRAY_IP, user, "success", LINUX, rows)
            else:
                signin(at(start, attempt * 25), SPRAY_IP, user, "failure", LINUX, rows)
            attempt += 1

    # A-108: a reception computer's antivirus definitions are three days old; they update five minutes later.
    rows.append((t(DAY, "07:21:00"), "endpoint", "10.20.2.30", "-", "RECEP-02", "/av/definitions?age=3-days", "av_check", "stale", "0", "endpoint-agent/7.2"))
    rows.append((t(DAY, "07:26:40"), "endpoint", "10.20.2.30", "-", "RECEP-02", "/av/definitions?age=0-days", "av_update", "success", "0", "endpoint-agent/7.2"))

    # A-109: a forwarding rule on m.osei's mailbox, made from the address that signed in as her.
    rows.append((t(DAY, "07:16:02"), "mail", SPRAY_IP, "m.osei", MAIL, "/inbox", "read", "success", "61204", LINUX))
    rows.append((t(DAY, "07:22:40"), "mail", SPRAY_IP, "m.osei", MAIL, "/rules/new?forward-to=ledger-copies@quickpost-mail.example&match=invoice",
                 "new_rule", "success", "0", LINUX))

    # A-110 and A-113: the same address signs in to the records system as m.osei and reads 140 client records.
    rows.append((t(DAY, "07:31:05"), "records", SPRAY_IP, "m.osei", RECORDS, "/signin", "signin", "success", "0", LINUX))
    start = datetime(2026, 11, 10, 7, 33, 2)
    for i in range(140):
        rows.append((at(start, i * 1080 // 139), "records", SPRAY_IP, "m.osei", RECORDS, f"/clients/C-{30001 + i * 11}", "read",
                     "success", str(2400 + (i * 53) % 1100), LINUX))

    # A-111: one outside address asks the public website for pages that are not there.
    start = datetime(2026, 11, 10, 7, 30, 0)
    for i in range(48):
        rows.append((at(start, i * 470 // 47), "web", "192.0.2.150", "-", WEB, MISSING_PAGES[i % len(MISSING_PAGES)], "get", "404", "312", LINUX))

    # A-112: a message from a look-alike domain is delivered to six people.
    for n, user in enumerate(["i.lund", "u.serrano", "q.hart", "v.adler", "x.borg", "z.keane"]):
        rows.append((t(DAY, f"07:40:{12 + n * 2:02d}"), "mail", "192.0.2.88", user, MAIL, "/inbound?from=payroll@kestrelvale-staff.example",
                     "deliver", "delivered", "18340", "-"))

    # A-114 to A-118: machines and services.
    rows.append((t(DAY, "08:05:20"), "endpoint", "10.20.6.41", "e.pryce", "XRAY-02", "/usb/connect?device=imaging-plate-reader", "usb_connect", "allowed", "0", "endpoint-agent/7.2"))
    rows.append((t(DAY, "08:12:00"), "proxy", "10.20.6.40", "e.pryce", "referrals.harbourview-specialists.example", "/upload/case-55120", "upload", "success", "943718400", WIN))
    rows.append((t(DAY, "08:25:00"), "endpoint", "10.20.1.60", "-", "FILES-01", "/disk/D?used=91%", "disk_check", "warning", "0", "endpoint-agent/7.2"))
    rows.append((t(DAY, "08:33:00"), "mail", "10.20.1.70", "reception.ashcombe", MAIL, "/quota?used=99%", "quota", "full", "0", "-"))
    rows.append((t(DAY, "08:40:00"), "endpoint", "10.20.1.80", "-", RECORDS, "/cert?expires=2026-11-22", "cert_check", "expiring", "0", "endpoint-agent/7.2"))

    # m.osei herself arrives at 08:40 and signs in from her desk.
    signin(t(DAY, "08:40:31"), "10.20.1.44", "m.osei", "success", WIN, rows)
    rows.append((t(DAY, "08:41:02"), "mail", "10.20.1.44", "m.osei", MAIL, "/inbox", "read", "success", "57110", WIN))
    return rows


def noise(rng: random.Random) -> list[tuple]:
    """An ordinary morning: staff sign in at their desks, read mail and client records; the public visits the website."""
    rows: list[tuple] = []
    for user in ["a.brennan", "b.castillo", "e.fairweather", "f.goh", "g.ellison", "h.iqbal", "l.kowalski", "n.lindgren",
                 "p.moreau", "s.nakamura", "y.rahman", "i.lund", "u.serrano", "q.hart", "v.adler", "x.borg", "z.keane",
                 "e.pryce", "s.okafor", "d.adeyemi", "c.dunmore", "w.quigley"]:
        start = datetime(2026, 11, 10, 7, 45) + timedelta(seconds=rng.randrange(75 * 60))
        agent = rng.choice([WIN, WIN, MAC])
        if rng.random() < 0.2:  # an ordinary typing mistake
            signin(start.strftime("%Y-%m-%dT%H:%M:%SZ"), DESKS[user], user, "failure", agent, rows)
            start += timedelta(seconds=rng.randrange(20, 60))
        signin(start.strftime("%Y-%m-%dT%H:%M:%SZ"), DESKS[user], user, "success", agent, rows)
        if user not in NO_MFA:
            mfa((start + timedelta(seconds=8)).strftime("%Y-%m-%dT%H:%M:%SZ"), DESKS[user], user, agent, rows)
        for _ in range(rng.randrange(1, 4)):
            later = start + timedelta(seconds=rng.randrange(60, 3000))
            rows.append((later.strftime("%Y-%m-%dT%H:%M:%SZ"), "mail", DESKS[user], user, MAIL, "/inbox", "read", "success",
                         str(rng.randrange(20000, 90000)), agent))
    for user in READERS:
        # Day staff start at 07:50; the night vet is already at work; j.mwangi starts once she has signed in at 06:48.
        base = {"k.jansen": datetime(2026, 11, 10, 6, 0), "j.mwangi": datetime(2026, 11, 10, 6, 49)}.get(user, datetime(2026, 11, 10, 7, 50))
        start = base + timedelta(seconds=rng.randrange(40 * 60))
        rows.append((start.strftime("%Y-%m-%dT%H:%M:%SZ"), "records", DESKS[user], user, RECORDS, "/signin", "signin", "success", "0", WIN))
        for _ in range(rng.randrange(6, 16)):
            start += timedelta(seconds=rng.randrange(60, 400))
            rows.append((start.strftime("%Y-%m-%dT%H:%M:%SZ"), "records", DESKS[user], user, RECORDS,
                         f"/clients/C-{rng.randrange(10000, 39999)}", rng.choice(["read", "read", "read", "update"]), "success",
                         str(rng.randrange(1800, 4200)), WIN))
    for _ in range(70):
        ts = datetime(2026, 11, 10, 6, 0) + timedelta(seconds=rng.randrange(3 * 3600 + 15 * 60))
        rows.append((ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "web", rng.choice(VISITORS), "-", WEB, rng.choice(PUBLIC_PAGES), "get", "200",
                     str(rng.randrange(4000, 90000)), rng.choice([WIN, MAC, "Mozilla/5.0 (Mobile)"])))
    return rows


def main() -> None:
    rng = random.Random(1110)
    rows = story() + [row for row in noise(rng) if row[0] < END]  # the SIEM is read at 09:20
    rows.sort(key=lambda r: (r[0], r[1], r[3]))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
