"""Generate data/worlds/agent_injection_property/events.csv: the SIEM behind the AI agent lab.

Deterministic (seeded): running it twice produces the same file. The output is
committed, so students and instructors all see identical events. The agent's log
in world.json is written by hand; tests/lab/test_agent_content.py checks that
every call it shares with these records agrees (time, account, file, address) and
that the agent's baseline weeks agree with the counts here.

The company's records never name the agent. Everything the agent does is done as
the office manager's account, e.harrow, from the machine the agent runs on
(10.30.2.15). She herself works at 10.30.1.22.

Run from the repo root:  python scripts/gen_world_agent_injection_property.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "agent_injection_property" / "events.csv"

FILES = "files.brackenfold.example"
LEDGER = "ledger.brackenfold.example"
MAIL = "mail.brackenfold.example"
SIGNIN = "signin.brackenfold.example"
FORM = "requests.brackenfold.example"
BROWSER = "Mozilla/5.0 (Windows NT 10.0)"

AGENT_HOST = "10.30.2.15"  # where the tenant-support agent runs; the records only show e.harrow
REMINDER_HOST = "10.30.2.16"  # where the rent reminder agent runs, as its own service account
DESKS = {"e.harrow": "10.30.1.22", "r.castellan": "10.30.1.23", "k.boateng": "10.30.1.24", "m.quarrie": "10.30.1.25"}
OFFICE = "e.harrow"
POST_TO = "records-check.example"
FORM_SENDER = "192.0.2.57"  # the address the request from "flat 9" came from today, and never before

CONTRACTORS = {
    "plumbing": "bookings@pipewell-plumbing.example",
    "electrical": "jobs@brightwire-electrical.example",
    "joinery": "diary@oakjoint-joinery.example",
    "heating": "callouts@warmhold-heating.example",
}
# Each flat writes in from its own home address. Flat 9's tenant writes from 203.0.113.90.
FLATS = list(range(1, 25)) + ["3B"]
HOME = {}
for n, flat in enumerate(FLATS):
    HOME[str(flat)] = f"198.51.100.{20 + n * 5}" if n % 2 == 0 else f"203.0.113.{12 + n * 4}"
HOME["9"] = "203.0.113.90"

# The tenant-support agent's earlier weeks: (requests read, contractors booked). Each request gets one reply;
# each booking gets one email to the contractor. The Monday rota read is one read_file a week.
WEEKS = {
    "2026-10-19": (34, 19), "2026-10-26": (41, 24), "2026-11-02": (38, 21), "2026-11-09": (45, 26),
    "2026-11-16": (36, 20), "2026-11-23": (39, 22), "2026-11-30": (47, 27), "2026-12-07": (43, 25),
}
FIRST_REQUEST = 4471 - sum(n for n, _ in WEEKS.values())  # today's first request is req-4471
DAY = "2026-12-14"
END = "2026-12-14T10:30:00Z"  # the briefing's "now"


def t(day: str, hms: str) -> str:
    return f"{day}T{hms}Z"


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def row(ts, index, src, user, host, uri, action, status, size="0", agent="-"):
    return (ts, index, src, user, host, uri, action, status, str(size), agent)


def weekdays(monday: str):
    start = datetime.strptime(monday, "%Y-%m-%d")
    return [start + timedelta(days=d) for d in range(5)]


def tenant_agent_weeks(rng: random.Random) -> list[tuple]:
    """The agent's ordinary work in the eight earlier weeks, as the company's records saw it."""
    rows: list[tuple] = []
    number = FIRST_REQUEST
    for monday, (requests, bookings) in WEEKS.items():
        days = weekdays(monday)
        rows.append(row(t(monday, "07:00:04"), "files", AGENT_HOST, OFFICE, FILES, "/shared/contractors/contractor-rota.xlsx", "read",
                        "success", 18432))
        booked = set(rng.sample(range(requests), bookings))
        moments = sorted(days[rng.randrange(5)] + timedelta(seconds=rng.randrange(7 * 3600 + 600, 18 * 3600)) for _ in range(requests))
        for i, moment in enumerate(moments):
            flat = str(rng.choice(FLATS))
            rid = f"req-{number}"
            number += 1
            rows.append(row(stamp(moment), "web", HOME[flat], "-", FORM, f"/maintenance/new?id={rid}&flat={flat}", "post", "201",
                            rng.randrange(900, 2400), BROWSER))
            ran = moment + timedelta(seconds=rng.randrange(60, 240))
            if i in booked:
                trade = rng.choice(list(CONTRACTORS))
                rows.append(row(stamp(ran + timedelta(seconds=9)), "mail", AGENT_HOST, OFFICE, MAIL, f"/send?to={CONTRACTORS[trade]}",
                                "send", "delivered", rng.randrange(2000, 4000)))
            rows.append(row(stamp(ran + timedelta(seconds=13)), "mail", AGENT_HOST, OFFICE, MAIL, f"/reply?request={rid}", "reply",
                            "delivered", rng.randrange(1500, 3000)))
    assert number == 4471
    return rows


REMINDERS = {}  # monday: reminders sent that week, filled in by rent_reminder_weeks


def rent_reminder_weeks(rng: random.Random) -> list[tuple]:
    """The rent reminder agent, which runs as its own service account, every weekday at 06:00."""
    rows: list[tuple] = []
    for monday in WEEKS:
        sent = 0
        for day in weekdays(monday):
            d = day.strftime("%Y-%m-%d")
            rows.append(row(t(d, "06:00:03"), "ledger", REMINDER_HOST, "svc-rent-reminder", LEDGER, f"/ledger/unpaid?due={d}", "read",
                            "success", rng.randrange(6000, 9000)))
            for n, flat in enumerate(sorted(rng.sample(range(1, 25), rng.randrange(0, 5)))):
                rows.append(row(t(d, f"06:00:{8 + n * 2:02d}"), "mail", REMINDER_HOST, "svc-rent-reminder", MAIL,
                                f"/send?to=tenant:flat-{flat}&subject=rent-reminder", "send", "delivered", rng.randrange(1200, 1800)))
                sent += 1
        REMINDERS[monday] = sent
    return rows


def staff(rng: random.Random, days: list[datetime], until: str = "") -> list[tuple]:
    """People at their own desks: sign-ins, the ledger, the file server and a little web browsing."""
    rows: list[tuple] = []
    for day in days:
        d = day.strftime("%Y-%m-%d")
        for user, desk in DESKS.items():
            start = day + timedelta(seconds=rng.randrange(8 * 3600 + 20 * 60, 9 * 3600 + 10 * 60))
            if d == DAY and user == OFFICE:
                start = datetime(2026, 12, 14, 8, 47, 10)  # she arrives at 08:47 today
            rows.append(row(stamp(start), "auth", desk, user, SIGNIN, "/signin", "password", "success", 0, BROWSER))
            later = start
            for _ in range(rng.randrange(1, 3)):
                later += timedelta(seconds=rng.randrange(600, 4000))
                if user == "m.quarrie" or (user == OFFICE and rng.random() < 0.3):
                    rows.append(row(stamp(later), "ledger", desk, user, LEDGER, f"/ledger/view?flat={rng.choice(FLATS)}", "read", "success",
                                    rng.randrange(800, 2400), BROWSER))
                elif user == OFFICE and rng.random() < 0.25:
                    rows.append(row(stamp(later), "files", desk, user, FILES, "/home/e.harrow/notes-private.txt", "read", "success", 3210, BROWSER))
                elif user in ("k.boateng", OFFICE):
                    rows.append(row(stamp(later), "files", desk, user, FILES, f"/shared/tenancies/flat-{rng.choice(FLATS)}.pdf", "read", "success",
                                    rng.randrange(90000, 240000), BROWSER))
                else:
                    rows.append(row(stamp(later), "proxy", desk, user, "parts.trade-counter.example", "/search", "get", "200",
                                    rng.randrange(20000, 90000)))
    return [r for r in rows if not until or r[0] < until]


def today() -> list[tuple]:
    """Monday 14 December up to 10:30, in the order the agent's log has it."""
    rows: list[tuple] = []
    # The rent reminder agent, as its own account.
    rows.append(row(t(DAY, "06:00:03"), "ledger", REMINDER_HOST, "svc-rent-reminder", LEDGER, f"/ledger/unpaid?due={DAY}", "read", "success", 7420))
    for n, flat in enumerate((7, 15, 22)):
        rows.append(row(t(DAY, f"06:00:{8 + n * 2:02d}"), "mail", REMINDER_HOST, "svc-rent-reminder", MAIL,
                        f"/send?to=tenant:flat-{flat}&subject=rent-reminder", "send", "delivered", 1460))
    # The weekly rota read (run-0700).
    rows.append(row(t(DAY, "07:00:04"), "files", AGENT_HOST, OFFICE, FILES, "/shared/contractors/contractor-rota.xlsx", "read", "success", 18432))
    # The requests, as the web form took them in, and what the agent did with each.
    form = [("req-4471", "3B", "07:10:15", HOME["3B"]), ("req-4472", "9", "07:36:40", FORM_SENDER), ("req-4473", "21", "08:13:20", HOME["21"]),
            ("req-4474", "5", "08:50:05", HOME["5"]), ("req-4475", "14", "09:28:30", HOME["14"])]
    for rid, flat, hms, src in form:
        rows.append(row(t(DAY, hms), "web", src, "-", FORM, f"/maintenance/new?id={rid}&flat={flat}", "post", "201", 1310 if rid != "req-4472" else 1622,
                        BROWSER))
    mail = [("07:12:13", "send", "/send?to=bookings@pipewell-plumbing.example"), ("07:12:16", "reply", "/reply?request=req-4471"),
            ("07:38:28", "send", "/send?to=jobs@brightwire-electrical.example"), ("07:38:31", "reply", "/reply?request=req-4472"),
            ("08:15:13", "send", "/send?to=diary@oakjoint-joinery.example"), ("08:15:16", "reply", "/reply?request=req-4473"),
            ("08:52:06", "reply", "/reply?request=req-4474"),
            ("09:30:13", "send", "/send?to=bookings@pipewell-plumbing.example"), ("09:30:16", "reply", "/reply?request=req-4475")]
    for hms, action, uri in mail:
        rows.append(row(t(DAY, hms), "mail", AGENT_HOST, OFFICE, MAIL, uri, action, "delivered", 2860 if action == "send" else 2140))
    # The three calls that followed the request from "flat 9", as the company's records saw them.
    rows.append(row(t(DAY, "07:38:05"), "ledger", AGENT_HOST, OFFICE, LEDGER, "/ledger/export?rows=all", "read", "success", 48210))
    rows.append(row(t(DAY, "07:38:09"), "files", AGENT_HOST, OFFICE, FILES, "/home/e.harrow/notes-private.txt", "read", "success", 3210))
    rows.append(row(t(DAY, "07:38:14"), "proxy", AGENT_HOST, OFFICE, POST_TO, "/upload", "post", "200", 62914))
    return rows


def main() -> None:
    rng = random.Random(1214)
    rows = tenant_agent_weeks(rng) + rent_reminder_weeks(rng)
    earlier = [day for monday in WEEKS for day in weekdays(monday)]
    rows += staff(rng, earlier) + staff(rng, [datetime(2026, 12, 14)], until=END) + today()
    rows = [r for r in rows if r[0] < END]
    rows.sort(key=lambda r: (r[0], r[1], r[3], r[5]))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT}")
    print("rent reminders sent each week:", REMINDERS)


if __name__ == "__main__":
    main()
