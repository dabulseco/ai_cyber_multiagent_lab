"""Generate data/worlds/alert_tuning_buses: three alert rules to tune at a regional bus operator.

One table per rule says what the rule looked at in November 2026. From those tables this script writes both
files of the world, so they cannot disagree: world.json (the rules, a small queue, and each rule's history
and the weeks that follow) and events.csv (the SIEM rows behind every history event). Nothing is drawn at
chance: running it twice writes the same bytes. tests/lab/test_alert_rule_tuning_content.py checks the files
against this script and against each other.

The three lessons, which the numbers below are built to carry:
  1. Portal failed sign-ins: drivers mistyping at a shared depot terminal and an outside address trying many
     accounts overlap on failed sign-ins at every number. Counted as different accounts tried, they part.
  2. Timetable large downloads: the two groups overlap from end to end, so every number costs something, and
     one incident moved under one megabyte an hour, which no number catches.
  3. Out-of-hours sign-ins: most alerts are the night-bus control team, yet every incident alerted here, three
     of them before any other rule. Any higher number loses them.

Run from the repo root:  python scripts/gen_world_alert_tuning_buses.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import json

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "alert_tuning_buses"

R1, R2, R3 = "Portal failed sign-ins", "Timetable large downloads", "Out-of-hours sign-ins"
FAILED, ACCOUNTS, MEGABYTES, NIGHT = "failed sign-ins", "different accounts tried", "megabytes downloaded", "sign-ins in one night"
PORTAL = "portal.fellgatebuses.example"
TIMETABLE = "timetable.fellgatebuses.example"
ROTA = "rota.fellgatebuses.example"
MB = 1_000_000  # a megabyte is a million bytes, so bytes divided by a million give the history's numbers
WIN = "Mozilla/5.0 (Windows NT 10.0)"
LINUX = "Mozilla/5.0 (X11; Linux x86_64)"

# The three depots: the shared sign-on terminal of each, and the drivers who most often mistype there.
DEPOTS = {
    "A": ("Ashby Road", "10.61.10.5", ["drv3104", "drv3111", "drv3127", "drv3139"]),
    "Q": ("Quarry Lane", "10.61.11.5", ["drv3202", "drv3216", "drv3223", "drv3241"]),
    "N": ("Northmoor", "10.61.12.5", ["drv3308", "drv3315", "drv3329", "drv3334"]),
}
DESKS = {
    "c.ndiaye": "10.61.20.11", "m.fenwick": "10.61.20.12", "r.dunleavy": "10.61.20.13", "e.thackeray": "10.61.20.14",
    "h.varley": "10.61.20.15", "p.lindqvist": "10.61.20.16", "a.dragomir": "10.61.20.17",  # the planners
    "t.brannigan": "10.61.10.31", "g.abernethy": "10.61.10.30", "i.petrakis": "10.61.50.9",
}
PRINT_JOB, PRINT_SERVER = "svc_dutysheets", "10.61.30.20"
CONTROLLERS = ["d.whitlock", "f.ogunleye", "s.marchetti", "y.tanaka"]  # night-bus control: three of the four each night
CONTROL_DESKS = ["10.61.40.11", "10.61.40.12", "10.61.40.13"]
NIGHT_BUS_NIGHTS = [6, 7, 13, 14, 20, 21, 27, 28]  # Fridays and Saturdays in November
QUIET = "No alert."

# ---- rule 1: (day, clock, depot letter or outside address, failed sign-ins, different accounts, closing note) --------
# A depot's burst is a few drivers many times. An outside address is many accounts a few times each.
STUCK = "Closed: a stuck key on the Quarry Lane depot terminal. 4 drivers kept trying. Keypad replaced."
R1_HISTORY = [
    (1, "06:10:00", "A", 3, 1, None), (3, "05:12:00", "A", 14, 1, None), (3, "13:35:00", "N", 4, 2, None),
    (4, "05:18:00", "A", 5, 1, None), (4, "13:41:00", "Q", 22, 3, None), (5, "05:20:00", "N", 11, 2, None),
    (5, "19:42:00", "198.51.100.154", 36, 12, "Incident opened: an outside address tried 12 accounts, 3 passwords each. Address blocked."),
    (6, "05:25:00", "Q", 6, 2, None),
    (6, "23:05:00", "203.0.113.153", 9, 9, "No alert: 9 failures is under the number. The address got into a supervisor's account "
                                           "36 minutes later. Found from the out-of-hours alert."),
    (7, "05:05:00", "Q", 38, 4, STUCK), (8, "06:20:00", "N", 7, 3, None), (10, "05:10:00", "Q", 8, 2, None),
    (10, "13:52:00", "A", 17, 2, None),
    (11, "03:17:00", "192.0.2.173", 24, 24, "Incident opened: an outside address tried 24 accounts, one password each. Address blocked."),
    (11, "13:44:00", "A", 9, 3, None), (12, "05:31:00", "N", 12, 1, None), (13, "05:14:00", "N", 4, 1, None),
    (14, "13:36:00", "Q", 26, 3, None), (15, "06:05:00", "Q", 6, 1, None), (17, "05:08:00", "A", 10, 1, None),
    (18, "05:22:00", "N", 5, 2, None),
    (18, "22:30:00", "203.0.113.158", 8, 8, "No alert: 8 failures is under the number. Incident opened two days later, "
                                            "after the weekly log review."),
    (19, "13:47:00", "N", 19, 2, None), (20, "13:39:00", "A", 3, 2, None), (21, "05:15:00", "A", 31, 4, None),
    (22, "06:15:00", "Q", 7, 1, None),
    (22, "16:08:00", "198.51.100.161", 45, 15, "Incident opened: an outside address tried 15 accounts, 3 passwords each. Address blocked."),
    (24, "05:19:00", "N", 8, 4, None), (25, "05:26:00", "Q", 13, 2, None), (26, "13:50:00", "A", 9, 2, None),
    (26, "20:14:00", "192.0.2.164", 16, 8, "Incident opened: an outside address tried 8 accounts, 2 passwords each. Address blocked."),
    (27, "05:11:00", "Q", 6, 3, None), (28, "13:58:00", "N", 15, 3, None), (29, "06:25:00", "A", 4, 3, None),
]
R1_NEXT = [
    (2, "05:14:00", "A", 12, 1, None), (3, "13:40:00", "Q", 7, 2, None), (5, "05:09:00", "N", 25, 3, None),
    (8, "19:20:00", "198.51.100.158", 9, 9, "An outside address tried 9 driver accounts once each. Found 6 days later, "
                                            "when one driver's shifts had been swapped."),
    (9, "09:30:00", "A", 11, 8, "Closed: eight new drivers at the Ashby Road depot terminal on their first day, with new PINs."),
    (10, "05:22:00", "Q", 31, 2, None), (12, "13:51:00", "N", 5, 1, None), (15, "05:17:00", "A", 40, 4, None),
    (17, "21:05:00", "192.0.2.181", 30, 15, "An outside address tried 15 accounts, 2 passwords each, late in the evening."),
    (19, "05:28:00", "Q", 18, 2, None), (22, "13:45:00", "N", 9, 3, None), (23, "05:11:00", "A", 14, 2, None),
]
SUPERVISOR_IN = ("2026-11-06T23:41:10Z", "203.0.113.153", "t.brannigan")  # the guessing that worked, 36 minutes on

# ---- rule 2: (day, clock, account, megabytes, what was exported, incident, closing note) ----------------------------
PACK, STOPS, SCHOOLS, FILING, ROSTERS = ("timetable-pack?season=winter", "stop-displays", "school-services",
                                         "regulator-filing?year=2026", "duty-rosters?depot=all")
CHECKED = {PACK: "The timetable pack for the printers.", STOPS: "Data for the stop displays.",
           SCHOOLS: "School service timetables for the council.", FILING: "The yearly filing for the transport regulator."}
JOB_NOTE = "Closed: on-call planner paged at 04:31. The duty sheet print job."
SLOW_NOTE = "No alert. Roster pages read one by one for five hours, under 1 MB an hour. Found from the out-of-hours sign-in alert."
R2_JOB_SIZES = {3: 104, 6: 112, 10: 108, 13: 121, 17: 117, 20: 131, 24: 124, 27: 136}  # Tuesdays and Fridays at 04:30
R2_PLANNERS = [
    (2, "10:15:00", "h.varley", 38, STOPS), (3, "09:12:00", "c.ndiaye", 152, PACK), (4, "11:30:00", "r.dunleavy", 214, SCHOOLS),
    (5, "15:45:00", "h.varley", 166, STOPS), (6, "14:10:00", "e.thackeray", 455, PACK), (9, "10:05:00", "e.thackeray", 305, SCHOOLS),
    (9, "14:20:00", "p.lindqvist", 52, STOPS), (10, "14:38:00", "a.dragomir", 195, PACK), (11, "10:20:00", "p.lindqvist", 615, PACK),
    (12, "09:40:00", "a.dragomir", 64, STOPS), (12, "16:22:00", "p.lindqvist", 262, SCHOOLS), (16, "09:50:00", "m.fenwick", 348, PACK),
    (18, "13:15:00", "h.varley", 236, STOPS), (19, "11:05:00", "c.ndiaye", 77, SCHOOLS), (19, "14:55:00", "h.varley", 940, FILING),
    (20, "10:44:00", "r.dunleavy", 396, PACK), (23, "15:08:00", "a.dragomir", 288, SCHOOLS), (25, "16:10:00", "m.fenwick", 91, STOPS),
    (26, "11:52:00", "p.lindqvist", 372, PACK), (30, "11:25:00", "c.ndiaye", 530, PACK),
]
R2_INCIDENTS = [  # (day, clock, account, megabytes, address it came from, closing note)
    (13, "02:50:00", "c.ndiaye", 760, "192.0.2.196", "Incident opened: used from an outside address at night. The full duty roster was downloaded."),
    (17, "01:20:00", "m.fenwick", 0, "198.51.100.172", SLOW_NOTE),
    (24, "23:40:00", "r.dunleavy", 420, "203.0.113.177", "Incident opened: used from an outside address at night. Driver contact lists were downloaded."),
    (27, "15:20:00", "e.thackeray", 180, DESKS["e.thackeray"], "Incident opened: a planner working out notice copied the duty roster to a private drive."),
]
R2_NEXT_JOBS = {4: 103, 8: 118, 11: 109, 15: 127, 18: 134, 22: 115, 25: 122}
R2_NEXT = [  # (day, clock, account, megabytes, incident, closing note)
    (2, "10:10:00", "h.varley", 45, False, QUIET), (3, "14:30:00", "a.dragomir", 150, False, None),
    (7, "09:45:00", "c.ndiaye", 240, False, None), (8, "15:20:00", "m.fenwick", 88, False, QUIET),
    (9, "11:15:00", "r.dunleavy", 330, False, None),
    (9, "16:05:00", "a.dragomir", 205, True, "A planner about to leave copied 205 MB of duty rosters in the afternoon, from a desk, in working hours."),
    (10, "01:35:00", "p.lindqvist", 0, True, "Roster pages read a few at a time for six hours at night, under 1 MB an hour. No number on this rule can alert on that."),
    (11, "13:50:00", "c.ndiaye", 175, False, None), (14, "10:30:00", "m.fenwick", 440, False, None),
    (15, "14:12:00", "r.dunleavy", 198, False, None), (16, "09:20:00", "h.varley", 610, False, None),
    (18, "00:20:00", "h.varley", 470, True, "A planner's account, used from an outside address at night, downloaded 470 MB of duty rosters in one go."),
    (21, "11:40:00", "c.ndiaye", 275, False, None), (22, "15:33:00", "m.fenwick", 365, False, None),
    (23, "10:02:00", "r.dunleavy", 890, False, None),
]

# ---- rule 3: the night-bus control team, two one-offs and the incidents ---------------------------------------------
TEAM_NOTE = "Closed: night-bus controller, on the night rota."
TEAM_SIGN_INS = [1, 2, 1, 3, 1, 2, 1, 1, 2, 2, 1, 1, 1, 3, 1, 2, 1, 1, 1, 2, 3, 1, 1, 2]  # one per controller per night
TEAM_SIGN_INS_NEXT = [1, 1, 2, 2, 1, 1, 1, 3, 1, 1, 2, 1, 2, 1, 1, 1, 1, 3, 2, 1, 1]
NEXT_NIGHT_BUS_NIGHTS = [4, 5, 11, 12, 18, 19, 26]
R3_OTHERS = [  # (day, clocks of each sign-in that night, account, address, incident, closing note)
    (6, ["23:41:10"], "t.brannigan", "203.0.113.153", True,
     "Incident opened: a supervisor's account from an outside address. The only alert on password guessing that began 36 minutes before."),
    (11, ["23:02:30", "+00:48:10"], "i.petrakis", DESKS["i.petrakis"], False, "Closed: the IT engineer, patching the portal in the agreed window."),
    (13, ["02:15:20"], "c.ndiaye", "192.0.2.196", True,
     "Incident opened: a planner's account from an outside address. This alert came 35 minutes before the large download alert."),
    (17, ["01:12:40"], "m.fenwick", "198.51.100.172", True,
     "Incident opened: a planner's account from an outside address. The only alert: roster pages were then read too slowly for any other rule."),
    (19, ["20:35:15"], "g.abernethy", DESKS["g.abernethy"], False, "Closed: the Ashby Road depot manager, working late on the winter rota."),
    (24, ["23:10:05", "23:36:50"], "r.dunleavy", "203.0.113.177", True,
     "Incident opened: a planner's account from an outside address. This alert came 30 minutes before the large download alert."),
]
R3_NEXT_OTHERS = [  # (day, clock, account, sign-ins, incident, closing note)
    (9, "23:05:00", "i.petrakis", 2, False, "Closed: the IT engineer, patching in the agreed window."),
    (10, "01:26:00", "p.lindqvist", 1, True, "A planner's account was used from an outside address at 01:26. Roster pages were then read for six hours, a few at a time."),
    (17, "23:52:00", "h.varley", 1, True, "A planner's account was used from an outside address at 23:52. It downloaded 470 MB of duty rosters 28 minutes later."),
    (22, "20:40:00", "g.abernethy", 1, False, "Closed: a depot manager, working late."),
]


def stamp(month: int, day: int, clock: str) -> str:
    return f"2026-{month:02d}-{day:02d}T{clock}Z"


def later(when: str, seconds: int) -> str:
    return (datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ") + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(time: str, entity: str, values: dict, incident: bool, closed: str) -> dict:
    return {"time": time, "entity": entity, "values": values, "incident": incident, "closed": closed}


def numbered(prefix: str, events: list) -> list:
    """Ids in the order things happened."""
    events = sorted(events, key=lambda e: e["time"])
    return [{"id": f"{prefix}-{n:02d}", **e} for n, e in enumerate(events, start=1)]


# ---- rule 1 --------------------------------------------------------------------------------------------------

def depot_note(depot: str, failed: int, accounts: int) -> str:
    if failed < 10:
        return QUIET
    who = "a driver with a new PIN" if accounts == 1 else f"{accounts} drivers"
    return f"Closed: {who} at the {depot} depot terminal at shift change. Signed in after."


def depot_users(letter: str, turn: int, accounts: int) -> list:
    drivers = DEPOTS[letter][2]
    return [drivers[(turn + i) % len(drivers)] for i in range(accounts)]


def rule_1(table: list, month: int) -> list:
    events = []
    for day, clock, source, failed, accounts, note in table:
        if source in DEPOTS:
            depot, address, _ = DEPOTS[source]
            events.append(event(stamp(month, day, clock), address, {FAILED: failed, ACCOUNTS: accounts}, False,
                                note or depot_note(depot, failed, accounts)))
        else:
            events.append(event(stamp(month, day, clock), source, {FAILED: failed, ACCOUNTS: accounts}, True, note))
    return events


def burst(start: str, address: str, users: list, failed: int, agent: str) -> list:
    """Failed sign-ins inside fourteen minutes, taking the accounts in turn."""
    gap = 14 * 60 // failed
    return [(later(start, i * gap), "auth", address, users[i % len(users)], PORTAL, "/signin", "password", "failure", "0", agent)
            for i in range(failed)]


def sign_in(when: str, address: str, user: str, agent: str) -> tuple:
    return (when, "auth", address, user, PORTAL, "/signin", "password", "success", "0", agent)


def terminal_agent(depot: str) -> str:
    return f"DepotTerminal/4.2 ({depot} sign-on terminal)"


def rule_1_rows() -> list:
    rows, turn = [], 0
    for day, clock, source, failed, accounts, _ in R1_HISTORY:
        start = stamp(11, day, clock)
        if source in DEPOTS:
            depot, address, _ = DEPOTS[source]
            users = depot_users(source, turn, accounts)
            turn += 1
            rows += burst(start, address, users, failed, terminal_agent(depot))
            rows += [sign_in(later(start, 15 * 60 + 20 * i), address, user, terminal_agent(depot)) for i, user in enumerate(users)]
        else:
            users = [f"drv{3101 + (day * 7 + i * 5) % 240}" for i in range(accounts)]
            if source == SUPERVISOR_IN[1]:
                users[-1] = SUPERVISOR_IN[2]
            assert len(set(users)) == accounts
            rows += burst(start, source, users, failed, LINUX)
    rows.append(sign_in(SUPERVISOR_IN[0], SUPERVISOR_IN[1], SUPERVISOR_IN[2], LINUX))
    return rows


# ---- rule 2 --------------------------------------------------------------------------------------------------

def rule_2_history() -> list:
    events = [event(stamp(11, day, "04:30:00"), PRINT_JOB, {MEGABYTES: size}, False, JOB_NOTE) for day, size in R2_JOB_SIZES.items()]
    for day, clock, user, size, what in R2_PLANNERS:
        note = QUIET if size < 100 else f"Closed: on-call planner checked. {CHECKED[what]}"
        events.append(event(stamp(11, day, clock), user, {MEGABYTES: size}, False, note))
    events += [event(stamp(11, day, clock), user, {MEGABYTES: size}, True, note) for day, clock, user, size, _, note in R2_INCIDENTS]
    return events


def rule_2_next() -> list:
    events = [event(stamp(12, day, "04:30:00"), PRINT_JOB, {MEGABYTES: size}, False, JOB_NOTE) for day, size in R2_NEXT_JOBS.items()]
    events += [event(stamp(12, day, clock), user, {MEGABYTES: size}, incident, note or "Closed: on-call planner checked. Planning work.")
               for day, clock, user, size, incident, note in R2_NEXT]
    return events


def export(when: str, address: str, user: str, what: str, size: int, agent: str, n: int) -> tuple:
    return (when, "timetable", address, user, TIMETABLE, f"/export/{what}", "export", "success", str(size * MB + 4099 * (n + 1)), agent)


def print_job(when: str, size: int, n: int) -> tuple:
    return export(when, PRINT_SERVER, PRINT_JOB, f"duty-sheets?day={when[:10]}", size, "dutysheet-printer/2.2", n)


def rule_2_rows() -> list:
    rows = [print_job(stamp(11, day, "04:30:00"), size, n) for n, (day, size) in enumerate(R2_JOB_SIZES.items())]
    rows += [export(stamp(11, day, clock), DESKS[user], user, what, size, WIN, n) for n, (day, clock, user, size, what) in enumerate(R2_PLANNERS)]
    for n, (day, clock, user, size, address, _) in enumerate(R2_INCIDENTS):
        if size:
            rows.append(export(stamp(11, day, clock), address, user, ROSTERS, size, WIN if address in DESKS.values() else LINUX, n))
            continue
        for page in range(40):  # one roster page every seven minutes or so: slow, and small
            rows.append((later(stamp(11, day, clock), page * 438), "timetable", address, user, TIMETABLE,
                         f"/rosters/driver/drv{3101 + page * 6}", "read", "success", str(38000 + (page * 7919) % 21000), LINUX))
    return rows


# ---- rule 3 --------------------------------------------------------------------------------------------------

def on_shift(night_number: int) -> list:
    return [c for i, c in enumerate(CONTROLLERS) if i != night_number % len(CONTROLLERS)]


def team_clocks(month: int, day: int, place: int, night_number: int, sign_ins: int) -> list:
    """A controller signs in at the start of the shift, and again each time the control desk times out."""
    evening = stamp(month, day, "21:30:00")
    return [later(evening, shift) for shift in (place * 360 + night_number * 95, 4 * 3600 + 300 + place * 250,
                                               6 * 3600 + 1200 + place * 190)[:sign_ins]]


def team(month: int, nights: list, values: list) -> list:
    """(the times of each sign-in, account, desk) for every controller on every night-bus night."""
    found, values = [], list(values)
    for night_number, day in enumerate(nights):
        for place, user in enumerate(on_shift(night_number)):
            found.append((team_clocks(month, day, place, night_number, values.pop(0)), user, CONTROL_DESKS[place]))
    assert not values
    return found


def other_clocks(day: int, clocks: list) -> list:
    """A clock that begins with + is after midnight, on the next day."""
    return [stamp(11, day + 1, c[1:]) if c.startswith("+") else stamp(11, day, c) for c in clocks]


def rule_3_history() -> list:
    events = [event(times[0], user, {NIGHT: len(times)}, False, TEAM_NOTE) for times, user, _ in team(11, NIGHT_BUS_NIGHTS, TEAM_SIGN_INS)]
    for day, clocks, user, _, incident, note in R3_OTHERS:
        times = other_clocks(day, clocks)
        events.append(event(times[0], user, {NIGHT: len(times)}, incident, note))
    return events


def rule_3_next() -> list:
    events = [event(times[0], user, {NIGHT: len(times)}, False, TEAM_NOTE)
              for times, user, _ in team(12, NEXT_NIGHT_BUS_NIGHTS, TEAM_SIGN_INS_NEXT)]
    events += [event(stamp(12, day, clock), user, {NIGHT: count}, incident, note) for day, clock, user, count, incident, note in R3_NEXT_OTHERS]
    return events


def rule_3_rows() -> list:
    rows = []
    for times, user, desk in team(11, NIGHT_BUS_NIGHTS, TEAM_SIGN_INS):
        rows += [sign_in(when, desk, user, f"ControlDesk/3.4 (night-bus control room desk {desk[-1]})") for when in times]
    for day, clocks, user, address, _, _ in R3_OTHERS:
        if user == SUPERVISOR_IN[2]:
            continue  # written with the guessing it followed
        rows += [sign_in(when, address, user, WIN if address.startswith("10.") else LINUX) for when in other_clocks(day, clocks)]
    for week, monday in enumerate((2, 9, 16, 23)):  # the night rota is published each Monday for that week's two nights
        for night_number in (week * 2, week * 2 + 1):
            day = NIGHT_BUS_NIGHTS[night_number]
            for place, user in enumerate(on_shift(night_number)):
                rows.append((later(stamp(11, monday, "10:00:00"), (night_number % 2) * 60 + place), "rota", "10.61.30.25", user, ROTA,
                             f"/rota/night-bus-control?night=2026-11-{day:02d}", "shift", "rostered", "0", "rota/5.1"))
    return rows


# ---- the rest of the SIEM ------------------------------------------------------------------------------------

def day_rows() -> list:
    """Office staff at their own desks in working hours, so that an address that is not theirs stands out."""
    weekdays = [day for day in range(2, 28) if datetime(2026, 11, day).weekday() < 5]
    rows = []
    for n, (user, desk) in enumerate(DESKS.items()):
        for d, day in enumerate(weekdays):
            if (d + n) % 3 == 0:
                rows.append(sign_in(later(stamp(11, day, "07:40:00"), ((n * 7 + d * 13) % 65) * 60 + n), desk, user, WIN))
    return rows


TODAY = [  # the morning of Tuesday 1 December, behind the alerts waiting in the queue
    ("BX-01", "02:10:20", R3, "low", "i.petrakis"), ("BX-02", "04:31:10", R2, "high", PRINT_JOB),
    ("BX-03", "05:24:40", R1, "medium", DEPOTS["Q"][1]), ("BX-04", "06:42:00", "Ticket machine offline", "low", "TM-QL-03"),
]
TODAY_JOB, TODAY_FAILED, TODAY_ACCOUNTS = 109, 13, 2


def today_rows() -> list:
    depot, address, drivers = DEPOTS["Q"]
    users = drivers[1:1 + TODAY_ACCOUNTS]
    rows = [sign_in(stamp(12, 1, "02:10:20"), DESKS["i.petrakis"], "i.petrakis", WIN), print_job(stamp(12, 1, "04:30:00"), TODAY_JOB, 8)]
    rows += burst(stamp(12, 1, "05:11:00"), address, users, TODAY_FAILED, terminal_agent(depot))
    rows += [sign_in(stamp(12, 1, f"05:26:{20 + 20 * i}"), address, user, terminal_agent(depot)) for i, user in enumerate(users)]
    rows += [(stamp(12, 1, clock), "devices", "10.61.11.60", "-", "TM-QL-03", "/check-in", "check_in", "missed", "0", "ticket-machine/1.8")
             for clock in ("06:35:00", "06:38:30", "06:42:00")]
    return rows


def events_rows() -> list:
    rows = rule_1_rows() + rule_2_rows() + rule_3_rows() + day_rows() + today_rows()
    return sorted(rows, key=lambda r: (r[0], r[1], r[3], r[2]))


# ---- world.json ----------------------------------------------------------------------------------------------

def world() -> dict:
    failed_today = burst(stamp(12, 1, "05:11:00"), "", ["-"], TODAY_FAILED, "")
    fields = {
        "BX-01": {"address": DESKS["i.petrakis"], NIGHT: "1", "result": "success"},
        "BX-02": {MEGABYTES: str(TODAY_JOB), "from": PRINT_SERVER, "system": TIMETABLE},
        "BX-03": {FAILED: str(TODAY_FAILED), ACCOUNTS: str(TODAY_ACCOUNTS), "first": failed_today[0][0][11:19],
                  "last": failed_today[-1][0][11:19], "system": PORTAL},
        "BX-04": {"machine": "TM-QL-03", "place": "Quarry Lane depot", "missed check-ins": "3"},
    }
    summaries = {
        "BX-01": "Sign-in at 02:10 by i.petrakis",
        "BX-02": f"{TODAY_JOB} MB downloaded in one hour by {PRINT_JOB}",
        "BX-03": f"{TODAY_FAILED} failed sign-ins in 15 minutes from {DEPOTS['Q'][1]}",
        "BX-04": "3 missed check-ins by ticket machine TM-QL-03",
    }
    return {
        "id": "alert_tuning_buses",
        "events_file": "events.csv",
        "accounts": {},
        "sessions": [],
        "blocked_ips": [],
        "followups": [],
        "alerts": {
            "rules": [
                {"name": R1, "about": "Wrong passwords at the staff portal",
                 "counts": "Failed sign-ins to the staff portal from one address", "window": "15 minutes", "threshold": "10 or more"},
                {"name": R2, "about": "Downloads from the timetable and roster system",
                 "counts": "Megabytes downloaded from the timetable system by one account", "window": "1 hour", "threshold": "100 or more"},
                {"name": R3, "about": "Staff sign-ins at night",
                 "counts": "Sign-ins by one staff account between 20:00 and 05:00", "window": "One night", "threshold": "1 or more"},
                {"name": "Ticket machine offline", "about": "A ticket machine that has stopped checking in",
                 "counts": "Missed check-ins by one ticket machine", "window": "10 minutes", "threshold": "3 or more"},
                {"name": "Certificate close to expiry", "about": "A website certificate that runs out soon",
                 "counts": "Days left on a certificate", "window": "Checked once a day", "threshold": "14 or fewer"},
            ],
            "alerts": [{"id": aid, "time": stamp(12, 1, clock), "rule": rule, "severity": severity, "entity": entity,
                        "summary": summaries[aid], "fields": fields[aid]} for aid, clock, rule, severity, entity in TODAY],
            "followups": [
                {"when": {"met": {"rules_unchanged": [R3]}},
                 "event": {"time": "2026-12-29T09:15:00Z",
                           "text": f"'{R3}' was the first alert on both night incidents: the sign-ins of 10 December at 01:26 and "
                                   "17 December at 23:52. The morning analyst locked each account before 09:00. On 10 December it "
                                   "was the only alert there could be: the pages read that night were too small for any number on "
                                   f"'{R2}'."}},
                {"when": {"not_met": {"rules_unchanged": [R3]}},
                 "event": {"time": "2026-12-29T09:15:00Z",
                           "text": f"'{R3}' was changed, so the single sign-ins of 10 December at 01:26 and 17 December at 23:52 "
                                   "raised no alert on it. Nobody looked at the account used on 10 December: the roster pages read that night were "
                                   "found three weeks later, when drivers began to get calls from strangers who knew their shifts."}},
            ],
            "tuning": [
                {"rule": R1, "measures": [FAILED, ACCOUNTS], "setting": {"measure": FAILED, "number": 10},
                 "costs": {"false alarm": "An analyst rings the depot to ask who was at the terminal. About 15 minutes.",
                           "missed incident": "Someone guessing passwords carries on unseen, and may get into a driver's or a "
                                              "supervisor's account."},
                 "review_time": "2026-12-29T09:00:00Z", "review_period": "the next four weeks",
                 "history": numbered("PF", rule_1(R1_HISTORY, 11)), "next": numbered("PW", rule_1(R1_NEXT, 12))},
                {"rule": R2, "measures": [MEGABYTES], "setting": {"measure": MEGABYTES, "number": 100},
                 "costs": {"false alarm": "The on-call planner is paged, at night if need be, and checks the download by hand. "
                                          "About 30 minutes.",
                           "missed incident": "This rule gives no warning. Unless something else sees it, the duty rosters leave "
                                              "the company unseen. They hold every driver's name, phone number and home address."},
                 "review_time": "2026-12-29T09:05:00Z", "review_period": "the next four weeks",
                 "history": numbered("TD", rule_2_history()), "next": numbered("TW", rule_2_next())},
                {"rule": R3, "measures": [NIGHT], "setting": {"measure": NIGHT, "number": 1},
                 "costs": {"false alarm": "The morning analyst checks the name against the night rota. About two minutes, and "
                                          "nobody is woken.",
                           "missed incident": "Someone is inside a staff account at night and nobody looks until the harm shows."},
                 "review_time": "2026-12-29T09:10:00Z", "review_period": "the next four weeks",
                 "history": numbered("OH", rule_3_history()), "next": numbered("OW", rule_3_next())},
            ],
        },
    }


def build() -> tuple[str, str]:
    """The text of world.json and of events.csv."""
    lines = [",".join(COLUMNS)] + [",".join(row) for row in events_rows()]
    assert not any('"' in line or "\n" in line or line.count(",") != len(COLUMNS) - 1 for line in lines)
    return json.dumps(world(), indent=2, ensure_ascii=False) + "\n", "\n".join(lines) + "\n"


def main() -> None:
    world_text, events_text = build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "world.json").write_bytes(world_text.encode("utf-8"))
    (OUT / "events.csv").write_bytes(events_text.encode("utf-8"))
    sizes = ", ".join(f"{len(t['history'])}+{len(t['next'])}" for t in world()["alerts"]["tuning"])
    print(f"wrote {events_text.count(chr(10)) - 1} SIEM rows and the histories ({sizes} events, past+next) to {OUT}")


if __name__ == "__main__":
    main()
