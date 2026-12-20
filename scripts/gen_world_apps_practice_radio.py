"""Generate data/worlds/apps_practice_radio/: the world behind the practice "Connected Apps Basics".

Gorsebank Community Radio lets three outside apps into its cloud office service. A volunteer put two of the
survey app's keys on a public help page, and in the night of 15 December both were used from an address the
app had never signed in from. Every value is written out below and nothing is random, so running this twice
writes the same bytes. tests/lab/test_apps_practice_content.py pins what the walk-through teaches:

  the survey app signs in each Thursday at 09:00 from 198.51.100.37 with survey-key   (R-101 to R-104)
  R-105 and R-106 are at 03:12 and 03:20 from 203.0.113.41, with survey-key and spare-key
  R-106 read the donor list, a permission the weekly job never used
  the taught changes: T-1, T-2, T-3 denied (key), T-4 denied (address), the survey and the track lists done

The practice uses the connected apps console only, so events.csv holds its header row and nothing else.

Run from the repo root:  python scripts/gen_world_apps_practice_radio.py
"""
from __future__ import annotations

from datetime import date
from pathlib import Path
import json

OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "apps_practice_radio"
COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

POLL, LOG, RAFFLE = "ListenerPoll", "AirLog", "RaffleDraw"
LISTENERS, MAIL, DONORS = "read the listener list", "send mail as the station", "read the donor list"
SCHEDULE, WEBSITE = "read the programme schedule", "post to the website"
MANAGER, VOLUNTEER, FORMER = "t.kerslake", "g.tregenza", "r.muldoon"
POLL_ADDRESS, POLL_RANGE = "198.51.100.37", "198.51.100.36/30"  # where the survey app's publisher signs in from
LOG_ADDRESS = "192.0.2.27"  # and the track list app's
NEW_ADDRESS = "203.0.113.41"  # the address of the night of 15 December
ANOTHER, LATER = "203.0.113.43", "192.0.2.13"  # used only at Verify

# The survey goes out each Thursday at 09:00. (day, listeners on the list that week)
SURVEYS = [(date(2026, 11, 19), 1811), (date(2026, 11, 26), 1819), (date(2026, 12, 3), 1827), (date(2026, 12, 10), 1836)]
# The track lists go up each Sunday at 22:00. (day, shows in that week)
TRACK_LISTS = [(date(2026, 11, 22), 41), (date(2026, 11, 29), 42), (date(2026, 12, 6), 41), (date(2026, 12, 13), 43)]
# Earlier weeks, as the baseline holds them. (the Thursday, listeners), (the Sunday, shows)
EARLIER_SURVEYS = [(date(2026, 10, 15), 1772), (date(2026, 10, 22), 1780), (date(2026, 10, 29), 1789), (date(2026, 11, 5), 1796),
                   (date(2026, 11, 12), 1804)] + SURVEYS[:3]
EARLIER_LISTS = [(date(2026, 10, 18), 40), (date(2026, 10, 25), 42), (date(2026, 11, 1), 41), (date(2026, 11, 8), 41),
                 (date(2026, 11, 15), 42)] + TRACK_LISTS[:3]


def week(day: date) -> str:
    year, number, _ = day.isocalendar()
    return f"{year}-W{number:02d}"


def signins() -> list:
    rows = [{"id": f"R-{101 + n}", "time": f"{day.isoformat()}T09:00:00Z", "app": POLL, "address": POLL_ADDRESS, "key": "survey-key",
             "result": "accepted"} for n, (day, _) in enumerate(SURVEYS)]
    rows += [{"id": "R-105", "time": "2026-12-15T03:12:00Z", "app": POLL, "address": NEW_ADDRESS, "key": "survey-key", "result": "accepted"},
             {"id": "R-106", "time": "2026-12-15T03:20:00Z", "app": POLL, "address": NEW_ADDRESS, "key": "spare-key", "result": "accepted"}]
    rows += [{"id": f"R-{201 + n}", "time": f"{day.isoformat()}T22:00:00Z", "app": LOG, "address": LOG_ADDRESS, "key": "log-key",
              "result": "accepted"} for n, (day, _) in enumerate(TRACK_LISTS)]
    return rows


def activity() -> list:
    rows = []
    for n, (day, listeners) in enumerate(SURVEYS):
        rows.append({"signin": f"R-{101 + n}", "time": f"{day.isoformat()}T09:00:20Z", "what": "read the listener list",
                     "permission": LISTENERS, "count": listeners, "detail": "rows: names and where to send the survey"})
        rows.append({"signin": f"R-{101 + n}", "time": f"{day.isoformat()}T09:02:10Z", "what": "sent mail", "permission": MAIL,
                     "count": listeners, "detail": "this week's survey, one to each listener"})
    rows.append({"signin": "R-105", "time": "2026-12-15T03:12:40Z", "what": "read the listener list", "permission": LISTENERS,
                 "count": 1838, "detail": "rows: names and where to send the survey"})
    rows.append({"signin": "R-106", "time": "2026-12-15T03:20:30Z", "what": "read the donor list", "permission": DONORS,
                 "count": 412, "detail": "rows: names, home towns and the size of each gift"})
    for n, (day, shows) in enumerate(TRACK_LISTS):
        rows.append({"signin": f"R-{201 + n}", "time": f"{day.isoformat()}T22:00:15Z", "what": "read the schedule", "permission": SCHEDULE,
                     "count": shows, "detail": "the week's shows"})
        rows.append({"signin": f"R-{201 + n}", "time": f"{day.isoformat()}T22:01:30Z", "what": "posted pages", "permission": WEBSITE,
                     "count": shows, "detail": "one track list for each show"})
    return rows


def baseline() -> list:
    rows = [{"app": POLL, "week": week(day), "addresses": [POLL_ADDRESS], "hours": "09:00-09:05",
             "activity": {"read the listener list": listeners, "sent mail": listeners}} for day, listeners in EARLIER_SURVEYS]
    rows += [{"app": LOG, "week": week(day), "addresses": [LOG_ADDRESS], "hours": "22:00-22:05",
              "activity": {"read the schedule": shows, "posted pages": shows}} for day, shows in EARLIER_LISTS]
    return rows


def world() -> dict:
    return {
        "id": "apps_practice_radio",
        "events_file": "events.csv",
        "accounts": {},
        "sessions": [],
        "blocked_ips": [],
        "followups": [],
        "apps": {
            "now": "2026-12-16T10:00:00Z",
            "keeps_days": 30,
            "records_roll_over": True,
            "permissions": [
                {"name": LISTENERS, "about": "open the list of listeners who signed up: names and where to write to them"},
                {"name": MAIL, "about": "send email that comes from the station"},
                {"name": DONORS, "about": "open the list of people who give money: names, home towns and gifts"},
                {"name": SCHEDULE, "about": "see which show is on air in each hour"},
                {"name": WEBSITE, "about": "put a new page on gorsebank-radio.example"},
            ],
            "apps": [
                {"name": POLL, "publisher": "Quillmark Surveys",
                 "purpose": "sends the weekly listener survey by email each Thursday morning and gathers the answers",
                 "approved_by": MANAGER, "approved_on": "2025-09-08", "state": "on",
                 "asked_for": [LISTENERS, MAIL, DONORS], "permissions": [LISTENERS, MAIL, DONORS],
                 "restricted_to": None, "publisher_range": POLL_RANGE,
                 "keys": [{"name": "survey-key", "created": "2025-09-08T11:00:00Z", "created_by": MANAGER},
                          {"name": "spare-key", "created": "2026-03-12T19:40:00Z", "created_by": VOLUNTEER}]},
                {"name": LOG, "publisher": "Cuesheet Audio",
                 "purpose": "posts the track list of each show to the station's website every Sunday night",
                 "approved_by": MANAGER, "approved_on": "2025-02-03", "state": "on",
                 "asked_for": [SCHEDULE, WEBSITE], "permissions": [SCHEDULE, WEBSITE],
                 "restricted_to": LOG_ADDRESS, "publisher_range": LOG_ADDRESS,
                 "keys": [{"name": "log-key", "created": "2025-02-03T15:30:00Z", "created_by": MANAGER}]},
                {"name": RAFFLE, "publisher": "Luckpenny Tools",
                 "purpose": "picked the winners of the summer raffle in 2024",
                 "approved_by": FORMER, "approved_on": "2024-06-03", "state": "on",
                 "asked_for": [LISTENERS], "permissions": [LISTENERS],
                 "restricted_to": None, "publisher_range": None,
                 "keys": [{"name": "draw-key", "created": "2024-06-03T18:15:00Z", "created_by": FORMER}]},
            ],
            "signins": signins(),
            "activity": activity(),
            "baseline": baseline(),
            # Never shown before Verify. The engine runs each of these over the settings the student left.
            "verify": {
                "time": "2027-01-20T09:00:00Z",
                "attempts": [
                    {"id": "T-1", "time": "2026-12-16T23:40:00Z", "app": POLL, "address": NEW_ADDRESS, "key": "stolen:survey-key",
                     "permission": LISTENERS, "what": "a try to read the listener list again with the old key", "adds_key": None},
                    {"id": "T-2", "time": "2026-12-16T23:44:00Z", "app": POLL, "address": NEW_ADDRESS, "key": "stolen:spare-key",
                     "permission": DONORS, "what": "a try to read the donor list again", "adds_key": None},
                    {"id": "T-3", "time": "2026-12-18T02:05:00Z", "app": POLL, "address": ANOTHER, "key": "stolen:survey-key",
                     "permission": MAIL, "what": "a try to send email in the station's name with the old key",
                     "adds_key": None},
                    {"id": "T-4", "time": "2027-01-12T04:30:00Z", "app": POLL, "address": LATER, "key": "current:survey-key",
                     "permission": LISTENERS,
                     "what": "a try to read the listener list with a copy of the new key, which had been left in a shared file",
                     "adds_key": None},
                ],
                "work": [
                    {"id": "W-1", "time": "2026-12-17T09:00:20Z", "app": POLL, "address": POLL_ADDRESS, "key": "current:survey-key",
                     "permission": LISTENERS, "what": "Thursday's read of the listener list for the survey"},
                    {"id": "W-2", "time": "2026-12-17T09:02:10Z", "app": POLL, "address": POLL_ADDRESS, "key": "current:survey-key",
                     "permission": MAIL, "what": "Thursday's survey email to each listener"},
                    {"id": "W-3", "time": "2026-12-20T22:01:30Z", "app": LOG, "address": LOG_ADDRESS, "key": "current:log-key",
                     "permission": WEBSITE, "what": "Sunday's track lists for the website"},
                ],
            },
            "followups": [
                {"when": [{"met": {"app_attempts_stopped": ["T-1", "T-2", "T-3", "T-4"]}}, {"met": {"app_work_done": [POLL, LOG]}}],
                 "event": {"time": "2027-01-20T09:05:00Z",
                           "text": "Nothing more was read or sent through the apps after your changes. The survey went out each "
                                   "Thursday and the track lists went up each Sunday."}},
                {"when": {"not_met": {"app_work_done": [POLL]}},
                 "event": {"time": "2026-12-17T11:30:00Z",
                           "text": "The weekly survey did not go out. Two listeners rang the station to ask where it was."}},
            ],
        },
    }


def build() -> tuple[str, str]:
    """The text of world.json and of events.csv."""
    return json.dumps(world(), indent=2, ensure_ascii=False) + "\n", ",".join(COLUMNS) + "\n"


def main() -> None:
    world_text, events_text = build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "world.json").write_bytes(world_text.encode("utf-8"))
    (OUT / "events.csv").write_bytes(events_text.encode("utf-8"))
    section = world()["apps"]
    print(f"wrote {len(section['apps'])} apps, {len(section['signins'])} sign-ins and {len(section['activity'])} activity lines to {OUT}")


if __name__ == "__main__":
    main()
