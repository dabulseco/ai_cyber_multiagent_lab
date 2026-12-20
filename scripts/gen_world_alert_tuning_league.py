"""Generate data/worlds/alert_tuning_league/: the world behind the practice "Tuning an Alert Rule".

Tarnbrook Youth Football League's registration site has one rule that can be tuned. The world holds
last month's events for it (30, few enough to count by hand) and the four weeks that follow. Every
number is written out below and nothing is random, so running this twice writes the same bytes.
tests/lab/test_alert_tuning_practice_content.py pins the counts the walk-through teaches:

  counting wrong passwords at 8 (the start)   10 alerts, 3 with an incident, 7 without, 1 incident missed
  counting wrong passwords at 6               16 alerts, 4 with an incident, 12 without, none missed
  counting wrong passwords at 12               4 alerts, 2 with an incident, 2 without, 2 missed
  counting accounts tried at 4                 8 alerts, 4 with an incident, 4 without, none missed

The practice uses the alert queue only, so events.csv holds its header row and nothing else.

Run from the repo root:  python scripts/gen_world_alert_tuning_league.py
"""
from __future__ import annotations

from pathlib import Path
import json

OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "alert_tuning_league"
COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

SITE = "register.tarnbrook-league.example"
RULE = "Wrong passwords from one address"
FORMS = "Sign-up form sent many times"
PASSWORDS, ACCOUNTS = "wrong passwords", "accounts tried"
TABLET_1, TABLET_2 = "10.70.1.21", "10.70.1.22"  # the two clubhouse tablets

QUIET = "No alert."
EVENING = "Closed: the clubhouse tablet on a registration evening. Volunteers signed many parents in."

# Last month. (day of November, time, address, wrong passwords, accounts tried, incident opened, closing note)
HISTORY = [
    (1, "19:12:00", "192.0.2.220", 3, 1, False, QUIET),
    (2, "08:40:00", "198.51.100.220", 9, 1, False, "Closed: a parent forgot a new password and reset it the same evening."),
    (3, "20:05:00", "203.0.113.220", 4, 1, False, QUIET),
    (4, "21:30:00", "192.0.2.221", 6, 1, False, QUIET),
    (5, "18:20:00", TABLET_1, 13, 6, False, EVENING),
    (5, "18:55:00", TABLET_2, 6, 4, False, QUIET),
    (6, "07:15:00", "198.51.100.221", 26, 12, True,
     "Incident opened: one outside address tried a list of passwords on 12 accounts. It got into two of them."),
    (7, "10:02:00", "203.0.113.221", 3, 1, False, QUIET),
    (8, "16:44:00", "192.0.2.222", 18, 1, False, "Closed: a parent's phone app kept sending an old saved password."),
    (9, "19:31:00", "198.51.100.223", 4, 2, False, QUIET),
    (10, "12:10:00", "203.0.113.222", 8, 1, False, "Closed: a parent mistyped a new password and then got in."),
    (11, "22:48:00", "192.0.2.223", 6, 4, True,
     "No alert. Found four days later, when a parent rang to say the email address on the account had been changed."),
    (12, "18:05:00", TABLET_2, 10, 5, False, EVENING),
    (13, "09:20:00", "198.51.100.224", 3, 1, False, QUIET),
    (14, "11:35:00", "203.0.113.223", 7, 2, False, QUIET),
    (15, "20:50:00", "192.0.2.224", 4, 1, False, QUIET),
    (16, "06:58:00", "198.51.100.225", 15, 9, True,
     "Incident opened: passwords were tried on 9 accounts early in the morning. It got into one of them."),
    (17, "17:25:00", "203.0.113.224", 3, 2, False, QUIET),
    (18, "13:40:00", "192.0.2.225", 11, 2, False, "Closed: a parent tried an old password on both of the family's accounts."),
    (19, "18:30:00", TABLET_1, 8, 4, False, EVENING),
    (20, "21:15:00", "198.51.100.226", 6, 1, False, QUIET),
    (21, "08:05:00", "203.0.113.225", 4, 3, False, QUIET),
    (22, "15:22:00", "192.0.2.226", 3, 1, False, QUIET),
    (23, "23:40:00", "198.51.100.227", 9, 7, True,
     "Incident opened: passwords were tried on 7 accounts late at night. It got into none of them."),
    (24, "19:05:00", "203.0.113.226", 4, 1, False, QUIET),
    (25, "12:30:00", "192.0.2.227", 4, 1, False, QUIET),
    (26, "18:45:00", "198.51.100.228", 3, 1, False, QUIET),
    (27, "20:20:00", "203.0.113.227", 7, 1, False, QUIET),
    (28, "10:10:00", "192.0.2.228", 4, 2, False, QUIET),
    (29, "17:50:00", "198.51.100.229", 3, 1, False, QUIET),
]

# The four weeks that follow. Never shown: the engine runs the student's setting over them at Verify.
# An incident's note says how it was found when the rule stayed quiet, because that is the only time the note is printed.
NEXT = [
    (2, "19:40:00", "192.0.2.229", 4, 1, False, QUIET),
    (3, "18:25:00", TABLET_1, 9, 4, False, EVENING),
    (5, "09:10:00", "198.51.100.230", 10, 1, False, "Closed: a parent forgot a password."),
    (7, "21:05:00", "203.0.113.228", 3, 1, False, QUIET),
    (9, "06:30:00", "198.51.100.231", 20, 8, True,
     "Found three days later, when two parents rang about emails they had not asked for."),
    (11, "13:15:00", "192.0.2.231", 8, 1, False, "Closed: a parent mistyped a new password."),
    (14, "20:45:00", "203.0.113.229", 4, 2, False, QUIET),
    (16, "22:10:00", "192.0.2.232", 6, 5, True,
     "Found six days later, when a parent rang to say the password no longer worked."),
    (19, "11:20:00", "198.51.100.232", 12, 2, False, "Closed: a volunteer tried an old password on two accounts."),
    (22, "17:35:00", "203.0.113.230", 3, 1, False, QUIET),
    (26, "10:50:00", "192.0.2.233", 4, 1, False, QUIET),
]


def past(prefix: str, month: int, rows: list) -> list:
    return [{"id": f"{prefix}-{n:02d}", "time": f"2026-{month:02d}-{day:02d}T{clock}Z", "entity": address,
             "values": {PASSWORDS: passwords, ACCOUNTS: accounts}, "incident": incident, "closed": closed}
            for n, (day, clock, address, passwords, accounts, incident, closed) in enumerate(rows, start=1)]


def world() -> dict:
    return {
        "id": "alert_tuning_league",
        "events_file": "events.csv",
        "alerts": {
            "rules": [
                {"name": RULE, "about": "Wrong passwords typed into the registration site",
                 "counts": "Wrong passwords sent from one address", "window": "10 minutes", "threshold": "8 or more"},
                {"name": FORMS, "about": "The sign-up form sent again and again",
                 "counts": "Sign-up forms sent from one address", "window": "1 hour", "threshold": "6 or more"},
            ],
            "alerts": [
                {"id": "FL-01", "time": "2026-12-01T18:10:00Z", "rule": RULE, "severity": "low", "entity": TABLET_2,
                 "summary": f"9 wrong passwords from {TABLET_2}",
                 "fields": {PASSWORDS: "9", ACCOUNTS: "4", "first": "18:01:10", "last": "18:09:30", "website": SITE}},
                {"id": "FL-02", "time": "2026-12-01T18:52:00Z", "rule": FORMS, "severity": "medium", "entity": "203.0.113.231",
                 "summary": "7 sign-up forms from 203.0.113.231",
                 "fields": {"forms sent": "7", "first": "18:05:20", "last": "18:51:40", "website": SITE}},
                {"id": "FL-03", "time": "2026-12-01T19:05:00Z", "rule": RULE, "severity": "low", "entity": "198.51.100.233",
                 "summary": "8 wrong passwords from 198.51.100.233",
                 "fields": {PASSWORDS: "8", ACCOUNTS: "1", "first": "18:57:45", "last": "19:04:50", "website": SITE}},
            ],
            "tuning": [{
                "rule": RULE,
                "measures": [PASSWORDS, ACCOUNTS],
                "setting": {"measure": PASSWORDS, "number": 8},
                "costs": {"false alarm": "A volunteer rings the account holder to check. That takes about ten minutes.",
                          "missed incident": "A stranger can read a family's contact details until someone notices."},
                "review_time": "2026-12-29T09:00:00Z",
                "review_period": "the next four weeks",
                "history": past("LG", 11, HISTORY),
                "next": past("NX", 12, NEXT),
            }],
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
    history, following = world()["alerts"]["tuning"][0]["history"], world()["alerts"]["tuning"][0]["next"]
    print(f"wrote {len(history)} history events and {len(following)} later events to {OUT}")


if __name__ == "__main__":
    main()
