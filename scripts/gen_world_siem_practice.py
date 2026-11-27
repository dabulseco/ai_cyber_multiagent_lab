"""Generate data/worlds/siem_practice_portal/events.csv.

The practice world for the SIEM walk-through: a password spray against the
student portal. It deliberately shares no address, user or file with any graded
world, so practising here cannot give away a graded answer.

Deterministic (seeded): running it twice produces the same file.

Run from the repo root:  python scripts/gen_world_siem_practice.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "siem_practice_portal" / "events.csv"

ATTACKER = "198.18.44.7"
_SPRAY = ("auth", ATTACKER, "{user}", "portal.campus.local", "/portal/login", "login", "{status}", "0", "python-requests/2.32")


def _spray(time: str, user: str, status: str = "failure") -> tuple:
    return (f"2026-02-10T{time}Z",) + tuple(v.format(user=user, status=status) for v in _SPRAY)


# The attack story. These rows are the evidence the walk-through is built on.
ATTACK_ROWS = [
    _spray("13:40:05", "akim"), _spray("13:40:41", "bsingh"), _spray("13:41:17", "cdiaz"), _spray("13:41:52", "dpatel"),
    _spray("13:42:30", "akim"), _spray("13:43:04", "bsingh"), _spray("13:43:40", "cdiaz"), _spray("13:44:15", "dpatel"),
    _spray("13:45:30", "dpatel", "success"),
    ("2026-02-10T13:52:10Z", "fileshare", ATTACKER, "dpatel", "files.campus.local", "/hr/staff_directory.xlsx",
     "read", "success", "912384", "curl/8.5"),
]

USER_IP = {"akim": "10.8.3.11", "bsingh": "10.8.3.24", "cdiaz": "10.8.5.9", "dpatel": "10.8.5.40", "svc_print": "10.8.1.60"}
HUMANS = ["akim", "bsingh", "cdiaz", "dpatel"]
EXTERNAL_WEB_IPS = ["203.0.113.9", "203.0.113.152", "192.0.2.18", "192.0.2.230"]
BROWSERS = ["Mozilla/5.0", "Mozilla/5.0 (Windows NT 10.0)", "Mozilla/5.0 (Macintosh)"]
PUBLIC_PAGES = ["/", "/courses", "/courses/schedule", "/events", "/library", "/contact"]
PORTAL_PAGES = ["/portal/home", "/portal/grades", "/portal/schedule", "/portal/messages"]
SHARE_FILES = ["/shared/syllabus_template.docx", "/hr/holiday_calendar.pdf", "/it/printer_setup.md", "/shared/room_bookings.xlsx"]

START = datetime(2026, 2, 10, 12, 0, 0)
WINDOW_SECONDS = 2 * 60 * 60  # 12:00:00 to 14:00:00
NOISE_ROWS = 80


def _ts(rng: random.Random) -> str:
    return (START + timedelta(seconds=rng.randrange(WINDOW_SECONDS))).strftime("%Y-%m-%dT%H:%M:%SZ")


def _portal_login(rng, user, status):
    return (_ts(rng), "auth", USER_IP[user], user, "portal.campus.local", "/portal/login", "login", status, "0", rng.choice(BROWSERS))


def _external_web(rng, ip):
    return (_ts(rng), "web", ip, "-", "www.campus.local", rng.choice(PUBLIC_PAGES), "get", "200", str(rng.randrange(800, 60000)), rng.choice(BROWSERS))


def _portal_web(rng, user):
    return (_ts(rng), "web", USER_IP[user], user, "portal.campus.local", rng.choice(PORTAL_PAGES), "get", "200", str(rng.randrange(400, 90000)), rng.choice(BROWSERS))


def _fileshare(rng, user):
    if user == "svc_print":
        return (_ts(rng), "fileshare", USER_IP[user], user, "files.campus.local", "/it/print_queue.idx", "read", "success", str(rng.randrange(1000, 40000)), "print-agent/2.3")
    return (_ts(rng), "fileshare", USER_IP[user], user, "files.campus.local", rng.choice(SHARE_FILES), rng.choice(["read", "read", "write"]), "success", str(rng.randrange(2000, 900000)), "smbclient/4.19")


def build_noise(rng: random.Random) -> list[tuple]:
    rows: list[tuple] = []
    # Ordinary mistyped passwords: a few people, never more than two each, always from their own address.
    for user, count in (("akim", 2), ("bsingh", 1), ("cdiaz", 2), ("dpatel", 1)):
        rows += [_portal_login(rng, user, "failure") for _ in range(count)]
    # dpatel's normal pattern, so the odd login stands out against it.
    rows += [_portal_login(rng, "dpatel", "success") for _ in range(4)]
    makers = [
        lambda: _portal_login(rng, rng.choice(HUMANS), "success"),
        lambda: _external_web(rng, rng.choice(EXTERNAL_WEB_IPS)),
        lambda: _portal_web(rng, rng.choice(HUMANS)),
        lambda: _fileshare(rng, rng.choice(list(USER_IP))),
    ]
    weights = [3, 4, 4, 3]
    while len(rows) < NOISE_ROWS:
        rows.append(rng.choices(makers, weights=weights)[0]())
    return rows


def build_rows() -> list[tuple]:
    rows = build_noise(random.Random(7)) + ATTACK_ROWS
    rows.sort(key=lambda r: r[0])
    return rows


def main() -> None:
    rows = build_rows()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
