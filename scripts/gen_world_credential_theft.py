"""Generate data/worlds/credential_theft_vpn/events.csv.

Deterministic (seeded): running it twice produces the same file. The output is
committed, so students and instructors all see identical events.

Run from the repo root:  python scripts/gen_world_credential_theft.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "credential_theft_vpn" / "events.csv"

# The attack story. These rows are the evidence the exercise is built on.
ATTACK_ROWS = [
    ("2026-03-04T08:02:11Z", "web", "10.5.33.8", "jlee", "campus-mail-reset.example", "/reset?id=8821", "get", "200", "5120", "Mozilla/5.0"),
    ("2026-03-04T08:02:39Z", "web", "10.5.33.8", "jlee", "campus-mail-reset.example", "/reset/submit", "post", "200", "310", "Mozilla/5.0"),
    ("2026-03-04T08:11:20Z", "vpn", "185.199.111.42", "jlee", "vpn.campus.local", "/auth", "login", "failure", "0", "python-requests/2.32"),
    ("2026-03-04T08:12:02Z", "vpn", "185.199.111.42", "jlee", "vpn.campus.local", "/auth", "login", "failure", "0", "python-requests/2.32"),
    ("2026-03-04T08:12:47Z", "vpn", "185.199.111.42", "jlee", "vpn.campus.local", "/auth", "login", "failure", "0", "python-requests/2.32"),
    ("2026-03-04T08:13:51Z", "vpn", "185.199.111.42", "jlee", "vpn.campus.local", "/auth", "login", "success", "0", "python-requests/2.32"),
    ("2026-03-04T08:19:45Z", "fileshare", "185.199.111.42", "jlee", "files.campus.local", "/finance/export_q1.csv", "read", "success", "48211904", "curl/8.5"),
    ("2026-03-04T08:21:10Z", "auth", "10.5.33.8", "jlee", "mail.campus.local", "/owa/login", "login", "failure", "0", "Mozilla/5.0"),
]

USER_IP = {
    "jlee": "10.5.33.8",
    "mgarcia": "10.5.12.21",
    "tnguyen": "10.5.40.7",
    "svc_backup": "10.5.2.50",
    "helpdesk1": "10.5.8.14",
}
HUMANS = ["jlee", "mgarcia", "tnguyen", "helpdesk1"]
EXTERNAL_WEB_IPS = ["203.0.113.14", "203.0.113.77", "198.51.100.23", "198.51.100.140", "192.0.2.61", "192.0.2.199"]
BROWSERS = ["Mozilla/5.0", "Mozilla/5.0 (Windows NT 10.0)", "Mozilla/5.0 (Macintosh)"]
PUBLIC_PAGES = ["/", "/admissions", "/admissions/apply", "/news", "/calendar", "/library/hours", "/athletics"]
SHARE_FILES = [
    "/hr/handbook.pdf", "/finance/budget_notes.docx", "/finance/vendor_list.xlsx", "/it/runbooks/vpn.md",
    "/shared/meeting_minutes.docx", "/shared/templates/letterhead.dotx", "/it/inventory.xlsx",
]
MAIL_URIS = ["/owa/login", "/owa/inbox", "/owa/attachment?id=7714", "/owa/calendar"]

START = datetime(2026, 3, 4, 6, 0, 0)
WINDOW_SECONDS = (2 * 60 + 45) * 60  # 06:00:00 to 08:45:00
NOISE_ROWS = 240


def _ts(rng: random.Random) -> str:
    return (START + timedelta(seconds=rng.randrange(WINDOW_SECONDS))).strftime("%Y-%m-%dT%H:%M:%SZ")


def _vpn_login(rng, user, status):
    return (_ts(rng), "vpn", USER_IP[user], user, "vpn.campus.local", "/auth", "login", status, "0", "Mozilla/5.0")


def _auth_login(rng, user, status):
    return (_ts(rng), "auth", USER_IP[user], user, "mail.campus.local", "/owa/login", "login", status, "0", rng.choice(BROWSERS))


def _external_web(rng, ip):
    return (_ts(rng), "web", ip, "-", "www.campus.local", rng.choice(PUBLIC_PAGES), "get", "200", str(rng.randrange(800, 90000)), rng.choice(BROWSERS))


def _internal_web(rng, user):
    return (_ts(rng), "web", USER_IP[user], user, "mail.campus.local", rng.choice(MAIL_URIS), "get", "200", str(rng.randrange(400, 250000)), rng.choice(BROWSERS))


def _fileshare(rng, user):
    if user == "svc_backup":
        return (_ts(rng), "fileshare", USER_IP[user], user, "files.campus.local", "/backup/nightly.idx", "read", "success", str(rng.randrange(1_000_000, 30_000_000)), "backup-agent/4.1")
    return (_ts(rng), "fileshare", USER_IP[user], user, "files.campus.local", rng.choice(SHARE_FILES), rng.choice(["read", "read", "write"]), "success", str(rng.randrange(2000, 6_000_000)), "smbclient/4.19")


def build_noise(rng: random.Random) -> list[tuple]:
    rows: list[tuple] = []
    # Guaranteed content: jlee's normal pattern, ordinary failed logins, benign outside visitors.
    rows += [_vpn_login(rng, "jlee", "success") for _ in range(7)]
    rows += [_auth_login(rng, rng.choice(["mgarcia", "tnguyen", "helpdesk1"]), "failure") for _ in range(8)]
    rows += [_vpn_login(rng, rng.choice(["mgarcia", "tnguyen"]), "failure") for _ in range(4)]
    for ip in EXTERNAL_WEB_IPS:
        rows += [_external_web(rng, ip) for _ in range(4)]
    # Everyday background activity.
    makers = [
        lambda: _vpn_login(rng, rng.choice(HUMANS), "success"),
        lambda: _auth_login(rng, rng.choice(HUMANS), "success"),
        lambda: _external_web(rng, rng.choice(EXTERNAL_WEB_IPS)),
        lambda: _internal_web(rng, rng.choice(HUMANS)),
        lambda: _fileshare(rng, rng.choice(list(USER_IP))),
    ]
    weights = [2, 3, 4, 4, 3]
    while len(rows) < NOISE_ROWS:
        rows.append(rng.choices(makers, weights=weights)[0]())
    return rows


def main() -> None:
    rng = random.Random(42)
    rows = build_noise(rng) + ATTACK_ROWS
    rows.sort(key=lambda r: r[0])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
