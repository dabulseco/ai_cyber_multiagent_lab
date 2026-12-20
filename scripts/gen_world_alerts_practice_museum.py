"""Generate data/worlds/alerts_practice_museum/events.csv: the SIEM behind the alert queue practice.

Deterministic (seeded): running it twice produces the same file. The alerts in
world.json are written by hand; tests/lab/test_alerts_content.py checks that
every number and time in them agrees with the rows this script writes.

Run from the repo root:  python scripts/gen_world_alerts_practice_museum.py
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import csv
import random

COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]
OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "alerts_practice_museum" / "events.csv"

SHOP = "shop.fernhill-museum.example"
SITE = "www.fernhill-museum.example"
STAFF = "staff.fernhill-museum.example"
DOORS = "doors.fernhill-museum.example"
POST = "post.fernhill-museum.example"

PC = "Mozilla/5.0 (Windows NT 10.0)"
PHONE = "Mozilla/5.0 (Mobile)"
TESTER_AGENT = "Mozilla/5.0 (X11)"
TESTER = "198.51.100.66"
DONORS = ["203.0.113.15", "203.0.113.140", "198.51.100.120", "192.0.2.33", "192.0.2.175"]
DESKS = {"h.ashdown": "10.40.1.12", "g.fairbairn": "10.40.1.20", "v.okonkwo": "10.40.2.5", "s.whitlock": "10.40.1.30"}
DAY = "2026-10-24"


def t(hms: str) -> str:
    return f"{DAY}T{hms}Z"


def stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def story() -> list[tuple]:
    rows: list[tuple] = []
    # MU-01: the curator comes in early. The staff door records her badge first.
    rows.append((t("06:02:14"), "doors", "10.40.3.5", "h.ashdown", DOORS, "/staff-entrance", "badge", "granted", "0", "-"))
    rows.append((t("06:10:40"), "auth", DESKS["h.ashdown"], "h.ashdown", STAFF, "/signin", "password", "success", "0", PC))
    rows.append((t("06:12:05"), "web", DESKS["h.ashdown"], "h.ashdown", STAFF, "/collections/loans", "get", "200", "38211", PC))
    # The rest of the staff arrive at the usual time.
    for user, badge, sign in (("v.okonkwo", "08:41:10", "08:44:30"), ("g.fairbairn", "08:52:40", "08:56:02"), ("s.whitlock", "09:10:15", "09:14:48")):
        rows.append((t(badge), "doors", "10.40.3.5", user, DOORS, "/staff-entrance", "badge", "granted", "0", "-"))
        rows.append((t(sign), "auth", DESKS[user], user, STAFF, "/signin", "password", "success", "0", PC))
    rows.append((t("08:44:02"), "auth", DESKS["v.okonkwo"], "v.okonkwo", STAFF, "/signin", "password", "failure", "0", PC))

    # MU-02: one outside address asks the website for 36 pages it does not have.
    missing = ["/admin/", "/backup/", "/old-site/", "/login.bak", "/.env", "/database/"]
    start = datetime(2026, 10, 24, 7, 10, 0)
    for i in range(36):
        rows.append((stamp(start + timedelta(seconds=i * 1080 // 35)), "web", "192.0.2.201", "-", SITE, missing[i % len(missing)], "get", "404", "290", TESTER_AGENT))

    # MU-03 and MU-04.
    rows.append((t("08:15:00"), "mail", "10.40.0.20", "bookings", POST, "/quota?used=97%", "quota", "nearly_full", "0", "-"))
    rows.append((t("09:05:00"), "endpoint", "10.40.0.10", "-", "NAS-1", "/disk/share?used=92%", "disk_check", "warning", "0", "museum-agent/3.1"))

    # MU-05 and MU-06: one address tries 40 donations of 1.00 with different cards. 34 are declined and 6 go through.
    start = datetime(2026, 10, 24, 9, 20, 5)
    accepted = {6, 12, 19, 25, 32, 38}
    for i in range(40):
        rows.append((stamp(start + timedelta(seconds=i * 1305 // 39)), "shop", TESTER, "-", SHOP, "/donate?amount=1.00", "pay",
                     "accepted" if i in accepted else "declined", "0", TESTER_AGENT))

    # MU-07 and MU-08.
    rows.append((t("10:05:00"), "endpoint", "10.40.0.11", "-", SHOP, "/cert?ends=2026-11-02", "cert_check", "ending", "0", "museum-agent/3.1"))
    rows.append((t("10:20:00"), "endpoint", "10.40.2.40", "kiosk", "KIOSK-1", "/usb/connect?device=memory-card-reader", "usb_connect", "allowed", "0", "museum-agent/3.1"))
    return rows


def noise(rng: random.Random) -> list[tuple]:
    rows: list[tuple] = []
    amounts = ["5.00", "10.00", "20.00", "3.00", "15.00"]
    for _ in range(22):  # ordinary visitors buy tickets and give donations
        when = datetime(2026, 10, 24, 7, 30) + timedelta(seconds=rng.randrange(3 * 3600))
        uri = rng.choice([f"/donate?amount={rng.choice(amounts)}", f"/tickets?qty={rng.randrange(1, 5)}"])
        rows.append((stamp(when), "shop", rng.choice(DONORS), "-", SHOP, uri, "pay", "accepted", "0", rng.choice([PC, PHONE])))
    rows.append((t("09:02:30"), "shop", "198.51.100.120", "-", SHOP, "/tickets?qty=4", "pay", "declined", "0", PHONE))
    rows.append((t("09:03:10"), "shop", "198.51.100.120", "-", SHOP, "/tickets?qty=4", "pay", "accepted", "0", PHONE))
    for _ in range(40):
        when = datetime(2026, 10, 24, 6, 30) + timedelta(seconds=rng.randrange(4 * 3600))
        rows.append((stamp(when), "web", rng.choice(DONORS), "-", SITE, rng.choice(["/", "/visit", "/exhibitions", "/events", "/shop"]),
                     "get", "200", str(rng.randrange(5000, 80000)), rng.choice([PC, PHONE])))
    for user, ip in DESKS.items():
        for _ in range(3):
            when = datetime(2026, 10, 24, 9, 15) + timedelta(seconds=rng.randrange(75 * 60))
            rows.append((stamp(when), "mail", ip, user, POST, "/inbox", "read", "success", str(rng.randrange(10000, 60000)), PC))
    return rows


def main() -> None:
    rows = story() + noise(random.Random(2410))
    rows.sort(key=lambda r: (r[0], r[1], r[3]))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(COLUMNS)
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
