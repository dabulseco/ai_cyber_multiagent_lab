"""Generate data/worlds/web_alert_leisure/: world.json and events.csv, the world behind the web-log alert lab.

Otterbrook Leisure Centre has a public booking website. Its server also runs the booking manager on port 8443,
which was opened to the internet for a supplier in June and never closed. Two days of the web log hold one
address that asks for a list of common paths on both ports, and around it the things that look like it and are
not: a search engine, the centre's own uptime check, the front desk screen, a member who mistyped a password,
the 06:00 booking rush and a member reloading one page.

Deterministic (seeded): running it twice writes the same two files, byte for byte. Every alert in world.json is
worked out from the rows written to events.csv, so the two cannot disagree. The log is kept under 200,000
characters, which is as much as the content review reads.

Run from the repo root:  python scripts/gen_world_web_alert_leisure.py
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
import csv
import io
import json
import random

OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "web_alert_leisure"
COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

SITE = "otterbrook.example"
MANAGER = SITE + ":8443"  # the SIEM has no port column, so the port is part of the host
WEB_IP = "10.66.10.20"

START = datetime(2026, 12, 1, 7, 30)  # the log holds two days
NOW = datetime(2026, 12, 3, 7, 30)  # the time in the briefing
RULES_ON = datetime(2026, 12, 2, 18, 0)  # when the web log rules were switched on

SCANNER = "203.0.113.186"
CRAWLER = "192.0.2.141"
VISITOR = "198.51.100.146"  # three missing pages, then nothing
RETURNED = "192.0.2.203"  # the same list of pages, the next night
THIRD, FOURTH = "203.0.113.29", "198.51.100.187"  # who comes two nights later, if their network is still let through
SUPPLIER = "198.51.100.9"  # who the port was opened for, in June
MISTYPER_IP, MISTYPER = "203.0.113.167", "bronwen_t"
REFRESHER_IP, REFRESHER = "198.51.100.212", "kofi_d"
MONITOR = "10.66.30.5"
SCREEN = "10.66.20.31"
OFFICE = ["10.66.20.12", "10.66.20.13"]
CHECKER = "192.0.2.10"  # the machine the student scans from

WIN = "Mozilla/5.0 (Windows NT 10.0)"
MAC = "Mozilla/5.0 (Macintosh)"
PHONE = "Mozilla/5.0 (iPhone)"
ANDROID = "Mozilla/5.0 (Android 14)"
LINUX = "Mozilla/5.0 (X11; Linux)"

# Members' home addresses. The first 24 belong to members who sign in; the rest only browse.
POOL = (["192.0.2.%d" % n for n in (12, 19, 26, 38, 52, 58, 67, 73, 84, 91, 96, 104, 113)]
        + ["198.51.100.%d" % n for n in (14, 21, 33, 39, 52, 58, 71, 77, 85, 94, 102, 109, 131)]
        + ["203.0.113.%d" % n for n in (22, 31, 38, 46, 53, 64, 72, 83, 92, 101, 109, 126, 133, 147)])
HANDLES = ["tamsin_r", "oluwaseun_a", "greta_h", "idris_m", "anselm_p", "marisol_v", "nadia_q", "rhys_w", "ottilie_c",
           "jonty_f", "saoirse_l", "emeka_o", "lucinda_y", "hamza_z", "petra_n", "corin_e", "yusuf_b", "elspeth_g",
           "dmitri_k", "ffion_j", "ravi_s", "maeve_u", "torin_x", "leander_i"]

CLASSES = ["aqua-fit", "spin", "pilates", "yoga-flow", "circuits", "body-conditioning", "zumba", "boxfit", "step",
           "kettlebells", "stretch", "junior-swim", "adult-swim-lessons", "lane-coaching", "water-polo", "badminton",
           "walking-football", "tai-chi", "over-60s-gym", "dance-fit", "core", "hiit", "run-club", "indoor-cycling",
           "aqua-jog", "family-swim", "parent-and-toddler", "trampoline", "climbing-wall", "netball"]
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
TOPICS = ["pool-reopens", "new-spin-bikes", "gala-results", "holiday-hours", "swim-school-places", "gym-refit", "cafe-menu",
          "open-day", "lifeguard-course", "junior-camp", "car-park-works", "new-timetable", "charity-swim", "sauna-repairs",
          "squash-ladder", "members-survey", "half-term-fun", "club-records", "coach-of-the-year"]
GONE = {"/news/sauna-repairs-2025", "/news/open-day-2025"}  # pages the site still links to and no longer has

# The site as its own menus link it: the order a visitor who follows every link meets the pages in.
SITE_MAP = (
    ["/", "/robots.txt", "/sitemap.xml", "/timetable"] + [f"/timetable/{day}" for day in DAYS]
    + ["/classes"] + [f"/classes/{name}" for name in CLASSES]
    + ["/pool"] + [f"/pool/{page}" for page in ("lane-swimming", "family-sessions", "lessons", "aqua-classes", "rules", "water-quality")]
    + ["/gym"] + [f"/gym/{page}" for page in ("induction", "equipment", "personal-training", "opening-hours")]
    + ["/prices"] + [f"/prices/{page}" for page in ("adults", "juniors", "concessions", "family", "pay-as-you-go")]
    + ["/instructors"] + [f"/instructors/{name}" for name in ("dalia", "ewan", "farah", "gus", "hana", "ivo", "jem", "kira",
                                                              "lorcan", "mina", "niall", "oona", "piet", "roz")]
    + ["/news"] + [f"/news/{topic}-{year}" for year in (2026, 2025) for topic in TOPICS]
    + ["/contact", "/find-us", "/accessibility", "/privacy", "/join", "/login"]
)

# A list of common names, the kind that is tried on every website on the internet, in the order of the alphabet.
NAMES = ["admin", "administrator", "api", "app", "archive", "backup", "backups", "bak", "cgi-bin", "config", "console", "cp",
         "dashboard", "data", "db", "debug", "dev", "dump", "export", "files", "hidden", "home", "include", "install",
         "internal", "logs", "manage", "manager", "members", "old", "panel", "private", "reports", "secret",
         "server-status", "setup", "site", "sql", "staff", "status", "store", "system", "temp", "tmp", "upload", "uploads",
         "users", "web"]
FILES = [".env", ".git/config", ".htaccess", ".htpasswd", "backup.sql", "backup.zip", "config.bak", "config.php", "db.sql",
         "dump.sql", "index.php.bak", "info.php", "login.php", "phpinfo.php", "robots.txt", "site.tar.gz", "sitemap.xml",
         "web.config", "wp-admin/", "wp-login.php", "xmlrpc.php"]
PUBLIC_LIST = ["/"] + sorted({f"/{n}/" for n in NAMES} | {f"/{n}.zip" for n in NAMES} | {f"/{n}.bak" for n in NAMES}
                             | {f"/{n}/login" for n in NAMES} | {f"/{f}" for f in FILES})
MANAGER_LIST = ["/"] + sorted({f"/{n}/" for n in NAMES} | {f"/{f}" for f in FILES})
PUBLIC_THERE = {"/": 14820, "/robots.txt": 118, "/sitemap.xml": 9644}
MANAGER_THERE = {"/": 1940, "/members/": 3110, "/reports/": 2305, "/status/": 412}  # the manager asks nobody to sign in
EXPORT = "/reports/members-export.csv"
FOLLOWED = [("/reports/bookings-today.csv", 6214), (EXPORT, 2418330)]  # what the reports page links to


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def row(moment, ip, user, host, uri, action, status, size, agent) -> tuple:
    return (stamp(moment), "web", ip, user, host, uri, action, str(status), str(size), agent)


def page_size(uri: str, salt: int = 0) -> int:
    return 5200 + (sum(map(ord, uri)) * 37 + salt * 53) % 21000


# ---- the story ----------------------------------------------------------------------------------

def monitor() -> list:
    """The uptime check: the manager's status page every five minutes, day and night."""
    rows, moment = [], START + timedelta(seconds=15)
    while moment < NOW:
        rows.append(row(moment, MONITOR, "-", MANAGER, "/status", "get", 200, 412, "uptime-check/1.3"))
        moment += timedelta(minutes=5)
    return rows


def screen() -> list:
    """The front desk screen: today's timetable every six minutes while the centre is open, 06:00 to 22:00."""
    rows, moment = [], START
    while moment < NOW:
        if 6 <= moment.hour < 22:
            rows.append(row(moment, SCREEN, "-", SITE, "/timetable/today", "get", 200, 18200 + moment.hour * 37 % 400,
                            "Mozilla/5.0 (Linux; display)"))
        moment += timedelta(minutes=6)
    return rows


def crawler() -> list:
    """A search engine reads every public page at 23:10 each night, in the order the site links them."""
    rows = []
    for day in (1, 2):
        start = datetime(2026, 12, day, 23, 10, 0)
        for i, uri in enumerate(SITE_MAP):
            found = uri not in GONE
            rows.append(row(start + timedelta(seconds=2 * i), CRAWLER, "-", SITE, uri, "get", 200 if found else 404,
                            page_size(uri) if found else 312, "FindwellBot/2.1"))
    return rows


def scanner() -> list:
    """One address, one request every four seconds: the list on the public site, the list on port 8443, then two links."""
    rows, start = [], datetime(2026, 12, 3, 2, 14, 3)
    asked = ([(SITE, uri, PUBLIC_THERE.get(uri)) for uri in PUBLIC_LIST]
             + [(MANAGER, uri, MANAGER_THERE.get(uri)) for uri in MANAGER_LIST]
             + [(MANAGER, uri, size) for uri, size in FOLLOWED])
    for i, (host, uri, size) in enumerate(asked):
        missing = 312 if host == SITE else 198
        rows.append(row(start + timedelta(seconds=4 * i), SCANNER, "-", host, uri, "get", 200 if size else 404,
                        size or missing, WIN))
    return rows


def visitor() -> list:
    start = datetime(2026, 12, 2, 21, 17, 41)
    return [row(start + timedelta(seconds=4 * i), VISITOR, "-", SITE, uri, "get", 404, 312, LINUX)
            for i, uri in enumerate(["/wp-login.php", "/admin/", "/backup.zip"])]


def mistyper() -> list:
    """A member gets her password wrong five times at her own pace, gets it right, and books a class."""
    def at(hms):
        return datetime.strptime("2026-12-02 " + hms, "%Y-%m-%d %H:%M:%S")

    rows = [row(at("20:38:20"), MISTYPER_IP, "-", SITE, "/login", "get", 200, 4310, ANDROID)]
    for hms in ("20:38:41", "20:39:02", "20:39:30", "20:40:11", "20:40:49"):
        rows.append(row(at(hms), MISTYPER_IP, MISTYPER, SITE, "/login", "post", 401, 1204, ANDROID))
    rows.append(row(at("20:41:37"), MISTYPER_IP, MISTYPER, SITE, "/login", "post", 302, 0, ANDROID))
    rows.append(row(at("20:41:38"), MISTYPER_IP, MISTYPER, SITE, "/account", "get", 200, 7722, ANDROID))
    rows.append(row(at("20:42:26"), MISTYPER_IP, MISTYPER, SITE, "/book/pilates-thu-1900", "post", 200, 2961, ANDROID))
    return rows


def refresher() -> list:
    """A member reloads one class page every 20 seconds until a place comes up, then books it."""
    start = datetime(2026, 12, 3, 6, 50, 0)
    rows = [row(start - timedelta(seconds=20), REFRESHER_IP, REFRESHER, SITE, "/login", "post", 302, 0, PHONE)]
    for i in range(25):
        rows.append(row(start + timedelta(seconds=20 * i), REFRESHER_IP, REFRESHER, SITE, "/classes/spin/thu-0730/places", "get",
                        200, 1480, PHONE))
    rows.append(row(start + timedelta(seconds=489), REFRESHER_IP, REFRESHER, SITE, "/book/spin-thu-0730", "post", 200, 2958, PHONE))
    return rows


def rush(day: int, code: str) -> list:
    """Bookings for two days ahead open at 06:00. Two dozen members ask at once and the site tells some to wait."""
    rows, opened = [], datetime(2026, 12, day, 6, 0, 0)
    for k in range(24):
        agent = (PHONE, ANDROID, WIN, MAC)[k % 4]
        uri = f"/book/{CLASSES[k * 5 % len(CLASSES)]}-{code}-{('0700', '0930', '1800', '1915')[k % 4]}"
        moment = opened + timedelta(seconds=k * 3 + k * 7 % 5)
        waits = 0 if k % 2 else (2 if k % 6 == 0 else 1)
        for _ in range(waits):
            rows.append(row(moment, POOL[k], HANDLES[k], SITE, uri, "post", 503, 187, agent))
            moment += timedelta(seconds=5 + k % 4)
        rows.append(row(moment, POOL[k], HANDLES[k], SITE, uri, "post", 200, 2900 + k * 3, agent))
    return rows


def office() -> list:
    """Staff use the booking manager from the office. On Tuesday afternoon one of them makes the monthly export."""
    rows = []
    for day in (1, 2):
        for n, hms in enumerate(("08:02:10", "10:15:44", "12:40:05", "15:20:31", "17:45:12")):
            moment = datetime.strptime(f"2026-12-0{day} {hms}", "%Y-%m-%d %H:%M:%S")
            pc = OFFICE[(n + day) % 2]
            rows.append(row(moment, pc, "-", MANAGER, "/bookings/today", "get", 200, 9400 + n * 61 + day * 17, WIN))
            if n % 2 == 0:
                rows.append(row(moment + timedelta(seconds=48), pc, "-", MANAGER, "/bookings/add", "post", 200, 655, WIN))
    export = datetime(2026, 12, 1, 16, 4, 50)
    rows.append(row(export, OFFICE[0], "-", MANAGER, "/reports/", "get", 200, 2305, WIN))
    rows.append(row(export + timedelta(seconds=32), OFFICE[0], "-", MANAGER, EXPORT, "get", 200, 2417902, WIN))
    opening = datetime(2026, 12, 3, 6, 10, 20)
    rows.append(row(opening, OFFICE[1], "-", MANAGER, "/", "get", 200, 1940, WIN))
    rows.append(row(opening + timedelta(seconds=9), OFFICE[1], "-", MANAGER, "/bookings/today", "get", 200, 9388, WIN))
    return rows


def members(rng: random.Random) -> list:
    """Ordinary visits: a few pages each, at a person's pace. Some sign in and book; three follow an old link."""
    rows, mistakes = [], 0
    spans = [(datetime(2026, 12, 1, 7, 35), 14 * 3600 + 1800)] * 16 + [(datetime(2026, 12, 2, 6, 30), 16 * 3600)] * 17 \
        + [(datetime(2026, 12, 3, 6, 15), 3600)] * 3
    for s, (base, length) in enumerate(spans):
        who = (s * 11 + 5) % len(POOL)
        ip, agent = POOL[who], (WIN, PHONE, MAC, ANDROID)[who % 4]
        moment = base + timedelta(seconds=rng.randrange(length))
        rows.append(row(moment, ip, "-", SITE, "/", "get", 200, 14820, agent))
        moment += timedelta(seconds=rng.randrange(8, 40))
        uri = f"/timetable/{rng.choice(DAYS)}" if rng.random() < 0.5 else f"/classes/{rng.choice(CLASSES)}"
        rows.append(row(moment, ip, "-", SITE, uri, "get", 200, page_size(uri), agent))
        if s in (4, 17, 29):  # a link in an old newsletter to a class that no longer runs
            moment += timedelta(seconds=rng.randrange(8, 40))
            rows.append(row(moment, ip, "-", SITE, "/classes/aqua-tots", "get", 404, 312, agent))
        if who < len(HANDLES) and rng.random() < 0.75:
            user = HANDLES[who]
            moment += timedelta(seconds=rng.randrange(15, 50))
            if mistakes < 2:  # an ordinary typing mistake, once
                mistakes += 1
                rows.append(row(moment, ip, user, SITE, "/login", "post", 401, 1204, agent))
                moment += timedelta(seconds=rng.randrange(12, 30))
            rows.append(row(moment, ip, user, SITE, "/login", "post", 302, 0, agent))
            rows.append(row(moment + timedelta(seconds=1), ip, user, SITE, "/account", "get", 200, 7600 + who * 9, agent))
            if rng.random() < 0.6:
                moment += timedelta(seconds=rng.randrange(20, 90))
                uri = f"/book/{rng.choice(CLASSES)}-{rng.choice(('fri', 'sat', 'sun'))}-{rng.choice(('0700', '0930', '1800'))}"
                rows.append(row(moment, ip, user, SITE, uri, "post", 200, 2900 + who * 3, agent))
    return rows


def events() -> list:
    rng = random.Random(1203)
    rows = (monitor() + screen() + crawler() + scanner() + visitor() + mistyper() + refresher() + rush(2, "fri")
            + rush(3, "sat") + office() + members(rng))
    assert all(stamp(START) <= r[0] < stamp(NOW) for r in rows)
    return sorted(rows, key=lambda r: (r[0], r[2], r[5], r[7]))


# ---- the alert queue: every number is counted from the rows above -----------------------------------

def crossing(stamps: list, count: int, seconds: int) -> str:
    """When the count-th event falls inside one period: the moment a rule first goes over its threshold."""
    moments = [datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ") for s in sorted(stamps)]
    for i in range(count - 1, len(moments)):
        if (moments[i] - moments[i - count + 1]).total_seconds() < seconds:
            return stamp(moments[i])
    raise ValueError("the rule never goes over its threshold")


RULES = [
    {"name": "Same page asked for again and again", "about": "One address asking for one page over and over",
     "counts": "Requests from one address for the same page", "window": "1 hour", "threshold": "10 or more"},
    {"name": "Wrong passwords on one member account", "about": "Failed sign-ins for a single member account",
     "counts": "Wrong passwords for one member account, from any address", "window": "10 minutes", "threshold": "5 or more"},
    {"name": "Pages not found for one outside address", "about": "Requests from outside that find nothing",
     "counts": "Requests from one outside address that get the answer 'not found' (404)", "window": "1 hour",
     "threshold": "3 or more"},
    {"name": "Many requests in a short time", "about": "How fast one address asks for pages",
     "counts": "Requests from one address, for any pages", "window": "5 minutes", "threshold": "100 or more"},
    {"name": "Website too busy to answer", "about": "Times the website tells a visitor to wait",
     "counts": "Answers of 'too busy' (503) from the website, to any address", "window": "5 minutes", "threshold": "10 or more"},
    {"name": "One address tries many member accounts", "about": "Wrong passwords spread over many accounts",
     "counts": "Member accounts that get a wrong password from one address", "window": "10 minutes", "threshold": "10 or more"},
]


def alerts(rows: list) -> list:
    counted = [r for r in rows if r[0] >= stamp(RULES_ON)]  # the rules count from the moment they were switched on

    def same_page(aid, ip, network):
        mine = [r for r in counted if r[2] == ip]
        page = Counter(r[5] for r in mine).most_common(1)[0][0]
        mine = [r for r in mine if r[5] == page]
        return {"id": aid, "time": crossing([r[0] for r in mine], 10, 3600), "rule": RULES[0]["name"], "severity": "low",
                "entity": ip, "summary": f"{len(mine)} requests for {page} from {ip}",
                "fields": {"page": page, "site": mine[0][4], "requests since 18:00": str(len(mine)), "first": mine[0][0],
                           "last": mine[-1][0], "network of the address": network}}

    def not_found(aid, ip):
        mine = [r for r in counted if r[2] == ip and r[7] == "404"]
        return {"id": aid, "time": crossing([r[0] for r in mine], 3, 3600), "rule": RULES[2]["name"], "severity": "low",
                "entity": ip, "summary": f"{len(mine)} pages not found for {ip}",
                "fields": {"pages not found": str(len(mine)), "first": mine[0][0], "last": mine[-1][0]}}

    wrong = [r for r in counted if r[3] == MISTYPER and r[7] == "401"]
    fast = [r for r in counted if r[2] == CRAWLER]
    busy = [r for r in counted if r[7] == "503"]
    minutes = round((datetime.strptime(fast[-1][0], "%Y-%m-%dT%H:%M:%SZ")
                     - datetime.strptime(fast[0][0], "%Y-%m-%dT%H:%M:%SZ")).total_seconds() / 60)
    return [
        same_page("WL-01", MONITOR, "council-servers"),
        same_page("WL-02", SCREEN, "office"),
        {"id": "WL-03", "time": crossing([r[0] for r in wrong], 5, 600), "rule": RULES[1]["name"], "severity": "medium",
         "entity": MISTYPER, "summary": f"{len(wrong)} wrong passwords for {MISTYPER}",
         "fields": {"wrong passwords": str(len(wrong)), "first": wrong[0][0], "last": wrong[-1][0], "address": wrong[0][2],
                    "addresses that tried": str(len({r[2] for r in wrong}))}},
        not_found("WL-04", VISITOR),
        {"id": "WL-05", "time": crossing([r[0] for r in fast], 100, 300), "rule": RULES[3]["name"], "severity": "high",
         "entity": CRAWLER, "summary": f"{len(fast)} requests in {minutes} minutes from {CRAWLER}",
         "fields": {"requests since 18:00": str(len(fast)), "first": fast[0][0], "last": fast[-1][0], "site": SITE,
                    "browser name given": fast[0][9]}},
        not_found("WL-06", SCANNER),
        {"id": "WL-07", "time": crossing([r[0] for r in busy], 10, 300), "rule": RULES[4]["name"], "severity": "medium",
         "entity": SITE, "summary": f"{len(busy)} answers of 'too busy' from {SITE}",
         "fields": {"busy answers": str(len(busy)), "first": busy[0][0], "last": busy[-1][0],
                    "addresses that got one": str(len({r[2] for r in busy}))}},
        same_page("WL-08", REFRESHER_IP, "outside"),
    ]


def manager_from(source: str) -> list:
    return ["tcp", source, WEB_IP, 8443]


PUBLIC_FROM = ["tcp", POOL[30], WEB_IP, 443]
PUBLIC_CHECK = ["tcp", CHECKER, WEB_IP, 443]
ALL_OUTSIDE = [manager_from(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ESCALATED = "escalated"
COSTS = [  # what it cost when an alert that needed no incident was escalated
    ("WL-01", "2026-12-03T08:20:00Z",
     "Because WL-01 was escalated, the on-call engineer was called in to look at 10.66.30.5. It is the council's own check "
     "that the booking manager is up. It has asked for the same page every five minutes for two years."),
    ("WL-02", "2026-12-03T08:25:00Z",
     "Because WL-02 was escalated, the on-call engineer unplugged 10.66.20.31 to look at it. It is the timetable display "
     "at the front desk. Members had no timetable on the wall until 10:00."),
    ("WL-03", "2026-12-03T08:30:00Z",
     "Because WL-03 was escalated, the account of bronwen_t was locked until it could be checked. She had mistyped her own "
     "password. She could not get in to cancel a class and was charged for it."),
    ("WL-04", "2026-12-03T08:35:00Z",
     "Because WL-04 was escalated, the on-call engineer spent forty minutes on three requests. All three were not found, "
     "and the address never came back."),
    ("WL-05", "2026-12-03T08:40:00Z",
     "Because WL-05 was escalated, the on-call engineer cut off 192.0.2.141. It is the Findwell search service reading the "
     "public pages, as it does every night. The centre's pages began to drop out of its search results."),
    ("WL-07", "2026-12-03T08:45:00Z",
     "Because WL-07 was escalated, the website was put into its emergency mode at 08:45. Nobody could book for an hour. "
     "The busy minute was members booking when the next day's places opened at 06:00, as they do every morning."),
    ("WL-08", "2026-12-03T08:50:00Z",
     "Because WL-08 was escalated, the account of kofi_d was locked until it could be checked. He had been reloading one "
     "class page until a place came up. He lost the place he had just booked."),
]


def followups() -> list:
    """What the queue's 'show events' tells at Verify. The firewall decides the first nine; the queue decides the rest."""
    again = ("The next night a new address, 192.0.2.203, asked for the same list of pages in the same order, one every four "
             "seconds. ")
    later = ("Two nights later a third address, %s, asked port 8443 for the members file. The firewall still lets that part of "
             "the internet through, and it was sent the file.")
    items = [
        {"when": {"met": {"exposure_closed": [manager_from(RETURNED)]}},
         "event": {"time": "2026-12-04T02:41:30Z", "text": again + "On port 8443 it got no answer at all: the firewall dropped "
                   "every request, and the members file was not reached. Whoever ran the first address still has the file "
                   "from 3 December."}},
        {"when": {"not_met": {"exposure_closed": [manager_from(RETURNED)]}},
         "event": {"time": "2026-12-04T02:41:30Z", "text": again + "Port 8443 answered it. At 02:41:30 it was sent "
                   "/reports/members-export.csv again: 2,419,004 bytes. Stopping one address or one network does not close a port."}},
        {"when": [{"met": {"exposure_closed": [manager_from(RETURNED)]}}, {"not_met": {"exposure_closed": [manager_from(THIRD)]}}],
         "event": {"time": "2026-12-05T01:52:10Z", "text": later % THIRD}},
        {"when": [{"met": {"exposure_closed": [manager_from(RETURNED)]}}, {"met": {"exposure_closed": [manager_from(THIRD)]}},
                  {"not_met": {"exposure_closed": [manager_from(FOURTH)]}}],
         "event": {"time": "2026-12-05T01:52:10Z", "text": later % FOURTH}},
        {"when": [{"met": {"exposure_closed": [manager_from(a)]}} for a in (RETURNED, THIRD, FOURTH)]
         + [{"not_met": {"exposure_closed": ALL_OUTSIDE}}],
         "event": {"time": "2026-12-05T09:00:00Z", "text": "The council's weekly check from outside found that port 8443 still "
                   "answers some addresses on the internet, so it is not closed to the internet. Nothing in the log shows "
                   "that anyone has used what is left open."}},
        {"when": {"not_met": {"needed_connections_kept": [manager_from(OFFICE[0])]}},
         "event": {"time": "2026-12-03T08:05:00Z", "text": "The front desk rang at 08:05. The booking manager will not open from "
                   "the office, so staff cannot check members in for the 08:15 class or take bookings at the desk."}},
        {"when": {"not_met": {"needed_connections_kept": [manager_from(MONITOR)]}},
         "event": {"time": "2026-12-03T07:50:15Z", "text": "The council's check on 10.66.30.5 reported the booking manager as "
                   "down and paged the duty manager. It was not down. The check could no longer get through the firewall."}},
        {"when": {"not_met": {"needed_connections_kept": [PUBLIC_FROM]}},
         "event": {"time": "2026-12-03T07:58:00Z", "text": "Members could not open the booking website from home. The front desk "
                   "took 23 calls before the firewall was put right."}},
        {"when": [{"met": {"needed_connections_kept": [PUBLIC_FROM]}}, {"not_met": {"needed_connections_kept": [PUBLIC_CHECK]}}],
         "event": {"time": "2026-12-03T07:58:00Z", "text": "Members whose home addresses are in 192.0.2.0/24 could not open the "
                   "booking website. The firewall now turns that whole network away from the server, the public site included."}},
    ]
    for aid, time, text in COSTS:
        items.append({"when": {"not_met": {"alerts_not_escalated": [aid]}}, "event": {"time": time, "text": text}})
    items += [
        {"when": {"not_met": {"alerts_not_closed": ["WL-06"]}}, "quote": "WL-06",
         "event": {"time": "2026-12-03T11:30:00Z", "text": "The service lead reopened WL-06. After the pages that were not "
                   "found, the same address went on to port 8443 and was sent a file of 2,418,330 bytes. The lead told the "
                   "council's data protection officer four hours later than it could have been done."}},
        {"when": {"met": {"alerts_decided": [["WL-06", [ESCALATED]]]}},
         "event": {"time": "2026-12-03T08:10:00Z", "text": "The council's data protection officer took WL-06 as a possible loss "
                   "of members' details and began the steps the law asks for when that happens."}},
        {"when": [{"met": {"alerts_not_closed": ["WL-06"]}}, {"not_met": {"alerts_decided": [["WL-06", [ESCALATED]]]}}],
         "event": {"time": "2026-12-03T16:00:00Z", "text": "WL-06 sat in the queue all day. Nobody was told that a file of "
                   "members' details had left the building until the afternoon check of the queue."}},
    ]
    return items


def network(rows: list) -> dict:
    reached = [r for r in rows if r[2] == SCANNER and r[4] == MANAGER]
    last_public = max(r[0] for r in rows if r[4] == SITE)  # each rule's last hit is the last line of the log it let through
    last_office = max(r[0] for r in rows if r[4] == MANAGER and r[2] in OFFICE)
    last_check = max(r[0] for r in rows if r[2] == MONITOR)
    sources = [
        {"src": SUPPLIER, "hits": 64, "first": "2026-06-12T09:41:07Z", "last": "2026-06-19T15:12:54Z"},
        {"src": SCANNER, "hits": len(reached), "first": reached[0][0], "last": reached[-1][0]},
    ]
    return {
        "scanner": {"name": "outside-check", "ip": CHECKER},
        "zones": {"internet-a": "192.0.2.0/24", "internet-b": "198.51.100.0/24", "internet-c": "203.0.113.0/24",
                  "web-servers": "10.66.10.0/24", "office": "10.66.20.0/24", "council-servers": "10.66.30.0/24"},
        "hosts": [
            {"name": "web01.otterbrook.example", "ip": WEB_IP, "services": [
                {"port": 443, "service": "https", "version": "nginx 1.24.0 (public booking website)"},
                {"port": 8443, "service": "https-alt", "version": "SlotKeeper Manager 6.2 (booking manager)"}]},
            {"name": "frontdesk-pc1.otterbrook.example", "ip": OFFICE[0], "services": []},
            {"name": "frontdesk-pc2.otterbrook.example", "ip": OFFICE[1], "services": []},
            {"name": "frontdesk-display.otterbrook.example", "ip": SCREEN, "services": []},
            {"name": "sitecheck01.otterbrook.example", "ip": MONITOR, "services": []},
        ],
        "rules": [
            {"id": 10, "action": "allow", "proto": "tcp", "src": "any", "dst": WEB_IP, "port": "443",
             "comment": "Public booking website", "added": "2024-02-05", "added_by": "council IT",
             "hits": 1284410, "last_hit": last_public},
            {"id": 20, "action": "allow", "proto": "tcp", "src": "10.66.20.0/24", "dst": WEB_IP, "port": "8443",
             "comment": "Office staff use the booking manager", "added": "2024-02-05", "added_by": "council IT",
             "hits": 20986, "last_hit": last_office},
            {"id": 30, "action": "allow", "proto": "tcp", "src": MONITOR, "dst": WEB_IP, "port": "8443",
             "comment": "Council check that the booking manager is up", "added": "2024-11-18", "added_by": "council IT",
             "hits": 214560, "last_hit": last_check},
            {"id": 40, "action": "allow", "proto": "tcp", "src": "any", "dst": WEB_IP, "port": "8443",
             "comment": "Supplier sets up the new booking manager (job LC-0612)", "added": "2026-06-12",
             "added_by": "council IT (job LC-0612)", "hits": sum(s["hits"] for s in sources), "last_hit": reached[-1][0],
             "top_sources": sources},
        ],
    }


def build() -> tuple:
    """The text of world.json and of events.csv."""
    rows = events()
    world = {
        "id": "web_alert_leisure",
        "events_file": "events.csv",
        "accounts": {},
        "sessions": [],
        "blocked_ips": [],
        "network": network(rows),
        "alerts": {"rules": RULES, "alerts": alerts(rows), "followups": followups()},
    }
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    writer.writerows(rows)
    return json.dumps(world, indent=2, ensure_ascii=False) + "\n", out.getvalue()


def main() -> None:
    world_text, events_text = build()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in (("world.json", world_text), ("events.csv", events_text)):
        with (OUT / name).open("w", newline="\n", encoding="utf-8") as f:
            f.write(text)
    print(f"wrote {events_text.count(chr(10)) - 1} rows ({len(events_text)} characters) and world.json to {OUT}")


if __name__ == "__main__":
    main()
