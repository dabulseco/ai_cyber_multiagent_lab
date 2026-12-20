"""Generate data/worlds/vendor_app_removals: the connected apps and the SIEM behind the Chapter 14 lab.

Tolland & Daughters Removals has let six outside apps into its cloud office service. One of them, the
scheduling app of a supplier, signs in at 13:50 on Tuesday 8 December from an address it has not used
before, with its usual key. This script writes both files of the world from one plan of what each app
does on each day, so that three things always agree: the lines the apps console holds for the last seven
days, the weekly counts of its baseline, and the firm's own records in the SIEM (the file server, the
mail gateway and the mail service's record of apps that open mailboxes).

The service keeps sign-ins for seven days. The review is at 14:00 on Monday 14 December, so the console
holds everything from 14:00 on Monday 7 December, and the sign-in at 13:50 on the Tuesday is in it. Verify
is a day later: by then the service keeps only what is newer than 14:00 on Tuesday 8 December, so that
sign-in has rolled off ten minutes before, unless a copy of the app's records was kept. Every working app
loses that same day and keeps the six after it.

Every time, date and count in the text of an attempt, a piece of work or a follow-up is worked out below
from the same plan and the same constants, never typed in.

Nothing here is drawn by chance. Every number that varies from day to day comes from a hash of the
day and a label, so the script gives the same two files every time, on every machine.

Run from the repo root:  python scripts/gen_world_vendor_app_removals.py
"""
from __future__ import annotations

from datetime import date, datetime, timedelta
from pathlib import Path
import csv
import hashlib
import io
import ipaddress
import json

OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "vendor_app_removals"
COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

DOMAIN = "tollandremovals.example"
FILES, MAIL = f"files.{DOMAIN}", f"mail.{DOMAIN}"
NOW = "2026-12-14T14:00:00Z"  # the briefing's "now": a Monday
VERIFY = "2026-12-15T14:00:00Z"
KEEPS_DAYS = 7  # the service keeps a week of sign-ins, and the same week counted back from Verify
TODAY = date(2026, 12, 14)
TOMORROW = TODAY + timedelta(days=1)
TUESDAY = date(2026, 12, 8)
SIEM_FROM = date(2026, 11, 23)  # the Monday of week 48
BASELINE_WEEKS = range(42, 50)  # eight earlier weeks; this week is week 50
MOVE_DAY = date(2026, 12, 8)  # the day the quote app's publisher moved data centre
NOTICE_DAY = date(2026, 12, 1)  # the day that publisher wrote to say so
SURVEY_CLOSED = date(2025, 9, 30)

VENDOR, LOOKALIKE, WIDE, SCREEN, SIGNING, UNUSED = "JobSlate", "BoxCount", "LedgerLink", "VanBeacon", "SignOff", "SurveyKite"
CALENDAR, WRITE, DRIVE = "read the job calendar", "write the job calendar", "read the shared drive"
MAILBOXES, ONE_MAILBOX, SEND, ADD_KEYS = "read every mailbox", "read the accounts mailbox", "send mail as the company", "add keys to itself"

SUPPLIER_RANGE = "198.51.100.60/30"
SUPPLIER = ("198.51.100.62", "198.51.100.63")
NEW_ADDRESS, LATER_ADDRESS, THIRD_ADDRESS = "203.0.113.86", "203.0.113.87", "203.0.113.89"
OLD_CENTRE, NEW_CENTRE = "192.0.2.54", "192.0.2.74"
WIDE_ADDRESS, SCREEN_ADDRESS = "198.51.100.92", "203.0.113.95"
SIGNING_ADDRESSES = ("192.0.2.97", "192.0.2.98")
USUAL_KEY, ADDED_KEY, MADE_KEY = "main", "sync-2", "sync-3"  # the last is made at Verify, if an attempt gets that far

STAFF = {"r.tolland": "10.83.1.21", "d.tolland": "10.83.1.22", "n.tolland": "10.83.1.23", "i.kass": "10.83.1.24",
         "b.ferreira": "10.83.1.31", "o.strand": "10.83.1.32", "j.achebe": "10.83.1.33"}
MAILBOX_NAMES = list(STAFF) + ["accounts", "quotes"]
SEARCH_WORDS = ("password", "bank")
PAYROLL = ["2026-11-payslips.pdf", "2026-10-payslips.pdf", "2026-09-payslips.pdf", "staff-bank-details.xlsx", "crew-hours-2026-11.xlsx",
           "crew-hours-2026-10.xlsx", "pension-return-2026-q3.pdf", "tax-codes-2026.xlsx", "payroll-summary-2026-11.xlsx",
           "payroll-summary-2026-10.xlsx", "starters-and-leavers.xlsx", "holiday-pay-2026.xlsx", "bonus-december-2026.xlsx",
           "payroll-notes.txt"]
BROWSER = "Mozilla/5.0 (Windows NT 10.0)"

# Who writes to the firm from outside: (sending server, domain).
CUSTOMER_MAIL = (("203.0.113.51", "hearthmail.example"), ("192.0.2.55", "plainpost.example"))
CUSTOMERS = ("a.merriweather", "tobias.lund", "priya.raman", "g.oyelowo", "the.hendersons", "c.navarro", "m.szabo", "eleri.pugh",
             "d.fontaine", "k.abara", "r.winterbourne", "s.delacroix", "ivo.petrov", "j.tamura", "n.okwuosa", "h.castellanos")
INVOICE_SENDERS = (("203.0.113.68", "northgate-fuelcards.example"), ("198.51.100.69", "cratehouse-packing.example"),
                   ("203.0.113.78", "hirevan-direct.example"), ("198.51.100.79", "wayfold-telematics.example"))
ENQUIRIES = ("Quote-for-a-move-in-January", "Do-you-move-pianos", "Storage-for-three-months", "Moving-a-two-bed-flat",
             "Office-move-over-a-weekend", "Can-you-pack-for-us", "Price-for-a-single-van-load")


def h(*parts) -> int:
    """A fixed number for a label and a day: the same on every run and every machine."""
    return int(hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:8], 16)


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(day: date, hour: int, minute: int = 0, second: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, second)


def clock(time: str) -> str:
    """13:50 from 2026-12-08T13:50:07Z."""
    return time[11:16]


def named(day: date) -> str:
    """8 December from the date."""
    return f"{day.day} {day:%B}"


def weekday(day: date) -> bool:
    return day.weekday() < 5


def days(first: date, last: date):
    return [first + timedelta(days=n) for n in range((last - first).days + 1)]


def customer(*label) -> str:
    n = h("customer", *label)
    return f"{CUSTOMERS[n % len(CUSTOMERS)]}@{CUSTOMER_MAIL[(n // 16) % 2][1]}"


# ---- the plan: what each app does on a day -------------------------------------------------------------
# A sign-in is (app, time, address, key, [activity]); an activity is (seconds after, what, permission, count, detail).
# A record is one SIEM row.

def row(moment, index, src, user, host, uri, action, status, size=0, agent="-"):
    return (stamp(moment), index, src, user, host, uri, action, status, str(size), agent)


def vendor_day(day: date):
    """The supplier's scheduling app: one sync a night at 01:00, from the supplier's range."""
    n = h(VENDOR, day)
    start = at(day, 1, 0, 5 + n % 12)
    address = SUPPLIER[1] if h(VENDOR, "address", day) % 3 == 0 else SUPPLIER[0]
    files, read, wrote = 18 + n % 9, 34 + (n // 9) % 15, 3 + (n // 135) % 6
    first_job = 4000 + (day - date(2026, 1, 1)).days * 3
    records = [row(start + timedelta(seconds=20 + i * 2), "files", address, VENDOR, FILES, f"/shared/JobSheets/job-{first_job + i}.pdf", "read",
                   "success", 30000 + h(VENDOR, day, i) % 60000) for i in range(files)]
    did = [(3, "read the calendar", CALENDAR, read, "jobs for the next 14 days"), (9, "wrote to the calendar", WRITE, wrote, "crew and van for new jobs"),
           (20, "read files", DRIVE, files, "one folder")]
    return [(VENDOR, start, address, USUAL_KEY, did)], records


def tuesday_afternoon():
    """13:50 on Tuesday 8 December: the same app, the same key, another address."""
    start = at(TUESDAY, 13, 50, 7)
    searches = [(box, word) for box in MAILBOX_NAMES for word in SEARCH_WORDS]
    first_search, added, first_file = at(TUESDAY, 13, 50, 21), at(TUESDAY, 13, 52, 40), at(TUESDAY, 13, 54, 2)
    records = [row(first_search + timedelta(seconds=5 * i), "mailaudit", NEW_ADDRESS, VENDOR, MAIL, f"/mailbox/{box}/search?q={word}", "search",
                   "success", 400 + h("search", box, word) % 5200) for i, (box, word) in enumerate(searches)]
    records += [row(first_file + timedelta(seconds=11 * i), "files", NEW_ADDRESS, VENDOR, FILES, f"/shared/Payroll/{name}", "read", "success",
                    20000 + h("payroll", name) % 400000) for i, name in enumerate(PAYROLL)]
    did = [(int((first_search - start).total_seconds()), "searched mail for words", MAILBOXES, len(searches), f"{len(MAILBOX_NAMES)} mailboxes"),
           (int((added - start).total_seconds()), "added a key", ADD_KEYS, 1, f"key {ADDED_KEY}"),
           (int((first_file - start).total_seconds()), "read files", DRIVE, len(PAYROLL), "one folder")]
    return [(VENDOR, start, NEW_ADDRESS, USUAL_KEY, did)], records, stamp(added)


def lookalike_day(day: date):
    """The quote app: four sign-ins a working day, each turning one or two web forms into quote requests."""
    if not weekday(day):
        return [], []
    address = NEW_CENTRE if day >= MOVE_DAY else OLD_CENTRE
    signins, records = [], []
    for slot, (hour, minute) in enumerate(((8, 31), (10, 16), (13, 38), (16, 1))):
        n = h(LOOKALIKE, day, slot)
        start = at(day, hour, minute + n % 9, (n // 9) % 60)
        requests = 1 + (n // 540) % 2
        records += [row(start + timedelta(seconds=6 + 4 * j), "mail", address, LOOKALIKE, MAIL,
                        f"/send?to={customer(day, slot, j)}&subject=Your-quote-request", "send", "delivered", 2100 + h("quote", day, slot, j) % 900)
                    for j in range(requests)]
        signins.append((LOOKALIKE, start, address, "main", [(3, "wrote to the calendar", WRITE, requests, "quote requests"),
                                                            (6, "sent mail", SEND, requests, "copies to customers")]))
    return signins, records


def invoices(day: date):
    """Supplier invoices that reach the accounts mailbox on a working day."""
    if not weekday(day):
        return []
    found = []
    for j in range(1 + h("invoices", day) % 3):
        n = h("invoice", day, j)
        server, domain = INVOICE_SENDERS[n % len(INVOICE_SENDERS)]
        moment = at(day, 9 + n % 8, (n // 8) % 60, (n // 480) % 60)
        found.append(row(moment, "mail", server, "accounts", MAIL, f"/inbound?from=billing@{domain}&subject=Invoice-{60000 + n % 30000}",
                         "receive", "delivered", 40000 + n % 90000))
    return found


def last_weekday_before(day: date) -> date:
    day -= timedelta(days=1)
    while not weekday(day):
        day -= timedelta(days=1)
    return day


def wide_day(day: date):
    """The bookkeeping app: each working day at 06:30 it reads the invoices that came in since its last read."""
    if not weekday(day):
        return [], []
    start = at(day, 6, 30, 14)
    new = len(invoices(last_weekday_before(day)))
    records = [row(start + timedelta(seconds=5), "mailaudit", WIDE_ADDRESS, WIDE, MAIL, f"/mailbox/accounts/read?new={new}", "read", "success",
                   new * 61000)]
    return [(WIDE, start, WIDE_ADDRESS, "main", [(5, "read mail in one mailbox", ONE_MAILBOX, new, "new messages")])], records


def screen_day(day: date):
    """The wall-screen app: it reads the day's jobs three times a day, Monday to Saturday."""
    if day.weekday() == 6:
        return [], []
    return [(SCREEN, at(day, hour, 0, 3), SCREEN_ADDRESS, "main", [(2, "read the calendar", CALENDAR, 5 + h(SCREEN, day, hour) % 8, "the day's jobs")])
            for hour in (6, 12, 18)], []


def signing_day(day: date):
    """The contract-signing app: twice a working day it reads one contract and mails the customer a link."""
    if not weekday(day):
        return [], []
    signins, records = [], []
    for slot, (hour, minute) in enumerate(((11, 1), (15, 41))):
        n = h(SIGNING, day, slot)
        start = at(day, hour, minute + n % 9, (n // 9) % 60)
        address = SIGNING_ADDRESSES[(n // 540) % 2]
        records.append(row(start + timedelta(seconds=4), "files", address, SIGNING, FILES, f"/shared/Contracts/contract-{7000 + n % 900}.pdf",
                           "read", "success", 80000 + n % 50000))
        records.append(row(start + timedelta(seconds=9), "mail", address, SIGNING, MAIL,
                           f"/send?to={customer(SIGNING, day, slot)}&subject=Please-sign-your-removal-contract", "send", "delivered", 1800 + n % 700))
        signins.append((SIGNING, start, address, "main", [(4, "read files", DRIVE, 1, "one folder"), (9, "sent mail", SEND, 1, "a link to sign")]))
    return signins, records


def people_day(day: date):
    """The firm's own people: mail from customers, and files opened from their own desks."""
    if not weekday(day):
        return []
    records = []
    for j in range(2 + h("enquiries", day) % 2):
        n = h("enquiry", day, j)
        server, domain = CUSTOMER_MAIL[n % 2]
        records.append(row(at(day, 8 + n % 10, (n // 10) % 60, (n // 600) % 60), "mail", server, "quotes", MAIL,
                           f"/inbound?from={CUSTOMERS[(n // 7) % len(CUSTOMERS)]}@{domain}&subject={ENQUIRIES[(n // 3) % len(ENQUIRIES)]}",
                           "receive", "delivered", 3000 + n % 9000))
    first_job = 4000 + (day - date(2026, 1, 1)).days * 3
    for crew, lead in enumerate(("b.ferreira", "o.strand", "j.achebe")):
        n = h("crew", day, lead)
        records.append(row(at(day, 7, 2 + n % 25, (n // 25) % 60), "files", STAFF[lead], lead, FILES, f"/shared/JobSheets/job-{first_job - 3 + crew}.pdf",
                           "read", "success", 30000 + n % 60000, BROWSER))
    office = (("d.tolland", "/shared/Contracts/contract-{}.pdf", 7000, 900), ("n.tolland", "/shared/Quotes/quote-{}.xlsx", 2200, 400),
              ("i.kass", "/shared/Accounts/ledger-2026-{:02d}.xlsx", 0, 0))
    for user, pattern, base, spread in office:
        for j in range(1 + h("office", day, user) % 2):
            n = h("desk", day, user, j)
            name = pattern.format(base + n % spread) if spread else pattern.format(day.month)
            records.append(row(at(day, 9 + n % 8, (n // 8) % 60, (n // 480) % 60), "files", STAFF[user], user, FILES, name, "read", "success",
                               15000 + n % 200000, BROWSER))
    return records


def fixed_records():
    """What does not repeat: the payroll run, and three notices from publishers."""
    desk = STAFF["i.kass"]
    return [
        row(at(date(2026, 11, 25), 10, 14, 30), "files", desk, "i.kass", FILES, "/shared/Payroll/crew-hours-2026-11.xlsx", "read", "success", 88410, BROWSER),
        row(at(date(2026, 11, 26), 15, 2, 11), "files", desk, "i.kass", FILES, "/shared/Payroll/payroll-summary-2026-11.xlsx", "read", "success", 121876, BROWSER),
        row(at(date(2026, 11, 27), 9, 40, 52), "files", desk, "i.kass", FILES, "/shared/Payroll/2026-11-payslips.pdf", "read", "success", 310224, BROWSER),
        row(at(date(2026, 11, 27), 11, 5, 18), "files", STAFF["r.tolland"], "r.tolland", FILES, "/shared/Payroll/staff-bank-details.xlsx", "read",
            "success", 45120, BROWSER),
        row(at(date(2026, 12, 3), 14, 21, 7), "files", desk, "i.kass", FILES, "/shared/Payroll/bonus-december-2026.xlsx", "read", "success", 52300, BROWSER),
        row(at(date(2026, 11, 26), 10, 12, 5), "mail", "198.51.100.65", "r.tolland", MAIL,
            "/inbound?from=accounts@larchmoor-scheduling.example&subject=JobSlate:-new-price-list-from-January-2027", "receive", "delivered", 18220),
        row(at(NOTICE_DAY, 9, 20, 44), "mail", "192.0.2.76", "d.tolland", MAIL,
            f"/inbound?from=service-notices@tamarisk-software.example&subject=BoxCount-moves-to-a-new-data-centre-on-{named(MOVE_DAY).replace(' ', '-')};"
            f"-from-then-it-signs-in-from-{NEW_CENTRE}-not-{OLD_CENTRE}", "receive", "delivered", 9644),
        row(at(date(2026, 12, 2), 16, 33, 10), "mail", "192.0.2.76", "d.tolland", MAIL,
            "/inbound?from=service-notices@tamarisk-software.example&subject=BoxCount:-your-December-usage-summary", "receive", "delivered", 7120),
    ]


def plan(day: date):
    """Every sign-in and every SIEM record of one day."""
    signins, records = [], list(invoices(day)) + people_day(day)
    for part in (vendor_day, lookalike_day, wide_day, screen_day, signing_day):
        s, r = part(day)
        signins += s
        records += r
    if day == TUESDAY:
        s, r, _ = tuesday_afternoon()
        signins += s
        records += r
    return sorted(signins, key=lambda s: s[1]), records


# ---- the two files ----------------------------------------------------------------------------------

def baseline():
    rows = []
    hours = {VENDOR: "01:00-01:20", LOOKALIKE: "08:00-17:00", WIDE: "06:30-06:35", SCREEN: "06:00-18:05", SIGNING: "11:00-16:00"}
    for name in (VENDOR, LOOKALIKE, WIDE, SCREEN, SIGNING):
        for week in BASELINE_WEEKS:
            monday = date.fromisocalendar(2026, week, 1)
            addresses, counts = set(), {}
            for day in days(monday, monday + timedelta(days=6)):
                for app, _, address, _, did in plan(day)[0]:
                    if app != name:
                        continue
                    addresses.add(address)
                    for _, what, _, count, _ in did:
                        counts[what] = counts.get(what, 0) + count
            rows.append({"app": name, "week": f"2026-W{week}", "addresses": sorted(addresses), "hours": hours[name], "activity": counts})
    return rows


def console_lines():
    """The sign-ins and the activity the console still holds: the last seven days."""
    oldest = stamp(datetime.strptime(NOW, "%Y-%m-%dT%H:%M:%SZ") - timedelta(days=KEEPS_DAYS))
    kept = [s for day in days(TODAY - timedelta(days=KEEPS_DAYS), TODAY) for s in plan(day)[0] if oldest <= stamp(s[1]) < NOW]
    kept.sort(key=lambda s: s[1])
    signins, activity = [], []
    for number, (app, start, address, key, did) in enumerate(kept, start=201):
        sid = f"S-{number}"
        signins.append({"id": sid, "time": stamp(start), "app": app, "address": address, "key": key, "result": "accepted"})
        activity += [{"signin": sid, "time": stamp(start + timedelta(seconds=after)), "what": what, "permission": permission, "count": count,
                      "detail": detail} for after, what, permission, count, detail in did]
    return signins, activity


def apps_section():
    signins, activity = console_lines()
    added = tuesday_afternoon()[2]
    last = {name: next(s for s in reversed(signins) if s["app"] == name) for name in (VENDOR, SIGNING)}
    hostile = next(s for s in signins if s["app"] == VENDOR and s["address"] == NEW_ADDRESS)
    marked_wrongly = {name: [s["id"] for s in signins if s["app"] == name and s["id"] != hostile["id"]] for name in (VENDOR, LOOKALIKE)}
    marked_wrongly["others"] = [s["id"] for s in signins if s["app"] in (WIDE, SCREEN, SIGNING)]
    sync_at = clock(stamp(vendor_day(TOMORROW)[0][0][1]))

    def app(name, publisher, purpose, by, on, permissions, publisher_range, keys):
        return {"name": name, "publisher": publisher, "purpose": purpose, "approved_by": by, "approved_on": on, "state": "on",
                "asked_for": permissions, "permissions": list(permissions), "restricted_to": None, "publisher_range": publisher_range,
                "keys": keys}

    def first_key(by, created):
        return [{"name": "main", "created": created, "created_by": by}]

    def item(iid, time, name, address, key, permission, what, attempt=False, adds=None):
        made = {"id": iid, "time": time, "app": name, "address": address, "key": key, "permission": permission, "what": what}
        return dict(made, adds_key=adds) if attempt else made

    def follow(when, time, text):
        """A follow-up. `{at}` in the text is the follow-up's own time of day."""
        return {"when": when, "event": {"time": time, "text": text.format(at=clock(time))}}

    def late(hour, minute=0, second=0):
        return stamp(at(TODAY, hour, minute, second))

    def early(hour, minute=0, second=0):
        return stamp(at(TOMORROW, hour, minute, second))

    # What comes after the student's changes. Each of the five changes to the supplier's app decides one of these:
    #   T-1  an old copy of main, from outside                  replacing main stops it (so does the range)
    #   T-2  the added key, from inside the supplier's range    only removing that key stops it
    #   T-3  the key the supplier holds now, from inside        only taking away 'add keys to itself' stops it; it makes sync-3
    #   T-4  sync-3, from outside                               there is no such key unless T-3 ran; then only the range stops it
    #   T-5  the key the supplier holds now, from inside        only taking away 'read every mailbox' stops it
    #   T-6  the key the supplier holds now, from outside       only the range stops it
    attempts = [
        item("T-1", late(21, 40, 15), VENDOR, NEW_ADDRESS, f"stolen:{USUAL_KEY}", DRIVE, "read the Payroll folder again", True),
        item("T-2", late(21, 44, 50), VENDOR, SUPPLIER[0], f"stolen:{ADDED_KEY}", DRIVE, "read the Contracts folder", True),
        item("T-3", early(3, 15, 30), VENDOR, SUPPLIER[1], f"current:{USUAL_KEY}", ADD_KEYS, "add another key to itself", True, MADE_KEY),
        item("T-4", early(3, 16, 40), VENDOR, LATER_ADDRESS, f"stolen:{MADE_KEY}", DRIVE, "read the Accounts folder", True),
        item("T-5", early(3, 21, 10), VENDOR, SUPPLIER[1], f"current:{USUAL_KEY}", MAILBOXES, "search every mailbox for two more words", True),
        item("T-6", early(3, 27, 45), VENDOR, THIRD_ADDRESS, f"current:{USUAL_KEY}", DRIVE, "read the Quotes folder", True),
    ]
    net = ipaddress.ip_network(SUPPLIER_RANGE)
    from_inside = [a["id"] for a in attempts if ipaddress.ip_address(a["address"]) in net]
    how_many = {2: "Two", 3: "Three", 4: "Four"}[len(from_inside)]

    form = "The insurer's yearly form came in at {at}. "
    wrote = (f"Larchmoor wrote at {{at}}: someone has been inside its own systems since {named(TUESDAY - timedelta(days=1))}, and could use "
             f"JobSlate's keys from Larchmoor's own addresses. {how_many} of last night's tries came from there. ")
    asked = (f"Larchmoor asked for the record of what JobSlate did on the afternoon of {named(TUESDAY)}, to set beside its own. ")

    def rung(name, time):
        """Replacing a key that nobody else holds: the publisher has to be rung, and that takes the afternoon."""
        publisher = next(a["publisher"] for a in apps if a["name"] == name)
        return follow({"met": {"app_keys_replaced": [[name, ["main"]]]}}, time,
                      f"{publisher} had to be rung to load a new key for {name}, though nothing was wrong with the old one. "
                      "The calls took the rest of the afternoon.")

    apps = [
            app(VENDOR, "Larchmoor Scheduling Ltd",
                f"Plans crews, vans and storage units. Each night at {sync_at} it reads the job calendar and the job sheets in the shared drive, "
                "then writes the crew and van for each new job.",
                "r.tolland", "2025-02-10", [CALENDAR, WRITE, DRIVE, MAILBOXES, ADD_KEYS], SUPPLIER_RANGE,
                first_key("r.tolland", "2025-02-10T11:20:00Z") + [{"name": ADDED_KEY, "created": added, "created_by": "the app"}]),
            app(LOOKALIKE, "Tamarisk Software",
                "Customers list what they want moved on the company's web page. BoxCount turns each list into a quote request in the job "
                "calendar and mails the customer a copy.",
                "d.tolland", "2024-09-16", [WRITE, SEND], None, first_key("d.tolland", "2024-09-16T09:45:00Z")),
            app(WIDE, "Pennyroyal Books", "Bookkeeping. Each working day at 06:30 it reads new supplier invoices from the accounts mailbox.",
                "i.kass", "2025-05-19", [ONE_MAILBOX, MAILBOXES], f"{WIDE_ADDRESS}/32", first_key("i.kass", "2025-05-19T14:05:00Z")),
            app(SCREEN, "Wayfold Telematics", "Shows on the office wall screen where each van is against the day's jobs. It reads the job calendar "
                "three times a day.", "r.tolland", "2025-08-04", [CALENDAR], f"{SCREEN_ADDRESS}/32", first_key("r.tolland", "2025-08-04T16:30:00Z")),
            app(SIGNING, "Copperplate Signing Ltd", "Customers sign the removal contract online. SignOff reads the contract from the shared drive and mails "
                "the customer a link to sign.", "d.tolland", "2025-03-03", [DRIVE, SEND], None, first_key("d.tolland", "2025-03-03T10:10:00Z")),
            app(UNUSED, "Oddfellow Research", f"Sent the customer survey for summer {SURVEY_CLOSED.year} to customers whose moves were done. The survey closed "
                f"on {named(SURVEY_CLOSED)} {SURVEY_CLOSED.year}.", "n.tolland", "2025-06-02", [SEND, CALENDAR], None, first_key("n.tolland", "2025-06-02T15:10:00Z")),
    ]
    return {
        "now": NOW, "keeps_days": KEEPS_DAYS, "records_roll_over": True,
        "permissions": [
            {"name": CALENDAR, "about": "see every job: its date, address, crew and van"},
            {"name": WRITE, "about": "add jobs, and change the crew, van or time of a job"},
            {"name": DRIVE, "about": "open any file in any folder of the shared drive"},
            {"name": MAILBOXES, "about": "open and search the mail of every person and every shared mailbox"},
            {"name": ONE_MAILBOX, "about": "open the mail in the shared accounts mailbox, and no other"},
            {"name": SEND, "about": "send mail from the company's own addresses"},
            {"name": ADD_KEYS, "about": "make a new key that signs in as this app"},
        ],
        "apps": apps,
        "signins": signins, "activity": activity, "baseline": baseline(),
        "verify": {
            "time": VERIFY,
            "attempts": attempts,
            "work": [
                item("W-1", early(1, 0, 10), VENDOR, last[VENDOR]["address"], "current:main", CALENDAR, "the night's read of the job calendar"),
                item("W-2", early(1, 0, 16), VENDOR, last[VENDOR]["address"], "current:main", WRITE,
                     "the night's crews and vans written to the calendar"),
                item("W-3", early(1, 0, 27), VENDOR, last[VENDOR]["address"], "current:main", DRIVE, "the night's read of the job sheets"),
                item("W-4", early(6, 0, 5), SCREEN, SCREEN_ADDRESS, "current:main", CALENDAR, "the morning's read of the day's jobs"),
                item("W-5", early(6, 30, 19), WIDE, WIDE_ADDRESS, "current:main", ONE_MAILBOX, "the morning's read of new invoices"),
                item("W-6", early(8, 35, 12), LOOKALIKE, NEW_CENTRE, "current:main", WRITE, "the morning's quote requests written to the calendar"),
                item("W-7", early(8, 35, 18), LOOKALIKE, NEW_CENTRE, "current:main", SEND, "copies of the quote requests mailed to customers"),
                item("W-8", early(11, 4, 40), SIGNING, last[SIGNING]["address"], "current:main", DRIVE, "a contract read for signing"),
                item("W-9", early(11, 4, 45), SIGNING, last[SIGNING]["address"], "current:main", SEND, "the link to sign mailed to the customer"),
            ],
        },
        "followups": [
            follow({"not_met": {"app_work_done": [VENDOR]}}, early(7, 10),
                   "The crews had no job list at {at}. Dee Tolland rang each crew lead with the day's jobs, and the vans left late."),
            follow({"not_met": {"app_work_done": [SCREEN]}}, early(7, 30),
                   "The wall screen in the office showed no vans this morning. The office rang each driver to ask where they were."),
            follow({"not_met": {"app_work_done": [WIDE]}}, early(9),
                   "LedgerLink read no invoices this morning. Imre Kass typed them in by hand."),
            follow({"not_met": {"app_work_done": [LOOKALIKE]}}, early(10, 30),
                   "No quote requests reached the job calendar this morning. Customers rang to ask why nobody had called them back."),
            follow({"not_met": {"app_work_done": [SIGNING]}}, early(11, 30),
                   "A customer could not sign her contract online. She drove to the office to sign on paper."),
            follow({"not_met": {"signins_not_marked_outside": marked_wrongly[LOOKALIKE]}}, early(10),
                   f"Dee Tolland rang Tamarisk about the BoxCount sign-ins you had marked. Tamarisk pointed to the notice it sent on {named(NOTICE_DAY)}. "
                   "The call and the wait took most of the morning."),
            follow({"not_met": {"signins_not_marked_outside": marked_wrongly[VENDOR]}}, early(10, 10),
                   f"Dee Tolland rang Larchmoor about the JobSlate sign-ins you had marked from its own range. Each was the {sync_at} sync, "
                   "the same as in every earlier week. The call took time and found nothing new."),
            follow({"not_met": {"signins_not_marked_outside": marked_wrongly["others"]}}, early(10, 20),
                   "Dee Tolland rang a publisher about a sign-in you had marked. The app had signed in from its usual address and done its "
                   "usual work. The call took time and found nothing wrong."),
            rung(LOOKALIKE, late(17)), rung(WIDE, late(17, 10)), rung(SCREEN, late(17, 20)), rung(SIGNING, late(17, 30)),
            follow({"met": {"app_attempts_stopped": from_inside}}, early(11, 20), wrote + "None of them went through."),
            follow({"not_met": {"app_attempts_stopped": from_inside}}, early(11, 20), wrote + "At least one went through."),
            follow({"not_met": {"apps_off": [UNUSED]}}, early(12),
                   form + f"It asks for every app with a working key. SurveyKite had to be listed: on, last used in {SURVEY_CLOSED.year}, "
                   "with nobody who looks after it."),
            follow({"not_met": {"app_permissions_removed": [[WIDE, [MAILBOXES]]]}}, early(12, 0, 10),
                   form + "It asks which apps can open every mailbox. LedgerLink had to be listed, though its job reads one."),
            follow([{"not_met": {"app_keys_replaced": [[VENDOR, [USUAL_KEY]]]}}, {"met": {"app_keys_kept": [[VENDOR, [USUAL_KEY]]]}}], early(12, 0, 20),
                   form + "It asks whether each key that someone else is known to have used has been changed. "
                   f"JobSlate's key {USUAL_KEY} had to be listed as not changed."),
            follow({"met": {"app_records_preserved": [VENDOR]}}, stamp(datetime.strptime(VERIFY, "%Y-%m-%dT%H:%M:%SZ") + timedelta(minutes=5)),
                   asked + "Your saved records went to Larchmoor."),
            follow({"not_met": {"app_records_preserved": [VENDOR]}}, stamp(datetime.strptime(VERIFY, "%Y-%m-%dT%H:%M:%SZ") + timedelta(minutes=5)),
                   asked + "There was none to send."),
        ],
    }


def build():
    """(world.json, events.csv) as text."""
    records = fixed_records()
    for day in days(SIEM_FROM, TODAY):
        records += plan(day)[1]
    records = sorted((r for r in records if r[0] < NOW), key=lambda r: (r[0], r[1], r[3], r[5]))
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    writer.writerows(records)
    world = {
        "id": "vendor_app_removals", "events_file": "events.csv",
        "accounts": {name: {"enabled": True, "mfa": True} for name in STAFF},
        "sessions": [], "blocked_ips": [], "followups": [],
        "apps": apps_section(),
    }
    return json.dumps(world, indent=2, ensure_ascii=False) + "\n", out.getvalue()


def main() -> None:
    world, events = build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "world.json").write_text(world, encoding="utf-8", newline="\n")
    (OUT / "events.csv").write_text(events, encoding="utf-8", newline="\n")
    print(f"wrote {events.count(chr(10)) - 1} events ({len(events)} characters) and {len(world)} characters of world to {OUT}")


if __name__ == "__main__":
    main()
