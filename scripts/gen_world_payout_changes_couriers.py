"""Generate data/worlds/payout_changes_couriers: the payments console and the SIEM behind the Chapter 19 lab.

Lanternway Couriers is a co-operative of thirty self-employed riders, paid every Friday. On the afternoon of
Thursday 17 December the bank details of eight riders change within forty minutes. This script writes both
files of the world from one plan, so that the payments console and the co-operative's own records in the SIEM
(portal sign-ins, the office mail gateway, the office phone log and the payment system's staff log) always agree.

A bank detail is an invented bank's name and four digits. No account number, and no phone number, is written in
full anywhere.

Nothing here is drawn by chance. Every value that varies comes from a hash of a label, so the script gives the
same two files every time, on every machine.

Run from the repo root:  python scripts/gen_world_payout_changes_couriers.py
"""
from __future__ import annotations

from datetime import date, datetime, timedelta
from pathlib import Path
import csv
import hashlib
import io
import json

OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "payout_changes_couriers"
COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

ORGANISATION = "Lanternway Couriers"
DOMAIN = "lanternway.example"
PORTAL, MAIL, PHONES, PAY = f"riders.{DOMAIN}", f"mail.{DOMAIN}", f"phones.{DOMAIN}", f"pay.{DOMAIN}"
NOW = "2026-12-17T16:30:00Z"  # the briefing's "now": a Thursday
RUN_TIME = "2026-12-18T10:00:00Z"
CONTACTS_TIME = "2026-12-17T18:00:00Z"  # the office makes its calls on Thursday evening
RUN_NAME = "Friday rider payments"
SIEM_FROM = date(2026, 11, 30)  # a Monday
WEDNESDAY, THURSDAY, FRIDAY = date(2026, 12, 16), date(2026, 12, 17), date(2026, 12, 18)
LAST_RUN = date(2026, 12, 11)

# Outside addresses: the three documentation ranges, with a last number that no other world uses.
FREE_LAST = (202, 206, 207, 208, 209, 210, 213, 214, 215, 216, 217, 218, 219)
POOL = [f"{net}.{last}" for last in FREE_LAST for net in ("192.0.2", "198.51.100", "203.0.113")]
SHARED_ADDRESS = "203.0.113.207"  # six of Thursday's changes, and Wednesday night's sign-ins
LATER_ADDRESS = "198.51.100.218"  # Friday morning's attempts: in no record before Verify
QUILL_SERVER, POSTWREN_SERVER, OTHER_SERVER = "192.0.2.213", "198.51.100.213", "203.0.113.216"
RIDER_POOL = [a for a in POOL if a not in (SHARED_ADDRESS, LATER_ADDRESS, QUILL_SERVER, POSTWREN_SERVER, OTHER_SERVER)]
NOTICE_SERVER = "10.57.0.10"
STAFF = {"o.farrant": ("Odile Farrant", "10.57.1.21", "PAY-01"), "t.skerry": ("Tobin Skerry", "10.57.1.22", "PAY-02"),
         "m.venn": ("Mara Venn", "10.57.1.23", "PAY-03")}
CLERK, DESK = "t.skerry", "m.venn"

BANKS = ("Marlwick Bank", "Corriedale Building Society", "Ashbeck Savings", "Greywether Bank", "Fenholt Credit Union")
ONLINE_BANK = "Pellmoor Direct"
MAIL_DOMAINS = ("quillmail.example", "postwren.example")
LOOKALIKE_DOMAIN = "quill-mail.example"
GIVEN_NUMBER = "a mobile ending 83"

RIDERS = (("Tariq", "Aldergrove"), ("Mei", "Arkwell"), ("Kwame", "Birkett"), ("Sofia", "Brackenridge"), ("Ines", "Calloway"),
          ("Dmitri", "Copley"), ("Aroha", "Dowsett"), ("Callum", "Drayton"), ("Nadia", "Elsworth"), ("Jonas", "Everleigh"),
          ("Lucia", "Fenwright"), ("Emeka", "Garrick"), ("Freya", "Holbeck"), ("Hamza", "Ingleby"), ("Yuki", "Jessop"),
          ("Rafael", "Kettering"), ("Bronwen", "Lomax"), ("Samir", "Merrow"), ("Elodie", "Northcott"), ("Mateo", "Oakhurst"),
          ("Agnes", "Penhale"), ("Idris", "Quarmby"), ("Petra", "Rusk"), ("Olu", "Sedgwick"), ("Hana", "Tennant"),
          ("Leon", "Underhay"), ("Carys", "Vyner"), ("Anton", "Wexcombe"), ("Zofia", "Yeoward"), ("Marek", "Zeller"))

# Who is who. The console never says any of this.
PORTAL_SIX = ("R-1003", "R-1008", "R-1012", "R-1019", "R-1024", "R-1027")  # changed from the shared address
EMAILED = "R-1005"  # changed by the office, on an emailed request
MOVED = "R-1017"  # changed her own bank details
ATTACKED_AGAIN = ("R-1012", "R-1024")  # two of the six, on Friday at 08:30
NOT_TRIED = ("R-1001", "R-1010", "R-1021", "R-1030")  # Wednesday night's sign-ins left these four alone
ASKED_IN_BULK = ("R-1004", "R-1016", "R-1028")  # three riders with no change at all: contacting all three is contacting in bulk
WITH_ONLINE_BANK = "R-1026"  # has banked with the online bank for years, with no change
EARLIER = (("R-1009", "C-488", "2026-09-08T18:22:41Z"), ("R-1015", "C-507", "2026-10-27T07:48:15Z"),
           ("R-1022", "C-519", "2026-11-19T20:05:33Z"))  # riders who moved bank in earlier months
# Thursday's eight changes, in time order: (change, payee, hour, minute, second).
THURSDAY_CHANGES = (("C-531", "R-1008", 14, 3, 12), ("C-532", "R-1024", 14, 7, 40), ("C-533", "R-1003", 14, 12, 5),
                    ("C-534", EMAILED, 14, 19, 30), ("C-535", "R-1027", 14, 22, 48), ("C-536", MOVED, 14, 27, 16),
                    ("C-537", "R-1012", 14, 33, 9), ("C-538", "R-1019", 14, 41, 27))

DEVICES = (("iPhone, Safari", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Safari/604.1"),
           ("Android phone, Chrome 126", "Mozilla/5.0 (Linux; Android 14; Pixel 7) Chrome/126.0 Mobile"),
           ("Android phone, Chrome 125", "Mozilla/5.0 (Linux; Android 13; SM-A546B) Chrome/125.0 Mobile"),
           ("Mac computer, Safari", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1"))
SHARED_DEVICE = ("Windows computer, Firefox 102", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:102.0) Firefox/102.0")
OFFICE_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/126.0"

RIDER_SUBJECTS = ("Can-I-swap-my-Saturday-shift", "Cargo-bike-needs-a-new-chain", "Which-zone-am-I-in-next-week",
                  "Lost-a-delivery-bag", "Holiday-dates-in-January", "Late-drop-on-Mill-Lane-explained", "New-lights-for-the-night-shift")
CALL_NOTES = ("asking-about-next-week's-shifts", "running-late-for-a-shift", "a-puncture;-needs-cover", "asking-when-the-zones-change",
              "a-parcel-nobody-was-in-for")
CUSTOMER_NOTES = ("a-shop-asking-where-its-delivery-is", "a-new-customer-asking-for-prices", "a-cafe-booking-a-daily-run")


def h(*parts) -> int:
    """A fixed number for a label: the same on every run and every machine."""
    return int(hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:8], 16)


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(day: date, hour: int, minute: int = 0, second: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, second)


def days(first: date, last: date):
    return [first + timedelta(days=n) for n in range((last - first).days + 1)]


def row(moment, index, src, user, host, uri, action, status, agent="-"):
    return (stamp(moment), index, src, user, host, uri, action, status, "0", agent)


# ---- the riders ---------------------------------------------------------------------------------------

class Rider:
    def __init__(self, number: int, first: str, last: str):
        self.id = f"R-{1001 + number}"
        self.name = f"{first} {last}"
        self.login = f"{first}.{last}".lower()
        self.address = RIDER_POOL[(number * 7) % len(RIDER_POOL)]
        self.device, self.agent = DEVICES[h("device", self.login) % len(DEVICES)]
        self.phone_ending = 10 + (number * 37 + 12) % 90
        mail_domain = MAIL_DOMAINS[0] if self.id == EMAILED else MAIL_DOMAINS[h("mail", self.login) % 2]
        self.email = f"{self.login}@{mail_domain}"
        self.mail_server = QUILL_SERVER if mail_domain == MAIL_DOMAINS[0] else POSTWREN_SERVER
        self.bank = ONLINE_BANK if self.id == WITH_ONLINE_BANK else BANKS[h("bank", self.login) % len(BANKS)]

    def confirmed(self, what: str) -> str:
        return (date(2025, 1, 6) + timedelta(days=h(what, self.login) % 680)).isoformat()


def riders():
    return [Rider(n, first, last) for n, (first, last) in enumerate(RIDERS)]


def by_id():
    return {r.id: r for r in riders()}


def tried():
    """The accounts Wednesday night's sign-ins went through, in the order they were tried."""
    return sorted((r for r in riders() if r.id not in NOT_TRIED), key=lambda r: h("tried", r.login))


# ---- the payments console ------------------------------------------------------------------------------

class Details:
    """Bank details: a bank's name and four digits, each pair once and no four digits twice."""

    def __init__(self):
        self.items, self._used = [], set()

    def add(self, bank: str, label: str) -> str:
        n = h("last4", label)
        while f"{1000 + n % 9000}" in self._used:
            n += 1
        last4 = f"{1000 + n % 9000}"
        self._used.add(last4)
        self.items.append({"id": f"D-{101 + len(self.items)}", "bank": bank, "last4": last4})
        return self.items[-1]["id"]


def other_bank(bank: str, label: str) -> str:
    choices = [b for b in BANKS if b != bank]
    return choices[h("other bank", label) % len(choices)]


def follow(when, time, text):
    return {"when": when, "event": {"time": time, "text": text}}


def payments_section():
    people, details = riders(), Details()
    usual = {r.id: details.add(r.bank, r.login) for r in people}  # what each rider was paid to last Friday
    now_on_file, own = dict(usual), {r.id: [usual[r.id]] for r in people}
    changes = []
    for payee, change, when in EARLIER:  # they moved to the bank they use now, months ago
        r = by_id()[payee]
        before = details.add(other_bank(r.bank, r.login), f"before {r.login}")
        changes.append({"id": change, "time": when, "payee": payee, "by": f"{r.login} (rider account)", "address": r.address,
                        "device": r.device, "channel": "portal", "from": before, "to": usual[payee], "contact_given": ""})
    clerk_name, clerk_address, clerk_desk = STAFF[CLERK]
    for change, payee, hour, minute, second in THURSDAY_CHANGES:
        r = by_id()[payee]
        made = {"id": change, "time": stamp(at(THURSDAY, hour, minute, second)), "payee": payee, "by": f"{r.login} (rider account)",
                "address": r.address, "device": r.device, "channel": "portal", "from": usual[payee], "contact_given": ""}
        if payee == MOVED:
            made["to"] = details.add(other_bank(r.bank, r.login), f"moved {r.login}")
            own[payee] = [made["to"]]  # she closed the old account
        else:
            made["to"] = details.add(ONLINE_BANK, f"thursday {r.login}")
            if payee == EMAILED:
                made.update(by=f"{CLERK} (office)", address=clerk_address, device=f"office desktop {clerk_desk}", channel="email request",
                            contact_given=GIVEN_NUMBER)
            else:
                made.update(address=SHARED_ADDRESS, device=SHARED_DEVICE[0])
        now_on_file[payee] = made["to"]
        changes.append(made)
    payees = [{"id": r.id, "name": r.name, "phone_on_file": f"the mobile on file ending {r.phone_ending}",
               "phone_confirmed": r.confirmed("phone"), "email_on_file": r.email, "email_confirmed": r.confirmed("email"),
               "details": now_on_file[r.id], "own": own[r.id], "locked": False} for r in people]
    sent, pending = [], []
    for n, r in enumerate(people):
        last, this = h("pay", r.login, LAST_RUN), h("pay", r.login, FRIDAY)
        sent.append({"id": f"P-{7001 + n}", "payee": r.id, "amount": f"{180 + last % 460}.{(last // 460) % 100:02d}", "state": "sent",
                     "sent": stamp(at(LAST_RUN, 10)), "to": usual[r.id]})
        pending.append({"id": f"P-{7031 + n}", "payee": r.id, "amount": f"{180 + this % 460}.{(this // 460) % 100:02d}", "state": "pending"})
    attempts = [{"id": f"A-{n}", "time": stamp(at(FRIDAY, 8, 30 + n - 1, 14 * n)), "payee": payee,
                 "to": details.add(ONLINE_BANK, f"friday {payee}"), "address": LATER_ADDRESS, "device": SHARED_DEVICE[0]}
                for n, payee in enumerate(ATTACKED_AGAIN, start=1)]

    pay_of = {p["payee"]: p["id"] for p in pending}
    seven = sorted(PORTAL_SIX + (EMAILED,))
    seven_pay = [pay_of[p] for p in seven]
    untouched_pay = [pay_of[r.id] for r in people if r.id not in seven and r.id != MOVED]
    seven_changes = [c["id"] for c in changes if c["payee"] in seven]
    moved, emailed = by_id()[MOVED], by_id()[EMAILED]
    old, new = (next(d for d in details.items if d["id"] == i) for i in (usual[MOVED], now_on_file[MOVED]))
    phone, email, number = "phone on file", "email on file", "number in the change"
    others = [r.id for r in people if r.id not in seven]  # the riders nobody else changed: the rider who moved, and the rest
    # The six whose portal passwords someone else holds are heard on the phone on file. The rider whose portal password
    # held, and whose request came from another domain, may be heard on either detail on file.
    heard = [[p, [phone, email] if p == EMAILED else [phone]] for p in seven]
    six_by_phone = [[p, [phone]] for p in PORTAL_SIX]
    six_by_either = [[p, [phone, email]] for p in PORTAL_SIX]
    followups = [
        follow({"not_met": {"payments_safe": seven_pay}}, "2026-12-18T10:40:00Z",
               f"The office rang {ONLINE_BANK} at 10:40 about pay sent this morning to accounts opened there this month. The bank said "
               "the money had already been moved on, and it could not promise to get any of it back. The co-operative will have to pay "
               "those riders a second time from its own funds."),
        follow([{"met": {"payments_safe": seven_pay}}, {"not_met": {"payments_paid": seven_pay}}], "2026-12-18T12:30:00Z",
               "At least one rider whose bank details were changed by someone else on Thursday was not paid in this run. No money was "
               "lost, but the rider waits until Monday, when the office can pay by hand."),
        follow({"not_met": {"payments_paid": [pay_of[MOVED]]}}, "2026-12-18T12:10:00Z",
               f"{moved.name} rang the office at 12:10. Her pay had not reached her new account at {new['bank']}. She had rung on "
               "Thursday, before she changed her details, to say she was moving bank."),
        follow({"not_met": {"payees_not_restored": [MOVED]}}, "2026-12-18T12:20:00Z",
               f"The bank details on file for {moved.name} had been put back to {old['bank']} ending {old['last4']}. She closed that "
               "account last week. The office had to ask her to make her change a second time."),
        follow({"not_met": {"payments_paid": untouched_pay}}, "2026-12-18T11:30:00Z",
               "At least one rider whose bank details nobody changed this week did not get this week's pay in their own account. The "
               "office phone rang all morning, and some riders said they would take no weekend shifts until they were paid."),
        follow({"not_met": {"payees_locked": seven}}, "2026-12-18T12:00:00Z",
               "A check at 12:00 found that the bank details could still be changed on at least one account that someone else changed "
               "on Thursday. Whoever changed them once could change them again before the next run."),
        follow({"not_met": {"payees_restored": seven}}, "2026-12-18T12:05:00Z",
               "A check at 12:05 found Thursday's new bank details still on file for at least one rider who did not ask for them. "
               "Until they are put back, every run to come pays those details."),
        follow([{"met": {"payees_contacted": [[EMAILED, [phone, email, number]]]}}, {"not_met": {"payees_contacted": [[EMAILED, [phone, email]]]}}],
               "2026-12-18T10:25:00Z",
               f"The call to {GIVEN_NUMBER} told the person who answered that the office was checking. At 10:25 a new email came from "
               f"{emailed.login}@{LOOKALIKE_DOMAIN}. It asked the office to send this week's pay by hand to the new account 'as the "
               "change has been confirmed'."),
        follow({"not_met": {"payees_reached": heard}}, "2026-12-18T13:00:00Z",
               "By 13:00 the office had not heard, on a contact detail it could rely on, from every rider whose bank details were "
               "changed by someone else. One of them rang in: she had found a notice of the change in an inbox she seldom reads. She "
               "uses the same password on other sites, and nobody had told her to change it."),
        follow([{"met": {"payees_reached": six_by_either}}, {"not_met": {"payees_contacted": six_by_phone}}], "2026-12-18T10:50:00Z",
               "An email about Thursday's change went to the mailbox on file for at least one rider whose portal account was signed "
               "in to from an address that is not theirs. The notice of the change went to that mailbox on Thursday, and nobody "
               "answered it. The office could not tell who read its email or who wrote back, so it could not rely on the answer."),
        follow({"not_met": {"payees_not_locked": others}}, "2026-12-18T12:40:00Z",
               "A check at 12:40 found a lock on at least one rider whose bank details nobody else had changed. A locked rider cannot "
               "update their own bank details in the portal. Riders who tried were turned away and rang the office to ask why."),
        follow({"met": {"payees_reached": [[p, [phone, email]] for p in ASKED_IN_BULK]}}, "2026-12-18T11:15:00Z",
               "On Thursday evening the office asked riders about a change when they had no change to their bank details this week. "
               "Many rang back on Friday morning to ask if their pay was safe. Riders with other questions could not get through."),
        follow([{"met": {"payees_reached": [[MOVED, [phone]]]}}, {"met": {"payees_reached": [[MOVED, [email]]]}}], "2026-12-18T12:15:00Z",
               f"{moved.name} was asked about her change twice, by phone and by email. She had rung the office on Thursday, before "
               "she made it, to say she was moving bank. She asked whether anyone at the office reads the phone log."),
        follow({"met": {"changes_grouped": seven_changes}}, "2026-12-18T11:00:00Z",
               f"At 11:00 the co-operative sent {ONLINE_BANK} your record of which changes belong together. It matched what the bank "
               "could see from its side, and the bank froze those accounts the same morning."),
        follow({"not_met": {"changes_grouped": seven_changes}}, "2026-12-18T11:00:00Z",
               f"At 11:00 the co-operative sent {ONLINE_BANK} your record of which changes belong together. The bank said it did not "
               "match what it could see from its side. It asked for the list again and froze nothing on Friday."),
        follow([{"met": {"payments_paid": seven_pay + [pay_of[MOVED]] + untouched_pay}}], "2026-12-18T12:00:00Z",
               "By 12:00 every rider had been paid, each into an account of their own."),
    ]
    return {
        "now": NOW,
        "run": {"time": RUN_TIME, "name": RUN_NAME, "contacts_time": CONTACTS_TIME},
        "controls": [
            "A rider can change their own bank details in the riders' portal. The change takes effect at once.",
            "The portal asks for a password to sign in. A rider who is signed in can change their bank details.",
            "After ten wrong passwords in an hour on one account, the portal locks that account for an hour.",
            "The office may change a rider's bank details when the rider asks by email or by phone. The staff member confirms the "
            "request with the rider first.",
            "After each change to bank details, the portal sends a notice to the rider's email address on file.",
            "A payment run pays each rider to the bank details on file when the run starts.",
        ],
        "payees": payees, "details": details.items, "changes": changes, "payments": sent + pending,
        "verify": {"attempts": attempts},
        "followups": sorted(followups, key=lambda f: f["event"]["time"]),  # told in the order they happen
    }


# ---- the SIEM -------------------------------------------------------------------------------------------

def signin(moment, address, login, status, agent):
    return row(moment, "portal", address, login, PORTAL, "/signin", "signin", status, agent)


def changed(moment, address, login, agent):
    return row(moment, "portal", address, login, PORTAL, "/account/bank-details", "update", "success", agent)


def rider_day(r: Rider, day: date):
    """A rider's own sign-in on a day they ride: once, from their usual address and device."""
    if h("rides", r.login, day) % 7 >= 5 or (r.id == MOVED and day == THURSDAY):
        return []
    n = h("signin", r.login, day)
    moment = at(day, 6) + timedelta(seconds=n % (13 * 3600))
    found = []
    if h("mistyped", r.login, day) % 19 == 0:
        found.append(signin(moment - timedelta(seconds=14 + n % 20), r.address, r.login, "failure", r.agent))
    return found + [signin(moment, r.address, r.login, "success", r.agent)]


def wednesday_night():
    """From 22:41 on Wednesday: one address works through a list of accounts, a few passwords each."""
    moment, found = at(WEDNESDAY, 22, 41, 5), []
    for r in tried():
        entered = r.id in PORTAL_SIX
        for k in range((1 if entered else 2) + h("wrong", r.login) % 2):
            found.append(signin(moment, SHARED_ADDRESS, r.login, "failure", SHARED_DEVICE[1]))
            moment += timedelta(seconds=9 + h("gap", r.login, k) % 17)
        if entered:
            found.append(signin(moment, SHARED_ADDRESS, r.login, "success", SHARED_DEVICE[1]))
            moment += timedelta(seconds=21 + h("look", r.login) % 30)
    return found


def thursday_afternoon():
    """The portal's own record of the seven changes riders' accounts made, and the sign-in before each."""
    found = []
    for change, payee, hour, minute, second in THURSDAY_CHANGES:
        r, moment = by_id()[payee], at(THURSDAY, hour, minute, second)
        if payee == EMAILED:
            continue
        address, agent = (r.address, r.agent) if payee == MOVED else (SHARED_ADDRESS, SHARED_DEVICE[1])
        found.append(signin(moment - timedelta(seconds=58 + h("before", change) % 45), address, r.login, "success", agent))
        found.append(changed(moment, address, r.login, agent))
    return found


def inbound(moment, server, sender, box, subject):
    return row(moment, "mail", server, box, MAIL, f"/inbound?from={sender}&subject={subject}", "receive", "delivered")


def mail_records():
    people, found = riders(), []
    for day in days(SIEM_FROM, THURSDAY):
        if day.weekday() >= 5:
            continue
        for j in range(2 + h("mails", day) % 2):
            n = h("mail", day, j)
            r = people[n % len(people)]
            found.append(inbound(at(day, 8 + n % 9, (n // 9) % 60, (n // 540) % 60), r.mail_server, r.email, "rider-desk",
                                 RIDER_SUBJECTS[(n // 7) % len(RIDER_SUBJECTS)]))
    emailed = by_id()[EMAILED]
    found += [
        inbound(at(date(2026, 12, 3), 9, 12, 44), emailed.mail_server, emailed.email, "payments-desk", "Thanks-for-sorting-last-week's-pay"),
        inbound(at(date(2026, 12, 9), 17, 31, 6), emailed.mail_server, emailed.email, "payments-desk", "Can-I-have-my-November-statement"),
        inbound(at(THURSDAY, 11, 48, 22), OTHER_SERVER, f"{emailed.login}@{LOOKALIKE_DOMAIN}", "payments-desk",
                "New-bank-details-before-Friday;-to-confirm-ring-my-new-mobile-ending-83"),
    ]
    for _, payee, hour, minute, second in THURSDAY_CHANGES:  # the notice goes to the email address on file
        found.append(row(at(THURSDAY, hour, minute, second) + timedelta(seconds=4), "mail", NOTICE_SERVER, "portal-notices", MAIL,
                         f"/send?to={by_id()[payee].email}&subject=Your-bank-details-were-changed", "send", "delivered"))
    return found


def call(moment, staff, direction, who, matches, note):
    end = "from" if direction == "inbound" else "to"
    return row(moment, "phone", "-", staff, PHONES, f"/call?{end}=mobile-ending-{who}&matches={matches}&note={note}", direction, "answered")


def phone_records():
    people, found = riders(), []
    taken = {r.phone_ending for r in people} | {int(GIVEN_NUMBER.rsplit(" ", 1)[1])}
    spare = [n for n in range(10, 100) if n not in taken]
    for day in days(SIEM_FROM, THURSDAY):
        if day.weekday() >= 5:
            continue
        for j in range(2):
            n = h("call", day, j)
            moment = at(day, 9 + n % 8, (n // 8) % 60, (n // 480) % 60)
            staff = DESK if n % 4 else "o.farrant"
            if n % 3 == 0:  # a caller who is no rider: an ending that no rider has on file, and not the one the email gave
                found.append(call(moment, staff, "inbound", spare[(n // 11) % len(spare)], "no-rider", CUSTOMER_NOTES[(n // 5) % len(CUSTOMER_NOTES)]))
            else:
                r = people[(n // 13) % len(people)]
                found.append(call(moment, staff, "inbound", r.phone_ending, f"{r.id}-phone-on-file", CALL_NOTES[(n // 5) % len(CALL_NOTES)]))
    moved = by_id()[MOVED]
    found += [
        call(at(THURSDAY, 14, 10, 33), DESK, "inbound", moved.phone_ending, f"{MOVED}-phone-on-file",
             "moving-bank;-told-she-can-change-her-details-in-the-portal"),
        call(at(THURSDAY, 14, 15, 50), CLERK, "outbound", GIVEN_NUMBER.rsplit(" ", 1)[1], "no-rider",
             f"confirming-the-bank-change-{EMAILED}-asked-for-by-email"),
    ]
    return found


def office_records():
    found = []
    for day in days(SIEM_FROM, THURSDAY):
        if day.weekday() >= 5:
            continue
        for login, (_, address, desk) in STAFF.items():
            n = h("office", login, day)
            found.append(row(at(day, 8, 5 + n % 40, (n // 40) % 60), "office", address, login, PAY, "/signin", "signin", "success",
                             f"{desk} {OFFICE_AGENT}"))
        if day.weekday() == 4:
            found.append(row(at(day, 10), "office", NOTICE_SERVER, "payrun", PAY, f"/run?name=friday-rider-payments&payments={len(RIDERS)}",
                             "run", "success"))
    _, address, desk = STAFF[CLERK]
    change = next(c for c in THURSDAY_CHANGES if c[1] == EMAILED)
    found.append(row(at(THURSDAY, *change[2:]), "office", address, CLERK, PAY,
                     f"/payee/{EMAILED}/bank-details?asked-by=email&confirmed-by=call-to-mobile-ending-83", "update", "success",
                     f"{desk} {OFFICE_AGENT}"))
    return found


def records():
    found = wednesday_night() + thursday_afternoon() + mail_records() + phone_records() + office_records()
    for day in days(SIEM_FROM, THURSDAY):
        for r in riders():
            found += rider_day(r, day)
    return sorted((r for r in found if r[0] < NOW), key=lambda r: (r[0], r[1], r[3], r[5]))


# ---- the two files --------------------------------------------------------------------------------------

def build():
    """(world.json, events.csv) as text."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    writer.writerows(records())
    world = {
        "id": "payout_changes_couriers", "events_file": "events.csv",
        "accounts": {login: {"enabled": True, "mfa": True} for login in STAFF},
        "sessions": [], "blocked_ips": [], "followups": [],
        "payments": payments_section(),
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
