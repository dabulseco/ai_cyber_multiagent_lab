"""Generate data/worlds/payments_practice_hall/: the world behind the practice "Payments Console Basics".

Nettlewick Village Hall pays six suppliers once a month. In the week before the October run two letters came by
email, each saying a supplier had changed bank, and the hall clerk made both changes. A third supplier really did
move bank, by phone, three weeks before the run. Every value is written out below and nothing is random, so
running this twice writes the same bytes. tests/lab/test_payments_practice_content.py pins what the walk-through
teaches:

  C-31 and C-32 (the two letters) move two suppliers to one account and give one contact number
  C-30 (the phoned change) was made by the treasurer after ringing back the landline on file
  P-402 and P-403 would go to the letters' account; a hold stops them and keeps two suppliers waiting
  a restore without a lock is undone by the later tries A-1 and A-2; a locked payee refuses them
  a contact by a detail on file reaches the supplier; one by the number in a letter reaches the letter's writer,
    and Verify then says what that call cost
  the oil supplier's phone and email on file were confirmed on two different dates, so a date names one line
  no phone label in a change is a label on file for any supplier, and none ends as a bank detail does

A bank detail is an invented bank's name and four digits. No account number is held in full, and a phone is named
in words. The practice uses the payments console only, so events.csv holds its header row and nothing else.

Run from the repo root:  python scripts/gen_world_payments_practice_hall.py
"""
from __future__ import annotations

from pathlib import Path
import json

OUT = Path(__file__).resolve().parents[1] / "data" / "worlds" / "payments_practice_hall"
COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

NOW, RUN, LAST_RUN = "2026-10-27T14:00:00Z", "2026-10-30T09:00:00Z", "2026-09-30T09:00:00Z"
CONTACTS = "2026-10-27T16:00:00Z"  # the hall makes its calls on Tuesday afternoon, before the run
TREASURER, CLERK = "h.garside (treasurer)", "e.tolhurst (hall clerk)"
HALL_ADDRESS, HALL_DEVICE = "10.137.0.12", "the hall office laptop"
LATER_ADDRESS, LATER_DEVICE = "203.0.113.121", "a free webmail account"  # used only at Verify
LETTER_NUMBER = "a mobile ending 58"  # the contact number both letters gave: nobody's number on file

# Bank details: an invented bank and the last four digits, and never more.
DETAILS = [
    ("D-1", "Wrenfield Mutual", "3318"),
    ("D-2", "Dewpond Savings", "6042"),
    ("D-3", "Wrenfield Mutual", "9157"),
    ("D-4", "Oxlip Building Society", "2760"),  # the account the grounds firm closed
    ("D-5", "Dewpond Savings", "4483"),  # and the one it moved to
    ("D-6", "Oxlip Building Society", "8821"),
    ("D-7", "Wrenfield Mutual", "5206"),
    ("D-90", "Quaymoor Direct", "7306"),  # where both letters point
    ("D-91", "Quaymoor Direct", "1184"),  # where the later tries point
]

# (id, name, phone on file, confirmed, email on file, confirmed, details on file now, the details that are its own,
#  this month's amount, last month's amount, where last month's went)
PAYEES = [
    ("S-01", "Pennywort Cleaning", "the mobile ending 37", "2026-02-17", "accounts@pennywort-cleaning.example", "2026-02-17",
     "D-1", "D-1", "240.00", "240.00", "D-1"),
    ("S-02", "Sallowfield Heating Oil", "the landline ending 14", "2025-11-04", "office@sallowfield-oil.example", "2026-03-19",
     "D-90", "D-2", "1185.50", "312.00", "D-2"),
    ("S-03", "Cobnut Kitchen Catering", "the mobile ending 62", "2026-05-12", "hello@cobnut-kitchen.example", "2025-08-21",
     "D-90", "D-3", "362.40", "298.75", "D-3"),
    ("S-04", "Marlpit Grounds Care", "the landline ending 09", "2026-10-08", "office@marlpit-grounds.example", "2025-06-30",
     "D-5", "D-5", "180.00", "180.00", "D-4"),
    ("S-05", "Yarrowby Electrical", "the mobile ending 81", "2026-01-26", "jobs@yarrowby-electrical.example", "2026-01-26",
     "D-6", "D-6", "96.75", "154.20", "D-6"),
    ("S-06", "Hobbin Piano Tuning", "the landline ending 45", "2025-12-09", "tuning@hobbin-pianos.example", "2025-12-09",
     "D-7", "D-7", "85.00", "85.00", "D-7"),
]


def changes() -> list:
    return [
        {"id": "C-30", "time": "2026-10-08T11:20:00Z", "payee": "S-04",
         "by": f"{TREASURER}, after ringing back the landline on file", "address": HALL_ADDRESS, "device": HALL_DEVICE,
         "channel": "phone", "from": "D-4", "to": "D-5", "contact_given": ""},
        {"id": "C-31", "time": "2026-10-22T16:40:00Z", "payee": "S-02", "by": f"{CLERK}, from a letter sent by email",
         "address": HALL_ADDRESS, "device": HALL_DEVICE, "channel": "email request", "from": "D-2", "to": "D-90",
         "contact_given": LETTER_NUMBER},
        {"id": "C-32", "time": "2026-10-23T09:15:00Z", "payee": "S-03", "by": f"{CLERK}, from a letter sent by email",
         "address": HALL_ADDRESS, "device": HALL_DEVICE, "channel": "email request", "from": "D-3", "to": "D-90",
         "contact_given": LETTER_NUMBER},
    ]


def wrong_number(payee_id: str, name: str, hour: int) -> dict:
    """What a call to the number in a letter cost. It follows when that payee was rung on it, whatever else was done."""
    return {"when": {"met": {"payees_reached": [[payee_id, ["number in the change"]]]}},
            "event": {"time": f"2026-10-30T{hour}:30:00Z",
                      "text": f"{name} says nobody there took a call from the hall on {LETTER_NUMBER}. That number came with the "
                              "letter, so whoever wrote the letter answered it. The 'yes' the hall heard on that call tells it "
                              "nothing, and that person now knows the hall is checking."}}


def payments() -> list:
    sent = [{"id": f"P-30{n}", "payee": p[0], "amount": p[9], "state": "sent", "sent": LAST_RUN, "to": p[10]}
            for n, p in enumerate(PAYEES, 1)]
    pending = [{"id": f"P-40{n}", "payee": p[0], "amount": p[8], "state": "pending"} for n, p in enumerate(PAYEES, 1)]
    return sent + pending


def world() -> dict:
    every = [f"P-40{n}" for n in range(1, 7)]
    return {
        "id": "payments_practice_hall",
        "events_file": "events.csv",
        "accounts": {},
        "sessions": [],
        "blocked_ips": [],
        "followups": [],
        "payments": {
            "now": NOW,
            "run": {"time": RUN, "name": "October supplier payments", "contacts_time": CONTACTS},
            "controls": [
                "Suppliers are paid once a month, in one run, by bank transfer.",
                "A change of bank details asked for by email is made by the hall clerk when the letter is on the supplier's "
                "headed paper.",
                "A change asked for by phone is made by the treasurer, after ringing the supplier back on the phone on file.",
                "A change takes effect at once. No second person looks at it before the run.",
            ],
            "details": [{"id": did, "bank": bank, "last4": last4} for did, bank, last4 in DETAILS],
            # 'own' is never shown: the bank details that are really the supplier's.
            "payees": [{"id": p[0], "name": p[1], "phone_on_file": p[2], "phone_confirmed": p[3], "email_on_file": p[4],
                        "email_confirmed": p[5], "details": p[6], "own": [p[7]], "locked": False} for p in PAYEES],
            "changes": changes(),
            "payments": payments(),
            # Never shown before Verify. A locked payee refuses a try; otherwise its bank details become the try's.
            "verify": {"attempts": [
                {"id": "A-1", "time": "2026-10-28T20:05:00Z", "payee": "S-03", "to": "D-91", "address": LATER_ADDRESS,
                 "device": LATER_DEVICE},
                {"id": "A-2", "time": "2026-10-29T07:30:00Z", "payee": "S-02", "to": "D-91", "address": LATER_ADDRESS,
                 "device": LATER_DEVICE},
            ]},
            "followups": [
                {"when": [{"met": {"payments_paid": every}}, {"met": {"payees_locked": ["S-02", "S-03"]}}],
                 "event": {"time": "2026-10-30T12:00:00Z",
                           "text": "Every supplier was paid in this run, and each payment reached the supplier it was for."}},
                {"when": {"not_met": {"payments_safe": ["P-402", "P-403"]}},
                 "event": {"time": "2026-10-30T15:00:00Z",
                           "text": "A payment in this run reached an account that does not belong to the supplier. The treasurer "
                                   "has asked the hall's bank to try to get it back. The supplier is still owed the money."}},
                {"when": [{"met": {"payments_safe": ["P-402"]}}, {"not_met": {"payments_paid": ["P-402"]}}],
                 "event": {"time": "2026-11-02T09:30:00Z",
                           "text": "Sallowfield Heating Oil was not paid in this run. It will not deliver the hall's oil until it "
                                   "is paid."}},
                {"when": {"not_met": {"payments_paid": ["P-404"]}},
                 "event": {"time": "2026-11-02T10:00:00Z",
                           "text": "Marlpit Grounds Care rang the treasurer. Its October payment has not reached its bank."}},
                wrong_number("S-02", "Sallowfield Heating Oil", 16),
                wrong_number("S-03", "Cobnut Kitchen Catering", 17),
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
    section = world()["payments"]
    print(f"wrote {len(section['payees'])} payees, {len(section['changes'])} changes and {len(section['payments'])} payments to {OUT}")


if __name__ == "__main__":
    main()
