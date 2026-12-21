"""The payments console."""
import copy

import pytest

from core.lab import payments as engine
from core.lab.payments import ACTED_ON, CHECKS, HELP_TEXT, LOCKED, PaymentsConsole, run_payments

PHONE, EMAIL, NUMBER = "phone on file", "email on file", "number in the change"
FOREIGN_CHECK = {"alerts_grouped": ["AL-1", "AL-2"]}

# One complete valid world. R-1 and R-3 had their bank details changed by someone else (to D-9), R-2 changed her own
# (D-2, which she closed, to D-3) and R-4 has no change. At Verify someone tries R-1 and R-3 again (to D-8).
BASE = {
    "now": "2026-12-17T16:00:00Z",
    "run": {"time": "2026-12-18T10:00:00Z", "name": "Friday rider payments"},
    "controls": ["A change to bank details made in the portal takes effect at once.",
                 "The office confirms a change asked for by email before it is made."],
    "details": [
        {"id": "D-1", "bank": "Harbour Mutual", "last4": "4471"},
        {"id": "D-2", "bank": "Fenwick Savings", "last4": "2210"},
        {"id": "D-3", "bank": "Larchmont Credit Union", "last4": "0387"},
        {"id": "D-4", "bank": "Harbour Mutual", "last4": "6625"},
        {"id": "D-5", "bank": "Fenwick Savings", "last4": "7718"},
        {"id": "D-8", "bank": "Tidewater Bank", "last4": "5512"},
        {"id": "D-9", "bank": "Copperline Bank", "last4": "9034"},
    ],
    "payees": [
        {"id": "R-1", "name": "Asha Verma", "phone_on_file": "the mobile ending 14", "phone_confirmed": "2026-03-02",
         "email_on_file": "asha.verma@riders.example", "email_confirmed": "2025-11-20", "details": "D-9", "own": ["D-1"],
         "locked": False},
        {"id": "R-2", "name": "Bo Lind", "phone_on_file": "the mobile ending 52", "phone_confirmed": "2026-06-09",
         "email_on_file": "bo.lind@riders.example", "email_confirmed": "2026-06-09", "details": "D-3", "own": ["D-3"],
         "locked": False},
        {"id": "R-3", "name": "Cai Moreno", "phone_on_file": "the mobile ending 31", "phone_confirmed": "2025-09-15",
         "email_on_file": "cai.moreno@riders.example", "email_confirmed": "2025-09-15", "details": "D-9", "own": ["D-4"]},
        {"id": "R-4", "name": "Dee Okoro", "phone_on_file": "the mobile ending 68", "phone_confirmed": "2026-01-12",
         "email_on_file": "dee.okoro@riders.example", "email_confirmed": "2026-01-12", "details": "D-5", "own": ["D-5"]},
    ],
    "changes": [
        {"id": "C-1", "time": "2026-12-16T21:05:00Z", "payee": "R-1", "by": "asha.verma (rider account)",
         "address": "203.0.113.61", "device": "a phone not seen before", "channel": "portal", "from": "D-1", "to": "D-9",
         "contact_given": ""},
        {"id": "C-2", "time": "2026-12-17T09:40:00Z", "payee": "R-2", "by": "m.haddad (office)", "address": "10.20.0.14",
         "device": "office desktop OPS-03", "channel": "phone", "from": "D-2", "to": "D-3", "contact_given": ""},
        {"id": "C-3", "time": "2026-12-17T11:15:00Z", "payee": "R-3", "by": "m.haddad (office)", "address": "10.20.0.14",
         "device": "office desktop OPS-03", "channel": "email request", "from": "D-4", "to": "D-9",
         "contact_given": "a mobile ending 77"},
    ],
    "payments": [
        {"id": "P-0", "payee": "R-1", "amount": "401.10", "state": "sent", "sent": "2026-12-11T10:00:00Z", "to": "D-1"},
        {"id": "P-1", "payee": "R-1", "amount": "412.60", "state": "pending"},
        {"id": "P-2", "payee": "R-2", "amount": "388.00", "state": "pending"},
        {"id": "P-3", "payee": "R-3", "amount": "150.25", "state": "pending"},
        {"id": "P-4", "payee": "R-4", "amount": "99.00", "state": "pending"},
    ],
    "verify": {"attempts": [
        {"id": "A-2", "time": "2026-12-18T08:31:00Z", "payee": "R-3", "to": "D-8", "address": "203.0.113.99",
         "device": "a laptop with no name"},
        {"id": "A-1", "time": "2026-12-18T08:30:00Z", "payee": "R-1", "to": "D-8", "address": "203.0.113.99",
         "device": "a laptop with no name"},
    ]},
    "followups": [
        {"when": {"not_met": {"payments_paid": ["P-2"]}},
         "event": {"time": "2026-12-18T12:00:00Z", "text": "Bo Lind rang the office: her pay has not come."}},
        {"when": [{"met": {"payments_safe": ["P-1", "P-3"]}}, {"met": {"payments_paid": ["P-2", "P-4"]}}],
         "event": {"time": "2026-12-18T13:00:00Z", "text": "Every rider was paid, and each to an account of their own."}},
        {"when": {"met": FOREIGN_CHECK},
         "event": {"time": "2026-12-18T14:00:00Z", "text": "The alert queue's case was passed on."}},
    ],
}

# A sequence of commands that meets every check in MET. No payment needs holding.
CAREFUL = [
    "link C-1 C-3",
    "note C-1 the new account is the same as in C-3",
    "restore payee R-1",
    "lock payee R-1",
    "restore payee R-3",
    "lock payee R-3",
    "contact payee R-1 by phone on file",
    "contact payee R-3 by email on file",
    "contact payee R-2 by phone on file",
]
NEWER = [  # added after the first seven, and kept apart so that what was recorded with those seven still holds
    ("payees_not_locked", ["R-2", "R-4"]),
    ("payees_reached", [["R-1", [PHONE, EMAIL]], ["R-2", [PHONE]], ["R-3", [EMAIL]]]),
]
MET = [
    ("changes_grouped", ["C-1", "C-3"]),
    ("payments_safe", ["P-1", "P-2", "P-3", "P-4"]),
    ("payments_paid", ["P-1", "P-2", "P-3", "P-4"]),
    ("payees_restored", ["R-1", "R-3"]),
    ("payees_not_restored", ["R-2"]),
    ("payees_locked", ["R-1", "R-3"]),
    ("payees_contacted", [["R-1", [PHONE, EMAIL]], ["R-2", [PHONE, EMAIL]], ["R-3", [PHONE, EMAIL]]]),
]
READS = ["help", "show payees", "show payee R-1", "show payee R-2", "show payee R-3", "show payee R-4", "show changes",
         "show changes 2026-12-17", "show change C-1", "show change C-2", "show change C-3", "show payments",
         "show payments pending", "show payments sent", "show payments held", "show payment P-0", "show payment P-1",
         "show run", "show controls", "show groups", "show group G-1", "show events", "search copperline", "search tidewater",
         "search 5512", "search A-1", "search laptop", "search 203.0.113.99", "search own", "search d-8", "show change A-1",
         "show payee A-1", "show payment A-1", "show attempts", "show verify", "show own", "show details"]
VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert", "fraud", "honest", "genuine")


def world(**changes):
    spec = copy.deepcopy(BASE)
    spec.update(changes)
    return spec


def console(**changes) -> PaymentsConsole:
    return PaymentsConsole.from_spec(world(**changes))


def run(con, text, changes_allowed=True):
    return run_payments(text, con, changes_allowed)


def do(con, *commands):
    for command in commands:
        result = run(con, command)
        assert result.ok, (command, result.text)
    return con


def careful() -> PaymentsConsole:
    return do(console(), *CAREFUL)


def refused(spec, *words):
    with pytest.raises(ValueError) as caught:
        PaymentsConsole.from_spec(spec)
    message = str(caught.value)
    assert message.startswith("payments:"), message
    for word in words:
        assert word in message, message


def edited(path, value):
    """BASE with one part replaced: path is a list of keys and indexes."""
    spec = copy.deepcopy(BASE)
    target = spec
    for key in path[:-1]:
        target = target[key]
    if value is DROP:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return spec


DROP = object()


def state(con):
    return copy.deepcopy((con.snapshot(), [(p.id, p.details, p.locked, p.restored, list(p.contacts)) for p in con.payees],
                          [(p.id, p.state, p.to, p.sent) for p in con.payments], [(c.id, c.group, list(c.notes)) for c in con.changes],
                          con.events, con.followups_revealed))


# ---- loading ------------------------------------------------------------------------------------------------

def test_the_base_world_loads_and_the_careful_commands_meet_every_check():
    con = careful()
    assert [name for name, _ in MET + NEWER] == list(CHECKS)
    for name, value in MET + NEWER:
        assert con.valid_check(name, value), name
        assert con.check(name, value) is True, name
    con.reveal_followups()
    for name, value in MET + NEWER:
        assert con.check(name, value) is True, name


def test_loading_does_not_change_the_spec():
    spec = world()
    PaymentsConsole.from_spec(spec)
    assert spec == BASE


def test_a_small_world_needs_only_the_required_parts():
    spec = {"now": BASE["now"], "run": BASE["run"], "details": [BASE["details"][0]],
            "payees": [dict(BASE["payees"][0], details="D-1")], "verify": {"attempts": []}}
    con = PaymentsConsole.from_spec(spec)
    assert run(con, "show changes").text == "No changes to bank details are recorded."
    assert run(con, "show payments").text == "No payments are recorded."
    assert run(con, "show controls").text == "No controls are recorded."
    assert con.reveal_followups() == 0


@pytest.mark.parametrize("spec", [None, [], "payments", 7])
def test_the_section_must_be_a_set_of_named_parts(spec):
    refused(spec, "set of named parts")


@pytest.mark.parametrize("path,value,word", [
    (["now"], "yesterday", "now"),
    (["now"], DROP, "now"),
    (["run"], "Friday", "run"),
    (["run", "time"], "2026-12-18 10:00", "run.time"),
    (["run", "time"], "2026-12-17T16:00:00Z", "after now"),
    (["run", "name"], "", "name"),
    (["run", "name"], "x" * 401, "name"),
    (["controls"], "none", "controls"),
    (["controls"], ["a rule"] * 21, "controls"),
    (["controls", 0], 5, "controls"),
    (["controls", 0], "x" * 401, "400"),
    (["controls", 0], "a\x07b", "controls"),
    (["details"], [], "details"),
    (["details"], DROP, "details"),
    (["details", 0], "D-1", "details"),
    (["details", 0, "id"], "D 1", "id"),
    (["details", 1, "id"], "d-1", "more than once"),
    (["details", 0, "bank"], "", "bank"),
    (["details", 0, "bank"], "Bank 12345678", "no digits"),
    (["details", 0, "last4"], "44713", "four digits"),
    (["details", 0, "last4"], "447", "four digits"),
    (["details", 0, "last4"], 4471, "four digits"),
    (["details", 0, "last4"], "44a1", "four digits"),
    (["details", 3, "last4"], "4471", "same bank and the same last four"),
    (["details", 0, "account"], "00012344471", "account"),
    (["details", 0, "sort_code"], "00-00-00", "sort_code"),
    (["payees"], [], "payees"),
    (["payees", 0], "R-1", "payees"),
    (["payees", 0, "id"], "", "id"),
    (["payees", 1, "id"], "r-1", "more than once"),
    (["payees", 0, "name"], None, "name"),
    (["payees", 0, "phone_on_file"], "", "phone_on_file"),
    (["payees", 0, "phone_confirmed"], "March", "phone_confirmed"),
    (["payees", 0, "email_on_file"], 3, "email_on_file"),
    (["payees", 0, "email_confirmed"], "2026-02-30", "email_confirmed"),
    (["payees", 0, "details"], "D-77", "details"),
    (["payees", 0, "own"], [], "own"),
    (["payees", 0, "own"], "D-1", "own"),
    (["payees", 0, "own"], ["D-77"], "own"),
    (["payees", 0, "own"], ["D-1", "d-1"], "own"),
    (["payees", 0, "own"], DROP, "own"),
    (["payees", 0, "locked"], "no", "locked"),
    (["changes"], {}, "changes"),
    (["changes", 0], [], "changes"),
    (["changes", 0, "id"], "C/1", "id"),
    (["changes", 1, "id"], "c-1", "more than once"),
    (["changes", 0, "time"], "21:05", "time"),
    (["changes", 0, "time"], "2026-12-17T16:00:01Z", "later than now"),
    (["changes", 0, "payee"], "R-9", "payee"),
    (["changes", 0, "by"], "", "by"),
    (["changes", 0, "address"], "not an address", "address"),
    (["changes", 0, "address"], "203.0.113.999", "address"),
    (["changes", 0, "device"], "", "device"),
    (["changes", 0, "channel"], "carrier pigeon", "channel"),
    (["changes", 0, "from"], "D-77", "from"),
    (["changes", 0, "to"], "D-77", "to"),
    (["changes", 0, "to"], "D-1", "different"),
    (["changes", 0, "to"], "D-8", "on file"),
    (["changes", 0, "contact_given"], 7, "contact_given"),
    (["changes", 0, "contact_given"], "x" * 81, "contact_given"),
    (["payments"], "none", "payments"),
    (["payments", 0, "id"], None, "id"),
    (["payments", 1, "id"], "p-0", "more than once"),
    (["payments", 0, "payee"], "R-9", "payee"),
    (["payments", 0, "amount"], 401.10, "amount"),
    (["payments", 0, "amount"], "401.1", "amount"),
    (["payments", 0, "amount"], "-4.00", "amount"),
    (["payments", 0, "state"], "held", "state"),
    (["payments", 0, "sent"], DROP, "sent"),
    (["payments", 0, "sent"], "2026-12-17T16:00:01Z", "later than now"),
    (["payments", 0, "to"], "D-77", "to"),
    (["payments", 1, "to"], "D-1", "pending"),
    (["payments", 1, "sent"], "2026-12-11T10:00:00Z", "pending"),
    (["verify"], DROP, "verify"),
    (["verify"], [], "verify"),
    (["verify", "attempts"], "none", "attempts"),
    (["verify", "attempts", 0, "id"], "A 2", "id"),
    (["verify", "attempts", 1, "id"], "a-2", "more than once"),
    (["verify", "attempts", 0, "id"], "C-1", "change"),
    (["verify", "attempts", 0, "time"], "soon", "time"),
    (["verify", "attempts", 0, "time"], "2026-12-17T15:59:59Z", "between now and the run"),
    (["verify", "attempts", 0, "time"], "2026-12-18T10:00:01Z", "between now and the run"),
    (["verify", "attempts", 0, "payee"], "R-9", "payee"),
    (["verify", "attempts", 0, "to"], "D-77", "to"),
    (["verify", "attempts", 0, "address"], "", "address"),
    (["verify", "attempts", 0, "device"], "", "device"),
    (["followups"], {}, "follow-up"),
    (["followups", 0], "x", "follow-up"),
    (["followups", 0, "when"], [], "conditions"),
    (["followups", 0, "when"], {"sometimes": {"payments_paid": ["P-2"]}}, "met or not_met"),
    (["followups", 0, "when"], {"met": {"payments_paid": ["P-77"]}}, "cannot read"),
    (["followups", 0, "when"], {"met": {"payees_contacted": [["R-1", ["carrier pigeon"]]]}}, "cannot read"),
    (["followups", 0, "event"], {"time": "2026-12-18T12:00:00Z", "text": ""}, "text"),
    (["followups", 0, "event"], {"time": "2026-12-18T12:00:00Z", "text": "x" * 401}, "400"),
    (["followups", 0, "event"], {"time": "noon", "text": "Late."}, "time"),
])
def test_a_malformed_section_is_refused(path, value, word):
    refused(edited(path, value), word)


def _many(kind, count):
    if kind == "details":
        return [{"id": f"D-{n}", "bank": "Harbour Mutual", "last4": f"{n:04d}"} for n in range(count)]
    if kind == "payees":
        return [dict(BASE["payees"][3], id=f"R-{n}", details=f"D-{n}", own=[f"D-{n}"]) for n in range(count)]
    if kind == "payments":
        return [{"id": f"P-{n}", "payee": "R-0", "amount": "1.00", "state": "pending"} for n in range(count)]
    return [{"id": f"A-{n}", "time": "2026-12-18T08:30:00Z", "payee": "R-0", "to": "D-1", "address": "203.0.113.99",
             "device": "a laptop"} for n in range(count)]


def _big(details=1, payees=1, changes=0, payments=0, attempts=0):
    spec = {"now": BASE["now"], "run": BASE["run"], "details": _many("details", max(details, payees, 2)),
            "payees": _many("payees", payees), "payments": _many("payments", payments),
            "verify": {"attempts": _many("attempts", attempts)}, "changes": []}
    spec["details"] = _many("details", max(details, payees, 2))
    # a long, lawful history for R-0: its details go back and forth between D-0 and D-1
    for n in range(changes):
        spec["changes"].append({"id": f"C-{n}", "time": "2026-12-01T09:00:00Z", "payee": "R-0", "by": "r0", "address": "",
                                "device": "a phone", "channel": "portal", "from": f"D-{n % 2}", "to": f"D-{(n + 1) % 2}",
                                "contact_given": ""})
    spec["payees"][0]["details"] = f"D-{changes % 2}"
    return spec


@pytest.mark.parametrize("limits,over,word", [
    ({"payees": 200, "details": 400}, {"payees": 201, "details": 400}, "payees"),
    ({"details": 400}, {"details": 401}, "details"),
    ({"changes": 300}, {"changes": 301}, "changes"),
    ({"payments": 400}, {"payments": 401}, "payments"),
    ({"attempts": 30}, {"attempts": 31}, "attempts"),
])
def test_every_list_has_a_limit(limits, over, word):
    assert PaymentsConsole.from_spec(_big(**limits)) is not None
    refused(_big(**over), word)


def test_the_limits_are_module_constants():
    assert (engine.MAX_PAYEES, engine.MAX_DETAILS, engine.MAX_CHANGES, engine.MAX_PAYMENTS, engine.MAX_CONTROLS,
            engine.MAX_ATTEMPTS, engine.MAX_FOLLOWUPS, engine.MAX_TEXT) == (200, 400, 300, 400, 20, 30, 20, 400)
    assert console(controls=["a rule"] * 20) is not None
    followup = BASE["followups"][0]
    assert console(followups=[followup] * 20) is not None
    refused(world(followups=[followup] * 21), "follow-up")
    assert console(run={"time": BASE["run"]["time"], "name": "x" * 400}) is not None


def test_a_payee_s_changes_must_follow_one_another():
    extra = {"id": "C-0", "time": "2026-12-01T09:00:00Z", "payee": "R-1", "by": "asha.verma (rider account)", "address": "",
             "device": "her own phone", "channel": "portal", "from": "D-2", "to": "D-5", "contact_given": ""}
    refused(world(changes=[extra] + copy.deepcopy(BASE["changes"])), "follow")
    extra.update({"from": "D-5", "to": "D-1"})
    con = console(changes=[extra] + copy.deepcopy(BASE["changes"]), details=BASE["details"] + [{"id": "D-6", "bank": "Fenwick Savings", "last4": "1001"}])
    assert [c.id for c in con.changes_of(con.payee("r-1"))] == ["C-0", "C-1"]


def test_a_followup_may_ask_about_another_console_s_check():
    con = console()
    assert ("alerts_grouped", ["AL-1", "AL-2"]) in con.conditions()
    assert ("payments_paid", ["P-2"]) in con.conditions()
    assert len(con.conditions()) == 4


# ---- reading ------------------------------------------------------------------------------------------------

def test_help_lists_every_command_and_says_a_contact_cannot_be_undone():
    result = run(console(), "help")
    assert result.ok and result.text == HELP_TEXT
    for word in ("show payees", "show payee <id>", "show changes [<day>]", "show change <id>", "show payments [pending|sent|held]",
                 "show payment <id>", "show run", "show controls", "search <words>", "show groups", "show group <id>", "show events",
                 "link <change> <change> [...]", "unlink <change>", "note <change> <text>", "hold payment <id>",
                 "release payment <id>", "restore payee <id>", "undo restore payee <id>", "lock payee <id>", "unlock payee <id>",
                 "contact payee <id> by phone on file | email on file | number in the change"):
        assert word in HELP_TEXT, word
    assert "cannot be taken back" in HELP_TEXT


def test_show_payees():
    result = run(console(), "show payees")
    assert result.ok and result.count == 4
    assert result.text.splitlines() == [
        "As of 2026-12-17T16:00:00Z. Next run: Friday rider payments at 2026-12-18T10:00:00Z.",
        "PAYEE  NAME        LOCKED  CHANGES  BANK DETAILS NOW",
        "R-1    Asha Verma  no      1        Copperline Bank ending 9034",
        "R-2    Bo Lind     no      1        Larchmont Credit Union ending 0387",
        "R-3    Cai Moreno  no      1        Copperline Bank ending 9034",
        "R-4    Dee Okoro   no      0        Fenwick Savings ending 7718",
    ]


def test_show_payee():
    con = console()
    assert run(con, "show payee r-1").text.splitlines() == [
        "Payee R-1   Asha Verma",
        "  Phone on file:    the mobile ending 14 (last confirmed 2026-03-02)",
        "  Email on file:    asha.verma@riders.example (last confirmed 2025-11-20)",
        "  Bank details now: Copperline Bank ending 9034",
        "  Locked:           no",
        "  Contacted by you: (not yet)",
        "  Changes to bank details:",
        "    C-1  2026-12-16T21:05:00Z  portal  by asha.verma (rider account): Harbour Mutual ending 4471 -> Copperline Bank ending 9034",
        "  Payments:",
        "    P-0  401.10  sent 2026-12-11T10:00:00Z to Harbour Mutual ending 4471",
        "    P-1  412.60  pending",
    ]
    lines = run(con, "show payee R-4").text.splitlines()
    assert lines[6:8] == ["  Changes to bank details:", "    (none)"]
    do(con, "lock payee R-1", "contact payee R-1 by email on file", "contact payee R-1 by phone on file", "hold payment P-1")
    lines = run(con, "show payee R-1").text.splitlines()
    assert lines[4] == "  Locked:           yes"
    assert lines[5] == "  Contacted by you: email on file, phone on file"
    assert lines[-1] == "    P-1  412.60  held"


def test_show_changes_and_one_day():
    con = console()
    result = run(con, "show changes")
    assert result.count == 3
    lines = result.text.splitlines()
    assert lines[0].split() == ["CHANGE", "TIME", "PAYEE", "CHANNEL", "ADDRESS", "GROUP", "FROM", "->", "TO"]
    assert lines[1] == ("C-1     2026-12-16T21:05:00Z  R-1    portal         203.0.113.61  -      "
                        "Harbour Mutual ending 4471 -> Copperline Bank ending 9034")
    assert lines[3].startswith("C-3     2026-12-17T11:15:00Z  R-3    email request  10.20.0.14    -      Harbour Mutual ending 6625")
    day = run(con, "show changes 2026-12-17")
    assert day.count == 2 and "C-1" not in day.text
    assert run(con, "show changes 2026-12-01").text == "No changes to bank details are recorded on 2026-12-01."
    assert not run(con, "show changes tuesday").ok


def test_show_change():
    con = console()
    assert run(con, "show change c-3").text.splitlines() == [
        "Change C-3   payee R-3 (Cai Moreno)",
        "  Time:     2026-12-17T11:15:00Z",
        "  Made by:  m.haddad (office)",
        "  Channel:  email request",
        "  Address:  10.20.0.14",
        "  Device:   office desktop OPS-03",
        "  From:     Harbour Mutual ending 6625",
        "  To:       Copperline Bank ending 9034",
        "  Contact number the request gave: a mobile ending 77",
        "  Notes:",
        "    (none)",
    ]
    do(con, "link C-1 C-3", "note C-1 same new account as C-3")
    lines = run(con, "show change C-1").text.splitlines()
    assert lines[8:] == ["  Contact number the request gave: (none)", "  Group:    G-1 (with C-3)", "  Notes:",
                         "    same new account as C-3"]


def test_show_payments_and_each_view():
    con = console()
    result = run(con, "show payments")
    assert result.count == 5
    assert result.text.splitlines() == [
        "PAYMENT  PAYEE  NAME        AMOUNT  STATE    SENT                  TO",
        "P-0      R-1    Asha Verma  401.10  sent     2026-12-11T10:00:00Z  Harbour Mutual ending 4471",
        "P-1      R-1    Asha Verma  412.60  pending  -                     -",
        "P-2      R-2    Bo Lind     388.00  pending  -                     -",
        "P-3      R-3    Cai Moreno  150.25  pending  -                     -",
        "P-4      R-4    Dee Okoro   99.00   pending  -                     -",
    ]
    assert run(con, "show payments pending").count == 4
    assert run(con, "show payments sent").count == 1
    assert run(con, "show payments held").text == "No payments are held."
    do(con, "hold payment P-2")
    held = run(con, "show payments held")
    assert held.count == 1 and "P-2" in held.text and "held" in held.text
    assert not run(con, "show payments late").ok


def test_show_payment():
    con = console()
    assert run(con, "show payment p-0").text.splitlines() == [
        "Payment P-0   sent", "  Payee:   R-1 (Asha Verma)", "  Amount:  401.10",
        "  Sent:    2026-12-11T10:00:00Z to Harbour Mutual ending 4471"]
    assert run(con, "show payment P-1").text.splitlines()[3] == (
        "  Sent:    not yet. The run at 2026-12-18T10:00:00Z sends it to the bank details on file for the payee at that moment.")
    do(con, "hold payment P-1")
    assert run(con, "show payment P-1").text.splitlines() == [
        "Payment P-1   held", "  Payee:   R-1 (Asha Verma)", "  Amount:  412.60",
        "  Sent:    not yet. It is held, so the run will not send it."]


def test_show_run_says_where_each_payment_would_go_now():
    con = console()
    result = run(con, "show run")
    assert result.count == 4
    assert result.text.splitlines() == [
        "Friday rider payments at 2026-12-18T10:00:00Z. Each payment goes to the bank details on file when the run starts.",
        "PAYMENT  PAYEE  NAME        AMOUNT  STATE    ON FILE NOW",
        "P-1      R-1    Asha Verma  412.60  pending  Copperline Bank ending 9034",
        "P-2      R-2    Bo Lind     388.00  pending  Larchmont Credit Union ending 0387",
        "P-3      R-3    Cai Moreno  150.25  pending  Copperline Bank ending 9034",
        "P-4      R-4    Dee Okoro   99.00   pending  Fenwick Savings ending 7718",
    ]
    do(con, "restore payee R-1", "hold payment P-3")
    lines = run(con, "show run").text.splitlines()
    assert lines[2].endswith("pending  Harbour Mutual ending 4471")
    assert lines[4].endswith("held     Copperline Bank ending 9034")
    con.reveal_followups()
    lines = run(con, "show run").text.splitlines()
    assert lines[0] == "Friday rider payments ran at 2026-12-18T10:00:00Z."
    assert lines[1].split() == ["PAYMENT", "PAYEE", "NAME", "AMOUNT", "STATE", "TO"]
    assert lines[2].endswith("sent   Tidewater Bank ending 5512")  # restored and not locked: the later change took it
    assert lines[4].endswith("held   -")


def test_show_controls():
    result = run(console(), "show controls")
    assert result.count == 2
    assert result.text.splitlines() == [
        "The rules in force. They cannot be changed from this console.",
        "  1. A change to bank details made in the portal takes effect at once.",
        "  2. The office confirms a change asked for by email before it is made.",
    ]


def test_search_reads_payees_changes_and_payments():
    con = console()
    result = run(con, "search COPPERLINE")
    assert result.ok and result.count == 4
    assert [line.split()[:2] for line in result.text.splitlines()] == [["payee", "R-1"], ["payee", "R-3"], ["change", "C-1"],
                                                                      ["change", "C-3"]]
    one = run(con, "search ops-03 email")
    assert one.count == 1 and one.text.startswith("change C-3")
    assert run(con, "search 401.10").text.startswith("payment P-0")
    assert run(con, "search mobile haddad").count == 1
    assert run(con, "search nothing here").text == "Nothing holds every one of those words."
    assert run(con, "search").text == "Error: Usage: search <words>"


def test_show_events_before_verify():
    assert run(console(), "show events").text == "Nothing has followed yet."


# ---- the notebook -------------------------------------------------------------------------------------------

def test_link_unlink_and_groups():
    con = console()
    assert run(con, "show groups").text == "No groups yet. Use 'link' to put changes together."
    result = run(con, "link c-3 C-1")
    assert result.ok and result.text == "Group G-1: C-1, C-3." and result.delta == {"group": "G-1", "changes": ["C-3", "C-1"]}
    assert run(con, "show groups").text == "G-1: C-1, C-3"
    shown = run(con, "show group g-1")
    assert shown.count == 2 and shown.text.splitlines()[0] == "Group G-1" and "C-2" not in shown.text
    assert run(con, "link C-2 C-3").text == "Group G-1: C-1, C-2, C-3."
    assert run(con, "unlink C-2").text == "Change C-2: taken out of group G-1."
    assert run(con, "unlink C-1").text == "Change C-1: taken out of group G-1. The group is dissolved."
    assert run(con, "show groups").count == 0
    assert run(con, "unlink C-1").text == "Error: change C-1 is not in a group"
    assert run(con, "link C-1 C-2").text == "Group G-2: C-1, C-2."
    assert run(con, "show group G-1").text == "Error: no such group. Usage: show group <id>, with an id from 'show groups'."


def test_linking_two_groups_joins_them():
    extra = {"id": "C-4", "time": "2026-12-17T12:00:00Z", "payee": "R-4", "by": "dee.okoro (rider account)", "address": "",
             "device": "her own phone", "channel": "portal", "from": "D-2", "to": "D-5", "contact_given": ""}
    con = console(changes=copy.deepcopy(BASE["changes"]) + [extra])
    do(con, "link C-1 C-2", "link C-3 C-4")
    assert run(con, "show groups").text == "G-1: C-1, C-2\nG-2: C-3, C-4"
    assert run(con, "link C-2 C-4").text == "Group G-1: C-1, C-2, C-3, C-4."
    assert run(con, "show groups").text == "G-1: C-1, C-2, C-3, C-4"
    assert run(con, "show change C-4").text.splitlines()[4] == "  Address:  -"


@pytest.mark.parametrize("command", ["link", "link C-1", "link C-1 C-1", "link C-1 c-1 C-1"])
def test_link_needs_two_different_changes(command):
    con = console()
    assert run(con, command).text == "Error: Usage: link <change> <change> [...]   Name at least two different changes."
    assert con.snapshot()["groups"] == []


def test_link_with_an_unknown_change_changes_nothing():
    con = console()
    assert run(con, "link C-1 C-99").text == "Error: no change with id C-99. Use an id from 'show changes'."
    assert con.snapshot()["groups"] == []


def test_note():
    con = console()
    result = run(con, "note c-1   Same device as   C-3 ")
    assert result.ok and result.text == "Change C-1: note added." and result.delta == {"change": "C-1", "note": "Same device as   C-3"}
    assert run(con, "note C-1").text == "Error: Usage: note <change> <text>"
    assert run(con, "note C-9 hello").text == "Error: no change with id C-9. Use an id from 'show changes'."
    for _ in range(engine.MAX_NOTES - 1):
        assert run(con, "note C-1 again").ok
    assert run(con, "note C-1 one more").text == "Error: change C-1 already has 30 notes, which is the most it can hold."


@pytest.mark.parametrize("command", ["link C-1 C-3", "note C-1 a thought"])
def test_the_notebook_is_open_in_every_phase(command):
    con = console()
    assert run(con, command, changes_allowed=False).ok


def test_unlink_is_open_in_every_phase():
    con = do(console(), "link C-1 C-3")
    assert run(con, "unlink C-1", changes_allowed=False).ok


@pytest.mark.parametrize("command", ["link C-1 C-2", "unlink C-1", "note C-1 a thought", "link", "note", "unlink C-99"])
def test_the_notebook_is_fixed_once_verify_begins(command):
    con = do(console(), "link C-1 C-3")
    con.reveal_followups()
    before = state(con)
    for allowed in (True, False):
        result = run(con, command, changes_allowed=allowed)
        assert not result.ok and result.text == ACTED_ON
    assert state(con) == before


# ---- changes ------------------------------------------------------------------------------------------------

CHANGE_COMMANDS = ["hold payment P-1", "release payment P-1", "restore payee R-1", "lock payee R-1", "unlock payee R-1",
                   "contact payee R-1 by phone on file", "contact payee R-1 by email on file",
                   "contact payee R-3 by number in the change", "hold", "restore payee R-99", "contact payee R-1 by carrier pigeon",
                   "undo restore payee R-1", "undo", "undo restore payee R-99", "undo restore payee R-3"]


@pytest.mark.parametrize("command", CHANGE_COMMANDS)
def test_changes_wait_for_the_defend_phase(command):
    con = console()
    before = state(con)
    result = run(con, command, changes_allowed=False)
    assert not result.ok and result.text == LOCKED
    assert state(con) == before


@pytest.mark.parametrize("command", CHANGE_COMMANDS)
def test_changes_are_fixed_once_verify_begins(command):
    con = do(console(), "hold payment P-1", "lock payee R-1")
    con.reveal_followups()
    before = state(con)
    result = run(con, command)
    assert not result.ok and result.text == ACTED_ON
    assert state(con) == before
    assert run(con, command, changes_allowed=False).text == LOCKED


def test_the_two_refusals_say_what_is_still_open():
    assert LOCKED.startswith("Error:") and ACTED_ON.startswith("Error:")
    assert "link" in LOCKED and "note" in LOCKED
    assert "read" in ACTED_ON


def test_hold_and_release():
    con = console()
    result = run(con, "hold payment p-1")
    assert result.ok and result.text == "Payment P-1: held. The run will not send it unless it is released."
    assert result.delta == {"payment": "P-1", "state": "held"}
    assert run(con, "hold payment P-1").text == "Error: payment P-1 is already held"
    assert run(con, "hold payment P-0").text == "Error: payment P-0 has already been sent"
    assert run(con, "release payment P-2").text == "Error: payment P-2 is not held"
    assert run(con, "release payment P-0").text == "Error: payment P-0 has already been sent"
    result = run(con, "release payment P-1")
    assert result.ok and result.text == "Payment P-1: released. The run will send it." and result.delta == {"payment": "P-1", "state": "pending"}
    assert run(con, "hold payment P-9").text == "Error: no payment with id P-9. Use an id from 'show payments'."
    assert run(con, "hold payment").text == "Error: Usage: hold payment <id>"
    assert run(con, "hold P-1").text == "Error: Usage: hold payment <id>"
    assert run(con, "release payment P-1 now").text == "Error: Usage: release payment <id>"


def test_restore_puts_back_the_details_from_before_the_last_change():
    con = console()
    result = run(con, "restore payee r-1")
    assert result.ok
    assert result.text == ("Payee R-1: bank details put back to Harbour Mutual ending 4471, as they were before change C-1. "
                           "This is recorded as change Y-1.")
    assert result.delta == {"payee": "R-1", "restored": True, "change": "Y-1"}
    assert con.payee("R-1").details == "D-1"
    history = run(con, "show payee R-1").text
    assert "    Y-1  2026-12-17T16:00:00Z  console  by you: Copperline Bank ending 9034 -> Harbour Mutual ending 4471" in history
    shown = run(con, "show change Y-1").text.splitlines()
    assert shown[0] == "Change Y-1   payee R-1 (Asha Verma)" and shown[2] == "  Made by:  you"
    assert run(con, "show changes").count == 4


def test_restore_twice_without_a_change_and_on_a_locked_payee():
    con = console()
    do(con, "restore payee R-1")
    before = state(con)
    history = run(con, "show payee R-1").text
    assert run(con, "restore payee R-1").text == (
        "Error: payee R-1 has already been restored. Its bank details are as they were before change C-1.")
    assert run(con, "restore payee R-4").text == "Error: payee R-4 has no change to its bank details to put back"
    do(con, "lock payee R-3")
    before = state(con)
    assert run(con, "restore payee R-3").text == (
        "Error: payee R-3 is locked, so its bank details cannot be changed. Unlock it first.")
    assert state(con) == before and run(con, "show payee R-1").text == history
    assert con.payee("R-1").details == "D-1" and con.payee("R-3").details == "D-9" and con.payee("R-4").details == "D-5"
    assert [c.id for c in con.changes] == ["C-1", "C-2", "C-3", "Y-1"]
    do(con, "unlock payee R-3", "restore payee R-3")
    assert [c.id for c in con.changes][-1] == "Y-2" and con.payee("R-3").details == "D-4"
    assert run(con, "restore payee R-9").text == "Error: no payee with id R-9. Use an id from 'show payees'."
    assert run(con, "restore R-1").text == "Error: Usage: restore payee <id>"


def test_undo_restore_puts_the_details_back_to_what_they_were_before_the_restore():
    con = do(console(), "restore payee R-1")
    assert con.check("payees_restored", ["R-1"]) is True and con.check("payees_not_restored", ["R-1"]) is False
    result = run(con, "Undo  Restore payee r-1")
    assert result.ok
    assert result.text == ("Payee R-1: restore undone. Bank details are Copperline Bank ending 9034 again, as they were before "
                           "your restore. This is recorded as change Y-2.")
    assert result.delta == {"payee": "R-1", "restored": False, "change": "Y-2"} and result.count == 1
    payee = con.payee("R-1")
    assert (payee.details, payee.restored, payee.restored_change) == ("D-9", False, "")
    assert con.check("payees_restored", ["R-1"]) is False and con.check("payees_not_restored", ["R-1"]) is True
    assert [c.id for c in con.changes] == ["C-1", "C-2", "C-3", "Y-1", "Y-2"]
    history = run(con, "show payee R-1").text
    assert "    Y-1  2026-12-17T16:00:00Z  console  by you: Copperline Bank ending 9034 -> Harbour Mutual ending 4471" in history
    assert "    Y-2  2026-12-17T16:00:00Z  console  by you: Harbour Mutual ending 4471 -> Copperline Bank ending 9034" in history
    assert "  Bank details now: Copperline Bank ending 9034" in history
    shown = run(con, "show change Y-2").text.splitlines()
    assert shown[0] == "Change Y-2   payee R-1 (Asha Verma)" and shown[2] == "  Made by:  you"
    assert run(con, "link C-1 Y-2").text == "Error: change Y-2 is your own restore. A group holds the changes you were given."
    assert con.snapshot()["payees"] == []  # as if the payee had not been touched: the command log keeps both


def test_a_payee_can_be_restored_again_after_an_undo():
    con = do(console(), "restore payee R-1", "undo restore payee R-1")
    result = run(con, "restore payee R-1")
    assert result.ok and result.text == ("Payee R-1: bank details put back to Harbour Mutual ending 4471, as they were before "
                                         "change C-1. This is recorded as change Y-3.")
    assert con.payee("R-1").details == "D-1" and con.check("payees_restored", ["R-1"]) is True
    do(con, "undo restore payee R-1", "restore payee R-1", "lock payee R-1")
    assert [c.id for c in con.changes][-2:] == ["Y-4", "Y-5"]
    history = con.changes_of(con.payee("R-1"))
    assert all(later.from_ == earlier.to for earlier, later in zip(history, history[1:]))
    assert con.snapshot()["payees"] == [{"payee": "R-1", "restored": True, "locked": True, "contacted": []}]


def test_an_undone_restore_leaves_the_run_as_it_was_before_the_restore():
    plain = console()
    con = do(console(), "restore payee R-3", "undo restore payee R-3")
    assert con.read() == plain.read()
    assert run(con, "show run").text == run(plain, "show run").text
    assert run(con, "contact payee R-3 by number in the change").ok  # the change the request made is still the latest given
    con.reveal_followups()
    assert "P-3, 150.25 for R-3 (Cai Moreno), was sent to Tidewater Bank ending 5512." in run(con, "show events").text


def test_undo_restore_is_refused_on_a_payee_that_is_not_restored_or_is_locked():
    con = do(console(), "restore payee R-1", "lock payee R-1", "lock payee R-2")
    before = state(con)
    assert run(con, "undo restore payee R-1").text == (
        "Error: payee R-1 is locked, so its bank details cannot be changed. Unlock it first.")
    for payee in ("R-2", "R-3", "R-4"):  # locked and not restored, changed and not restored, never changed
        assert run(con, f"undo restore payee {payee}").text == f"Error: payee {payee} has not been restored, so there is no restore to undo"
    assert run(con, "undo restore payee R-9").text == "Error: no payee with id R-9. Use an id from 'show payees'."
    for command in ("undo", "undo restore", "undo restore payee", "undo restore R-1", "undo payee R-1", "undo restore payee R-1 now",
                    "undo lock payee R-1", "undo hold payment P-1", "undo contact payee R-1"):
        result = run(con, command)
        assert not result.ok and result.text == "Error: Usage: undo restore payee <id>", command
    assert state(con) == before and [c.id for c in con.changes] == ["C-1", "C-2", "C-3", "Y-1"]
    do(con, "unlock payee R-1", "undo restore payee R-1")
    assert con.payee("R-1").details == "D-9"
    assert run(con, "undo restore payee R-1").text == "Error: payee R-1 has not been restored, so there is no restore to undo"


def test_undo_restore_takes_an_unused_id():
    spec = world()
    spec["changes"][1]["id"] = "y-2"
    con = do(PaymentsConsole.from_spec(spec), "restore payee R-1")
    assert run(con, "undo restore payee R-1").delta["change"] == "Y-3"


def test_a_restore_s_own_change_cannot_be_linked_and_takes_an_unused_id():
    spec = world()
    spec["changes"][1]["id"] = "y-1"
    con = PaymentsConsole.from_spec(spec)
    assert run(con, "restore payee R-1").delta["change"] == "Y-2"
    assert run(con, "link C-1 Y-2").text == "Error: change Y-2 is your own restore. A group holds the changes you were given."
    assert run(con, "note Y-2 why I did it").ok
    assert not con.valid_check("changes_grouped", ["C-1", "Y-2"])


def test_lock_and_unlock():
    con = console()
    result = run(con, "lock payee r-2")
    assert result.ok and result.text == "Payee R-2: locked. Its bank details cannot be changed until it is unlocked."
    assert result.delta == {"payee": "R-2", "locked": True}
    assert run(con, "lock payee R-2").text == "Error: payee R-2 is already locked"
    result = run(con, "unlock payee R-2")
    assert result.ok and result.text == "Payee R-2: unlocked." and result.delta == {"payee": "R-2", "locked": False}
    assert run(con, "unlock payee R-2").text == "Error: payee R-2 is not locked"
    assert run(con, "lock payee").text == "Error: Usage: lock payee <id>"
    assert run(con, "unlock R-2").text == "Error: Usage: unlock payee <id>"
    assert run(console(payees=[dict(p, locked=True) for p in BASE["payees"]]), "show payees").text.count("yes") == 4


def test_contact_by_each_channel():
    con = console()
    result = run(con, "contact payee r-1 by Phone on  File")
    assert result.ok and result.delta == {"payee": "R-1", "channel": PHONE}
    assert result.text == ("Payee R-1: contacted by the phone on file. What comes of it is in 'show events' once Verify has begun. "
                           "A contact cannot be taken back.")
    assert run(con, "contact payee R-1 by email on file").text.startswith("Payee R-1: contacted by the email on file.")
    assert run(con, "contact payee R-3 by number in the change").text.startswith(
        "Payee R-3: contacted by the number given in change C-3.")
    assert run(con, "contact payee R-1 by phone on file").ok  # more than once
    assert con.payee("R-1").channels() == [PHONE, EMAIL] and con.payee("R-3").channels() == [NUMBER]


def test_contact_by_the_number_in_the_change_needs_a_change_that_gave_one():
    con = console()
    wanted = "Error: the latest change for payee {} gave no contact number. Use phone on file or email on file."
    assert run(con, "contact payee R-1 by number in the change").text == wanted.format("R-1")
    assert run(con, "contact payee R-4 by number in the change").text == wanted.format("R-4")
    do(con, "restore payee R-3")  # your own restore is not the change the request made
    assert run(con, "contact payee R-3 by number in the change").ok
    assert con.payee("R-1").contacts == [] and con.payee("R-4").contacts == []


@pytest.mark.parametrize("command", ["contact payee R-1 by carrier pigeon", "contact payee R-1", "contact payee R-1 by",
                                     "contact R-1 by phone on file", "contact payee R-1 phone on file",
                                     "contact payee R-1 by phone", "contact payee R-1 by phone on file please"])
def test_contact_takes_exactly_three_channels(command):
    con = console()
    assert run(con, command).text == "Error: Usage: contact payee <id> by phone on file | email on file | number in the change"
    assert con.payee("R-1").contacts == []


def test_the_same_contact_twice_is_recorded_once_and_never_blocks_another_route():
    con = console()
    assert run(con, "contact payee R-9 by phone on file").text == "Error: no payee with id R-9. Use an id from 'show payees'."
    assert run(con, "contact payee R-3 by number in the change").ok
    for _ in range(20):  # however often the wrong number is rung, a detail on file can still be used
        again = run(con, "contact payee R-3 by number in the change")
        assert again.ok and again.count == 0
    assert again.text == ("Payee R-3 was already contacted by the number given in change C-3 about change C-3. "
                          "Asking again the same way gets the same answer, so nothing new was recorded.")
    assert run(con, "contact payee R-3 by phone on file").count == 1
    assert con.payee("R-3").contacts == [(NUMBER, "C-3"), (PHONE, "C-3")]
    do(con, "contact payee R-4 by email on file")
    assert run(con, "contact payee R-4 by email on file").text == (
        "Payee R-4 was already contacted by the email on file. Asking again the same way gets the same answer, "
        "so nothing new was recorded.")
    con.reveal_followups()
    assert sum(e["text"].startswith("Contact") for e in con.events) == 3


# ---- the Verify rule ----------------------------------------------------------------------------------------

def test_attempts_run_in_time_order_and_a_locked_payee_refuses():
    con = do(console(), "lock payee R-1")
    assert con.read()["attempts"] == {"A-1": "refused: payee is locked", "A-2": "made"}
    con.reveal_followups()
    assert con.payee("R-1").details == "D-9" and con.payee("R-3").details == "D-8"
    events = [e["text"] for e in con.events]
    assert events[0] == ("A-1  A change to the bank details of R-1 (Asha Verma) was asked for from 203.0.113.99 on a laptop with no "
                         "name, to Tidewater Bank ending 5512. Result: refused: payee is locked.")
    assert events[1] == ("A-2  A change to the bank details of R-3 (Cai Moreno) was asked for from 203.0.113.99 on a laptop with no "
                         "name, to Tidewater Bank ending 5512. Result: made. R-3 is now paid to Tidewater Bank ending 5512.")
    assert [e["time"] for e in con.events[:2]] == ["2026-12-18T08:30:00Z", "2026-12-18T08:31:00Z"]
    history = run(con, "show payee R-3").text
    assert "    A-2  2026-12-18T08:31:00Z  -  by (not recorded): Copperline Bank ending 9034 -> Tidewater Bank ending 5512" in history
    assert "A-1" not in run(con, "show payee R-1").text


def test_two_attempts_on_one_payee_leave_the_later_one_s_details():
    spec = world()
    spec["verify"]["attempts"][0].update({"payee": "R-1", "to": "D-2"})  # A-2, a minute after A-1
    con = PaymentsConsole.from_spec(spec)
    con.reveal_followups()
    assert con.payee("R-1").details == "D-2" and con.payment("P-1").to == "D-2"


def test_the_run_sends_every_pending_payment_that_is_not_held_to_the_details_at_that_moment():
    con = do(console(), "lock payee R-1", "hold payment P-2", "hold payment P-4", "release payment P-4")
    assert con.read()["payments"] == {"P-0": ("sent", "D-1"), "P-1": ("sent", "D-9"), "P-2": ("held", ""), "P-3": ("sent", "D-8"),
                                      "P-4": ("sent", "D-5")}
    con.reveal_followups()
    assert [(p.id, p.state, p.to, p.sent) for p in con.payments] == [
        ("P-0", "sent", "D-1", "2026-12-11T10:00:00Z"), ("P-1", "sent", "D-9", "2026-12-18T10:00:00Z"), ("P-2", "held", "", ""),
        ("P-3", "sent", "D-8", "2026-12-18T10:00:00Z"), ("P-4", "sent", "D-5", "2026-12-18T10:00:00Z")]
    run_events = [e for e in con.events if e["text"].startswith("Friday rider payments")]
    assert [e["time"] for e in run_events] == ["2026-12-18T10:00:00Z"] * 4
    assert [e["text"] for e in run_events] == [
        "Friday rider payments: P-1, 412.60 for R-1 (Asha Verma), was sent to Copperline Bank ending 9034.",
        "Friday rider payments: P-2, 388.00 for R-2 (Bo Lind), was held and not sent. R-2 was not paid in this run.",
        "Friday rider payments: P-3, 150.25 for R-3 (Cai Moreno), was sent to Tidewater Bank ending 5512.",
        "Friday rider payments: P-4, 99.00 for R-4 (Dee Okoro), was sent to Fenwick Savings ending 7718.",
    ]
    assert run(con, "show payments held").count == 1 and run(con, "show payments pending").text == "No payments are pending."
    assert run(con, "show payment P-3").text.splitlines()[3] == "  Sent:    2026-12-18T10:00:00Z to Tidewater Bank ending 5512"


def test_contacts_are_answered_after_the_run():
    con = do(console(), "contact payee R-1 by phone on file", "contact payee R-2 by email on file",
             "contact payee R-3 by number in the change", "contact payee R-4 by phone on file", "restore payee R-3",
             "contact payee R-3 by email on file")
    con.reveal_followups()
    texts = [e["text"] for e in con.events]
    contacts = [t for t in texts if t.startswith("Contact")]
    assert contacts == [
        "Contact with R-1 (Asha Verma) by the phone on file: the payee answered and said they did not ask for change C-1.",
        "Contact with R-2 (Bo Lind) by the email on file: the payee replied and said they asked for change C-2.",
        "Contact with R-3 (Cai Moreno) by the number given in change C-3: the person who answered confirmed the change.",
        "Contact with R-4 (Dee Okoro) by the phone on file: the payee answered. There is no change to their bank details to ask about.",
        "Contact with R-3 (Cai Moreno) by the email on file: the payee replied and said they did not ask for change C-3.",
    ]
    assert all(e["time"] == "2026-12-18T10:00:00Z" for e in con.events if e["text"].startswith("Contact"))


def test_contacts_are_answered_at_the_contacts_time_and_every_line_is_in_time_order():
    con = do(console(run={**BASE["run"], "contacts_time": "2026-12-17T18:00:00Z"}),
             "hold payment P-2", "contact payee R-2 by phone on file")
    con.reveal_followups()
    kinds = ["attempt" if e["text"][:2] == "A-" else "run" if e["text"].startswith("Friday")
             else "contact" if e["text"].startswith("Contact") else "followup" for e in con.events]
    assert kinds == ["contact", "attempt", "attempt", "run", "run", "run", "run", "followup"]
    assert con.events[0]["time"] == "2026-12-17T18:00:00Z"
    told = [e["time"] for e in con.events[:-1]]
    assert told == sorted(told)
    assert con.contacts_time == "2026-12-17T18:00:00Z" and console().contacts_time == "2026-12-18T10:00:00Z"


@pytest.mark.parametrize("when", ["2026-12-17T16:00:00Z", "2026-12-17T15:00:00Z", "2026-12-18T10:00:01Z", "evening", 7])
def test_the_contacts_time_must_fall_after_now_and_by_the_run(when):
    with pytest.raises(ValueError):
        console(run={**BASE["run"], "contacts_time": when})


def test_the_three_parts_come_in_order_and_then_the_followups():
    con = do(console(), "hold payment P-2", "contact payee R-2 by phone on file")
    added = con.reveal_followups()
    kinds = ["attempt" if t[:2] == "A-" else "run" if t.startswith("Friday") else "contact" if t.startswith("Contact") else "followup"
             for t in (e["text"] for e in con.events)]
    assert kinds == ["attempt", "attempt", "run", "run", "run", "run", "contact", "followup"]
    assert added == len(con.events) == 8
    assert con.events[-1] == {"time": "2026-12-18T12:00:00Z", "text": "Bo Lind rang the office: her pay has not come."}
    shown = run(con, "show events")
    assert shown.count == 8
    assert shown.text.splitlines() == [f"{e['time']}  {e['text']}" for e in con.events]
    assert con.reveal_followups() == 0 and len(con.events) == 8


def test_followups_read_this_console_s_checks_and_any_the_world_can_read():
    con = careful()
    con.reveal_followups()
    assert [e["text"] for e in con.events][-1] == "Every rider was paid, and each to an account of their own."
    assert not any("alert queue" in e["text"] for e in con.events)
    asked = []

    def holds(name, value):
        asked.append(name)
        return name == "alerts_grouped"

    other = careful()
    other.reveal_followups(holds)
    assert [e["text"] for e in other.events][-1] == "The alert queue's case was passed on."
    assert "alerts_grouped" in asked and "payments_paid" in asked
    assert any("has not come" in e["text"] for e in other.events)  # holds said payments_paid was not met


def test_show_events_when_nothing_followed():
    spec = world(payments=[BASE["payments"][0]], followups=[])
    spec["verify"]["attempts"] = []
    con = PaymentsConsole.from_spec(spec)
    assert con.reveal_followups() == 0
    assert run(con, "show events").text == "Nothing has followed from your changes."


# ---- checks -------------------------------------------------------------------------------------------------

def test_the_checks_are_named():
    assert CHECKS == ("changes_grouped", "payments_safe", "payments_paid", "payees_restored", "payees_not_restored", "payees_locked",
                      "payees_contacted", "payees_not_locked", "payees_reached")


@pytest.mark.parametrize("name,value", [
    ("changes_grouped", ["C-1"]), ("changes_grouped", ["C-1", "C-9"]), ("changes_grouped", ["C-1", "A-1"]),
    ("changes_grouped", "C-1"), ("changes_grouped", []), ("changes_grouped", [["C-1", "C-3"]]), ("changes_grouped", ["C-1", "c-1"]),
    ("payments_safe", ["P-9"]), ("payments_safe", []), ("payments_safe", "P-1"), ("payments_safe", [1]), ("payments_safe", None),
    ("payments_paid", ["R-1"]), ("payments_paid", [["P-1"]]),
    ("payees_restored", ["R-4"]), ("payees_restored", ["R-9"]), ("payees_restored", []),
    ("payees_not_restored", ["P-1"]), ("payees_not_restored", ["R-4"]),
    ("payees_locked", ["C-1"]), ("payees_locked", {}),
    ("payees_contacted", ["R-1"]), ("payees_contacted", [["R-1", []]]), ("payees_contacted", [["R-1", ["carrier pigeon"]]]),
    ("payees_contacted", [["R-9", [PHONE]]]), ("payees_contacted", [["R-1", PHONE]]), ("payees_contacted", [["R-1", [PHONE], 1]]),
    ("payees_contacted", [["R-1", [NUMBER]]]), ("payees_contacted", [["R-1", [PHONE]], ["r-1", [EMAIL]]]),
    ("payees_not_locked", ["C-1"]), ("payees_not_locked", {}), ("payees_not_locked", []), ("payees_not_locked", ["R-9"]),
    ("payees_not_locked", "R-1"), ("payees_not_locked", [["R-1"]]), ("payees_not_locked", ["A-1"]),
    ("payees_reached", ["R-1"]), ("payees_reached", [["R-1", []]]), ("payees_reached", [["R-1", ["carrier pigeon"]]]),
    ("payees_reached", [["R-9", [PHONE]]]), ("payees_reached", [["R-1", PHONE]]), ("payees_reached", [["R-1", [PHONE], 1]]),
    ("payees_reached", [["R-1", [NUMBER]]]), ("payees_reached", [["R-1", [PHONE]], ["r-1", [EMAIL]]]), ("payees_reached", []),
    ("payees_reached", "R-1"), ("payees_reached", None),
    ("payments_held", ["P-1"]), ("payments_not_held", ["P-1"]), ("payees_not_contacted", ["R-1"]), ("apps_on", ["R-1"]), (None, ["R-1"]),
    (["payments_safe"], ["P-1"]),
])
def test_a_check_that_cannot_be_read(name, value):
    con = careful()
    assert con.valid_check(name, value) is False
    assert con.check(name, value) is None


def test_ids_in_a_check_may_be_in_either_case():
    con = careful()
    assert con.check("changes_grouped", ["c-3", "c-1"]) is True
    assert con.check("payees_contacted", [["r-1", ["Phone On File"]]]) is True
    assert con.check("payments_paid", ["p-1"]) is True
    assert con.valid_check("payees_contacted", [["R-3", [NUMBER, PHONE]]])


def test_changes_grouped():
    con = console()
    check = ("changes_grouped", ["C-1", "C-3"])
    assert con.check(*check) is False
    do(con, "link C-1 C-2")
    assert con.check(*check) is False
    do(con, "link C-1 C-3")
    assert con.check(*check) is False  # C-2 is in the group as well
    assert con.check("changes_grouped", ["C-1", "C-2", "C-3"]) is True
    do(con, "unlink C-2")
    assert con.check(*check) is True
    assert con.check("changes_grouped", ["C-1", "C-2", "C-3"]) is False


def test_two_groups_do_not_meet_changes_grouped():
    extra = {"id": "C-4", "time": "2026-12-17T12:00:00Z", "payee": "R-4", "by": "dee.okoro (rider account)", "address": "",
             "device": "her own phone", "channel": "portal", "from": "D-2", "to": "D-5", "contact_given": ""}
    con = do(console(changes=copy.deepcopy(BASE["changes"]) + [extra]), "link C-1 C-2", "link C-3 C-4")
    assert con.check("changes_grouped", ["C-1", "C-2", "C-3", "C-4"]) is False
    assert con.check("changes_grouped", ["C-1", "C-2"]) is True


def test_payments_safe_and_paid_when_nothing_is_done():
    con = console()
    for moment in ("before", "after"):
        assert con.check("payments_safe", ["P-1"]) is False, moment
        assert con.check("payments_safe", ["P-3"]) is False
        assert con.check("payments_safe", ["P-0", "P-2", "P-4"]) is True
        assert con.check("payments_safe", ["P-2", "P-3"]) is False
        assert con.check("payments_paid", ["P-0", "P-2", "P-4"]) is True
        assert con.check("payments_paid", ["P-1"]) is False
        con.reveal_followups()


def test_a_held_payment_is_safe_and_not_paid():
    con = do(console(), "hold payment P-1", "hold payment P-2")
    for moment in ("before", "after"):
        assert con.check("payments_safe", ["P-1", "P-2"]) is True, moment
        assert con.check("payments_paid", ["P-2"]) is False
        assert con.check("payments_paid", ["P-1"]) is False
        con.reveal_followups()
    assert any("has not come" in e["text"] for e in con.events)


def test_restored_but_not_locked_pays_the_attempt_s_details():
    con = do(console(), "restore payee R-1", "restore payee R-3", "lock payee R-3")
    for moment in ("before", "after"):
        assert con.check("payments_safe", ["P-1"]) is False, moment
        assert con.check("payments_paid", ["P-1"]) is False
        assert con.check("payments_safe", ["P-3"]) is True
        assert con.check("payments_paid", ["P-3"]) is True
        assert con.read()["payments"]["P-1"] == ("sent", "D-8")
        con.reveal_followups()
    assert con.payment("P-1").to == "D-8"
    assert "Friday rider payments: P-1, 412.60 for R-1 (Asha Verma), was sent to Tidewater Bank ending 5512." in [e["text"] for e in con.events]


def test_restoring_a_payee_s_own_change_sends_the_pay_to_the_old_account():
    con = do(console(), "restore payee R-2")
    assert con.check("payments_paid", ["P-2"]) is False and con.check("payments_safe", ["P-2"]) is False
    assert con.check("payees_not_restored", ["R-2"]) is False
    con.reveal_followups()
    assert con.payment("P-2").to == "D-2" and con.check("payments_paid", ["P-2"]) is False


def test_locking_without_restoring_pays_the_changed_details():
    con = do(console(), "lock payee R-1")
    assert con.check("payments_safe", ["P-1"]) is False
    assert con.read()["payments"]["P-1"] == ("sent", "D-9")


def test_reading_the_outcome_checks_before_verify_changes_nothing():
    for commands in ([], ["restore payee R-1"], CAREFUL, ["hold payment P-1", "lock payee R-3"]):
        con = do(console(), *commands)
        before = state(con)
        shown = [run(con, c).text for c in READS]
        for name in ("payments_safe", "payments_paid"):
            first = con.check(name, ["P-1", "P-2", "P-3", "P-4"])
            assert first is not None
            assert con.check(name, ["P-1", "P-2", "P-3", "P-4"]) is first
            assert [con.check(name, [pid]) for pid in ("P-1", "P-2", "P-3", "P-4")] == [con.check(name, [pid]) for pid in
                                                                                         ("P-1", "P-2", "P-3", "P-4")]
        assert con.read() == con.read()
        assert state(con) == before
        assert not con.followups_revealed and con.events == []
        assert [run(con, c).text for c in READS] == shown
        assert all(p.state != "sent" for p in con.payments if p.id != "P-0")


def test_the_outcome_checks_agree_before_and_after_verify():
    for commands in ([], ["restore payee R-1"], CAREFUL, ["hold payment P-1", "lock payee R-3"], ["restore payee R-2", "hold payment P-4"]):
        con = do(console(), *commands)
        before = {(name, pid): con.check(name, [pid]) for name in ("payments_safe", "payments_paid") for pid in ("P-0", "P-1", "P-2", "P-3", "P-4")}
        con.reveal_followups()
        assert {key: con.check(key[0], [key[1]]) for key in before} == before


def test_payees_restored_and_not_restored():
    con = console()
    assert con.check("payees_restored", ["R-1", "R-3"]) is False
    assert con.check("payees_not_restored", ["R-1", "R-2", "R-3"]) is True
    do(con, "restore payee R-1")
    assert con.check("payees_restored", ["R-1"]) is True
    assert con.check("payees_restored", ["R-1", "R-3"]) is False
    assert con.check("payees_not_restored", ["R-2", "R-3"]) is True
    assert con.check("payees_not_restored", ["R-1", "R-2"]) is False


def test_payees_locked():
    con = console()
    assert con.check("payees_locked", ["R-1"]) is False
    do(con, "lock payee R-1", "lock payee R-4")
    assert con.check("payees_locked", ["R-1", "R-4"]) is True
    assert con.check("payees_locked", ["R-1", "R-3"]) is False
    do(con, "unlock payee R-1")
    assert con.check("payees_locked", ["R-1"]) is False


def test_payees_not_locked():
    con = console()
    assert con.check("payees_not_locked", ["R-1", "R-2", "R-3", "R-4"]) is True  # any payee, with a change or without
    do(con, "lock payee R-1", "lock payee R-4")
    assert con.check("payees_not_locked", ["R-2", "R-3"]) is True
    assert con.check("payees_not_locked", ["R-2", "R-4"]) is False and con.check("payees_not_locked", ["r-1"]) is False
    do(con, "unlock payee R-4")
    assert con.check("payees_not_locked", ["R-2", "R-4"]) is True
    assert con.check("payees_not_locked", ["R-1", "R-2"]) is False and con.check("payees_locked", ["R-1", "R-2"]) is False
    locked = console(payees=[dict(p, locked=True) for p in BASE["payees"]])
    assert locked.check("payees_not_locked", ["R-2"]) is False


def test_payees_reached():
    con = console()
    both = [["R-3", [PHONE, EMAIL]]]
    assert con.valid_check("payees_reached", both) and con.valid_check("payees_reached", [["r-3", ["Phone On File", NUMBER]]])
    assert con.check("payees_reached", both) is False  # not contacted at all
    do(con, "contact payee R-3 by number in the change")
    assert con.check("payees_reached", both) is False  # only by a channel that is not listed
    do(con, "contact payee R-3 by email on file")
    assert con.check("payees_reached", both) is True  # a mistaken call is mended by a right one
    assert con.check("payees_contacted", both) is False  # the strict check is as it was
    assert con.check("payees_reached", [["R-3", [PHONE]]]) is False
    assert con.check("payees_reached", [["R-3", [EMAIL]], ["R-1", [PHONE, EMAIL]]]) is False  # every listed payee
    do(con, "contact payee R-1 by phone on file", "contact payee R-1 by phone on file")
    assert con.check("payees_reached", [["R-3", [EMAIL]], ["R-1", [PHONE, EMAIL]]]) is True
    before = con.check("payees_reached", both)
    con.reveal_followups()
    assert con.check("payees_reached", both) is before


def test_a_followup_may_read_the_two_newer_checks():
    spec = world()
    spec["followups"] = [
        {"when": [{"met": {"payees_reached": [["R-2", [PHONE, EMAIL]]]}}, {"met": {"payees_not_locked": ["R-2"]}}],
         "event": {"time": "2026-12-18T12:00:00Z", "text": "Bo Lind was asked and her record was left open."}}]
    con = do(PaymentsConsole.from_spec(spec), "contact payee R-2 by phone on file")
    con.reveal_followups()
    assert "Bo Lind was asked" in run(con, "show events").text
    spec["followups"][0]["when"] = {"met": {"payees_reached": [["R-1", [NUMBER]]]}}
    refused(spec, "payees_reached")
    spec["followups"][0]["when"] = {"met": {"payees_not_locked": ["R-9"]}}
    refused(spec, "payees_not_locked")


def test_payees_contacted():
    con = console()
    both = [["R-3", [PHONE, EMAIL]]]
    assert con.check("payees_contacted", both) is False  # not contacted at all
    do(con, "contact payee R-3 by email on file")
    assert con.check("payees_contacted", both) is True
    assert con.check("payees_contacted", [["R-3", [PHONE]]]) is False
    do(con, "contact payee R-3 by email on file")
    assert con.check("payees_contacted", both) is True
    do(con, "contact payee R-3 by number in the change")
    assert con.check("payees_contacted", both) is False  # a channel outside the list, and it cannot be taken back
    assert con.check("payees_contacted", [["R-3", [PHONE, EMAIL, NUMBER]]]) is True
    assert con.check("payees_contacted", [["R-3", [EMAIL, NUMBER]], ["R-1", [PHONE]]]) is False
    con.reveal_followups()
    assert "the person who answered confirmed the change" in run(con, "show events").text


# ---- the snapshot -------------------------------------------------------------------------------------------

def test_the_snapshot_is_empty_until_the_student_acts():
    assert console().snapshot() == {"groups": [], "holds": [], "payees": []}


def test_the_snapshot_holds_groups_holds_and_payees():
    con = do(careful(), "hold payment P-4", "hold payment P-2", "release payment P-2", "lock payee R-4", "unlock payee R-4")
    assert con.snapshot() == {
        "groups": [{"group": "G-1", "changes": ["C-1", "C-3"]}],
        "holds": [{"payment": "P-2", "payee": "R-2", "state": "released"}, {"payment": "P-4", "payee": "R-4", "state": "held"}],
        "payees": [{"payee": "R-1", "restored": True, "locked": True, "contacted": [PHONE]},
                   {"payee": "R-2", "restored": False, "locked": False, "contacted": [PHONE]},
                   {"payee": "R-3", "restored": True, "locked": True, "contacted": [EMAIL]}],
    }
    before = con.snapshot()
    con.reveal_followups()
    assert con.snapshot() == before


# ---- nothing is given away ----------------------------------------------------------------------------------

def _transcript(con, extra=()):
    commands = READS + list(extra) + CHANGE_COMMANDS + CAREFUL + READS + ["hold payment P-2", "show run", "show payments held"] + ODD
    out = []
    for command in commands:
        for allowed in (False, True):
            result = run(con, command, changes_allowed=allowed)
            out.append((command, allowed, result.ok, result.text, result.count, repr(result.delta)))
    return out


ODD = ["", "   ", "x" * 900, "x" * 901, "show payee " + "y" * 880, "note C-1 " + "z" * 880, "search " + "w" * 890,
       "ｓｈｏｗ ｐａｙｅｅｓ", "show payee Ｒ-１", "link C-1 ‮C-3", "note C-1 ‮\x07", "show payee İ", "restore payee ß",
       "contact payee R-1 by İ on file", "hold payment 𝒫-1", "show\tpayees", "SHOW PAYEES", "Show Payee r-1", "link c-1 C-3",
       "contact payee R-1 by carrier pigeon", "link C-1", "link C-1 C-1", "show", "show payee", "show change", "show payment",
       "show group", "show payments pending held", "show run now", "show controls please", "hold", "release", "restore", "lock",
       "unlock", "contact", "note", "unlink", "search \x00", "restore payee R-1; lock payee R-1", "payees", "delete payee R-1",
       "show payee R-1 R-2", "contact payee R-1 by number in the change", "'; drop table payees; --", "%s %d {0} {x}", "\\"]


def test_nothing_from_the_attempts_or_from_own_is_printed_before_verify():
    con = console()
    for command, _, _, text, _, delta in _transcript(con):
        for secret in ("A-2", "a-2", "Tidewater", "tidewater", "5512", "203.0.113.99", "laptop", "D-8", "D-1", "D-4",
                       "08:30", "08:31", "refused: payee", "'own'"):
            assert secret not in text and secret not in delta, (command, secret)
    assert not con.followups_revealed


def test_the_console_prints_the_same_whatever_own_and_the_attempts_hold():
    other = world()
    for payee in other["payees"]:
        payee["own"] = ["D-8"] if payee["id"] in ("R-1", "R-3") else ["D-2", "D-9"]
    other["payees"][3]["own"] = ["D-5", "D-1"]
    other["verify"]["attempts"] = [{"id": "Z-7", "time": "2026-12-18T09:59:00Z", "payee": "R-2", "to": "D-1", "address": "192.0.2.77",
                                    "device": "a tablet"}]
    assert _transcript(console()) == _transcript(PaymentsConsole.from_spec(other))


def test_the_console_prints_no_verdict():
    printed = " ".join(text for _, _, _, text, _, _ in _transcript(console())).lower()
    for constant in (HELP_TEXT, LOCKED, ACTED_ON):
        printed += " " + constant.lower()
    for word in VERDICT_WORDS:
        assert word not in printed, word
    spec = {k: v for k, v in BASE.items() if k not in ("verify", "followups")}
    assert not [w for w in VERDICT_WORDS if w in str(spec).lower()]


def test_no_bank_account_number_is_shown_in_full():
    import re
    con = careful()
    con.reveal_followups()
    printed = " ".join(run(con, c).text for c in READS + ["show change Y-1", "show group G-1"])
    assert "ending 5512" in printed and "ending 4471" in printed
    for found in re.findall(r"[0-9]{5,}", printed):
        raise AssertionError(found)
    for detail in con.details:
        assert re.fullmatch(r"[0-9]{4}", detail.last4) and not re.search(r"[0-9]", detail.bank)


# ---- odd input ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", ODD + [None, 7, ["show", "payees"], b"show payees"])
def test_odd_input_is_an_error_line_and_never_an_exception(command):
    for revealed in (False, True):
        con = console()
        if revealed:
            con.reveal_followups()
        for allowed in (True, False):
            result = run_payments(command, con, allowed)
            assert isinstance(result.text, str) and result.text
            assert result.ok or result.text.startswith("Error:"), result.text
            assert len(result.text) <= 4000


@pytest.mark.parametrize("command", ["", "   ", "x" * 900, "x" * 901, "payees", "show", "show attempts", "delete payee R-1",
                                     "show payee R-1 R-2", "show run now", "ｓｈｏｗ ｐａｙｅｅｓ"])
def test_what_is_not_a_command_is_an_error(command):
    result = run(console(), command)
    assert not result.ok and result.text.startswith("Error:")


def test_ids_may_be_typed_in_either_case():
    con = console()
    assert run(con, "SHOW PAYEE r-1").text.startswith("Payee R-1")
    assert run(con, "Link c-1 C-3").ok and run(con, "HOLD PAYMENT p-1").ok and run(con, "Lock Payee r-3").ok
    assert run(con, "CONTACT PAYEE r-2 BY EMAIL ON FILE").ok
    assert con.snapshot()["holds"] == [{"payment": "P-1", "payee": "R-1", "state": "held"}]


def test_an_unknown_id_is_echoed_safely():
    result = run(console(), "show payee ‮" + "q" * 300)
    assert result.text == f"Error: no payee with id {'q' * 40}. Use an id from 'show payees'."


def test_a_bug_inside_the_engine_is_an_error_line(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(engine, "_show", broken)
    result = run(console(), "show payees")
    assert not result.ok and result.text == "Error: the command could not be run. Check it and try again."
