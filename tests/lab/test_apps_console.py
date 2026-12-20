"""The connected apps console."""
import copy

import pytest

from core.lab import apps as engine
from core.lab.apps import ACTED_ON, CHECKS, HELP_TEXT, LOCKED, AppsConsole, run_apps

CALENDAR, DRIVE, MAILBOXES, ADD_KEYS, SEND = ("read the job calendar", "read the shared drive", "read every mailbox",
                                              "add keys to itself", "send mail")
SUPPLIER_RANGE = "198.51.100.0/28"
FOREIGN_CHECK = {"exposure_closed": [["tcp", "10.0.0.5", "203.0.113.9", 443]]}

BASE = {
    "now": "2026-12-10T09:00:00Z", "keeps_days": 30, "records_roll_over": True,
    "permissions": [
        {"name": CALENDAR, "about": "see the jobs booked for each crew"},
        {"name": DRIVE, "about": "open any file in the shared drive"},
        {"name": MAILBOXES, "about": "open and search the mail of every person"},
        {"name": ADD_KEYS, "about": "make a new key for itself"},
        {"name": SEND, "about": "send mail as the organisation"},
    ],
    "apps": [
        {"name": "LoadPlan", "publisher": "Cratewise Ltd", "purpose": "plans the crews and vans for each job, every night",
         "approved_by": "h.okafor", "approved_on": "2025-03-04", "state": "on",
         "asked_for": [CALENDAR, DRIVE, MAILBOXES, ADD_KEYS], "permissions": [CALENDAR, DRIVE, MAILBOXES, ADD_KEYS],
         "restricted_to": None, "publisher_range": SUPPLIER_RANGE,
         "keys": [{"name": "k1", "created": "2025-03-04T10:00:00Z", "created_by": "h.okafor"},
                  {"name": "k2", "created": "2026-12-08T13:52:00Z", "created_by": "the app"}]},
        {"name": "FormFiller", "publisher": "Inkwell Forms", "purpose": "sends the quote form to new customers",
         "approved_by": "d.brandt", "approved_on": "2024-06-11", "state": "on",
         "asked_for": [SEND, DRIVE], "permissions": [SEND], "restricted_to": "192.0.2.0/24", "publisher_range": None,
         "keys": [{"name": "main", "created": "2024-06-11T09:00:00Z", "created_by": "d.brandt"}]},
        {"name": "OldPoll", "publisher": "Tallyhut", "purpose": "ran a staff poll once", "approved_by": "d.brandt",
         "approved_on": "2023-01-09", "state": "off", "asked_for": [SEND], "permissions": [SEND], "restricted_to": None,
         "keys": []},
    ],
    "signins": [
        {"id": "S-090", "time": "2026-11-01T01:00:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "k1", "result": "accepted"},
        {"id": "S-101", "time": "2026-12-07T01:00:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "k1", "result": "accepted"},
        {"id": "S-102", "time": "2026-12-08T01:00:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "k1", "result": "accepted"},
        {"id": "S-103", "time": "2026-12-08T13:50:00Z", "app": "LoadPlan", "address": "203.0.113.77", "key": "k1", "result": "accepted"},
        {"id": "S-104", "time": "2026-12-09T01:00:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "k1", "result": "accepted"},
        {"id": "S-201", "time": "2026-12-08T10:00:00Z", "app": "FormFiller", "address": "192.0.2.10", "key": "main", "result": "accepted"},
    ],
    "activity": [
        {"signin": "S-090", "time": "2026-11-01T01:00:05Z", "what": "read the calendar", "permission": CALENDAR, "count": 6,
         "detail": "the autumn rota"},
        {"signin": "S-101", "time": "2026-12-07T01:00:05Z", "what": "read the calendar", "permission": CALENDAR, "count": 7, "detail": ""},
        {"signin": "S-103", "time": "2026-12-08T13:50:30Z", "what": "searched mail", "permission": MAILBOXES, "count": 3112,
         "detail": "every mailbox, for two words"},
        {"signin": "S-103", "time": "2026-12-08T13:52:00Z", "what": "added a key", "permission": ADD_KEYS, "count": 1, "detail": "key k2"},
        {"signin": "S-103", "time": "2026-12-08T13:55:00Z", "what": "read files", "permission": DRIVE, "count": 48, "detail": "folder Payroll"},
        {"signin": "S-201", "time": "2026-12-08T10:00:02Z", "what": "sent mail", "permission": SEND, "count": 3, "detail": "quote forms"},
    ],
    "baseline": [
        {"app": "LoadPlan", "week": "2026-W47", "addresses": ["198.51.100.4"], "hours": "01:00-01:30",
         "activity": {"read the calendar": 7, "read files": 7}},
        {"app": "LoadPlan", "week": "2026-W48", "addresses": ["198.51.100.4", "198.51.100.5"], "hours": "01:00-01:30",
         "activity": {"read the calendar": 7, "read files": 6}},
        {"app": "FormFiller", "week": "2026-W48", "addresses": ["192.0.2.10"], "hours": "09:00-17:00", "activity": {"sent mail": 21}},
    ],
    "verify": {
        "time": "2026-12-10T12:00:00Z",
        "attempts": [
            {"id": "T-1", "time": "2026-12-10T13:00:00Z", "app": "LoadPlan", "address": "203.0.113.77", "key": "stolen:k1",
             "permission": MAILBOXES, "what": "search the mail again", "adds_key": None},
            {"id": "T-2", "time": "2026-12-10T13:05:00Z", "app": "LoadPlan", "address": "203.0.113.77", "key": "stolen:k2",
             "permission": DRIVE, "what": "copy the wages folder", "adds_key": None},
            {"id": "T-3", "time": "2026-12-10T14:00:00Z", "app": "LoadPlan", "address": "198.51.100.9", "key": "current:k1",
             "permission": MAILBOXES, "what": "search the mail from the supplier's side", "adds_key": None},
            {"id": "T-4", "time": "2026-12-10T14:10:00Z", "app": "LoadPlan", "address": "198.51.100.9", "key": "current:k1",
             "permission": ADD_KEYS, "what": "make a further key", "adds_key": "k3"},
            {"id": "T-5", "time": "2026-12-10T14:20:00Z", "app": "LoadPlan", "address": "203.0.113.80", "key": "stolen:k3",
             "permission": DRIVE, "what": "copy the wages folder with the further key", "adds_key": None},
        ],
        "work": [
            {"id": "W-1", "time": "2026-12-11T01:00:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "current:k1",
             "permission": CALENDAR, "what": "the night's calendar sync"},
            {"id": "W-2", "time": "2026-12-11T01:01:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "current:k1",
             "permission": DRIVE, "what": "the night's read of the job sheets"},
            {"id": "W-3", "time": "2026-12-10T16:00:00Z", "app": "FormFiller", "address": "192.0.2.10", "key": "current:main",
             "permission": SEND, "what": "the afternoon's quote forms"},
        ],
    },
    "followups": [
        {"when": {"not_met": {"app_work_done": ["LoadPlan"]}},
         "event": {"time": "2026-12-11T08:00:00Z", "text": "The crews had no job list this morning."}},
        {"when": [{"met": {"app_attempts_stopped": ["T-1", "T-2", "T-3", "T-4", "T-5"]}}, {"met": {"app_work_done": ["LoadPlan"]}}],
         "event": {"time": "2026-12-11T09:00:00Z", "text": "Nothing more was read, and the vans went out on time."}},
        {"when": {"not_met": FOREIGN_CHECK},
         "event": {"time": "2026-12-11T10:00:00Z", "text": "The long connection is still open."}},
    ],
}
CAREFUL = ("preserve records LoadPlan", "remove key LoadPlan k2", "replace key LoadPlan k1",
           f"remove permission LoadPlan {MAILBOXES}", f"remove permission LoadPlan {ADD_KEYS}",
           f"restrict app LoadPlan to {SUPPLIER_RANGE}")
READS = ("help", "show apps", "show app LoadPlan", "show app FormFiller", "show app OldPoll", "show keys LoadPlan",
         "show key LoadPlan k1", "show key LoadPlan k2", "show signins LoadPlan", "show signins LoadPlan 2026-12-08",
         "show signins FormFiller", "show signins OldPoll", "show activity LoadPlan", "show activity LoadPlan 2026-12-08",
         "show activity FormFiller", "show baseline LoadPlan", "show baseline OldPoll", "search loadplan", "search mail",
         "search k1", "search 2026", "search t-1", "search w-1", "show marks", "show events")
REPLACED_AFTER_REMOVAL = ("App {app}: key {key} had been removed. The publisher has been given a new key under the same name, so the "
                          "key works again for the publisher; the old copy still does not work.")
VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert")


def spec():
    return copy.deepcopy(BASE)


def make(changes_allowed=True, edit=None):
    raw = spec()
    if edit:
        edit(raw)
    console = AppsConsole.from_spec(raw)
    return console, lambda text, allowed=changes_allowed: run_apps(text, console, allowed)


def outcomes(console):
    return {item["id"]: console.outcome_of(item["id"]) for item in console.items()}


@pytest.fixture
def con():
    return make()


# ---- the complete valid world, and reading it ---------------------------------------------------------

def test_a_complete_valid_world_loads():
    console = AppsConsole.from_spec(spec())
    assert [a.name for a in console.apps] == ["LoadPlan", "FormFiller", "OldPoll"]
    assert console.app("loadplan").on and not console.app("OLDPOLL").on
    assert str(console.app("FormFiller").restricted_to) == "192.0.2.0/24" and console.app("LoadPlan").restricted_to is None
    assert [k.name for k in console.app("LoadPlan").keys] == ["k1", "k2"]
    assert len(console.items()) == 8 and run_apps("show apps", console).ok  # changes_allowed has a default


def test_help_lists_every_command(con):
    _, run = con
    result = run("help")
    assert result.ok and result.text == HELP_TEXT
    for word in ("show apps", "show app <name>", "show keys <app>", "show key <app> <key>", "show signins <app>", "show activity <app>",
                 "show baseline <app>", "search <words>", "show marks", "show events", "mark <signin> outside <reason>",
                 "mark <signin> inside", "unmark <signin>", "remove key <app> <key>", "replace key <app> <key>",
                 "remove permission <app> <permission>", "grant permission <app> <permission>", "restrict app <app> to <address range>",
                 "unrestrict app <app>", "turn off app <app>", "turn on app <app>", "preserve records <app>"):
        assert word in result.text, word


def test_show_apps_and_one_app(con):
    _, run = con
    table = run("show apps")
    assert table.ok and table.count == 3
    for part in ("LoadPlan", "Cratewise Ltd", "h.okafor", "2025-03-04", "2026-12-09T01:00:00Z", "FormFiller", "OldPoll", "off"):
        assert part in table.text, part
    detail = run("SHOW APP  loadplan")
    assert detail.ok and detail.count == 1
    for part in ("App LoadPlan   on", "plans the crews and vans", "Cratewise Ltd", "h.okafor on 2025-03-04", MAILBOXES,
                 "open and search the mail of every person", "k1", "k2", "any address", SUPPLIER_RANGE):
        assert part in detail.text, part
    other = run("show app FormFiller").text
    assert "192.0.2.0/24" in other and "Asked for when it was approved, not held now:" in other and DRIVE in other
    assert not run("show app nobody").ok and run("show app").text == "Error: Usage: show app <name>"


def test_show_keys_and_one_key(con):
    _, run = con
    keys = run("show keys LoadPlan")
    assert keys.ok and keys.count == 2 and "the app" in keys.text and "h.okafor" in keys.text
    assert run("show keys OldPoll").count == 0
    key = run("show key loadplan K1")
    for part in ("Key k1 of LoadPlan", "2025-03-04T10:00:00Z", "h.okafor", "2026-12-09T01:00:00Z", "198.51.100.4", "in use"):
        assert part in key.text, part
    assert "no sign-in on record" in run("show key LoadPlan k2").text
    assert run("show key LoadPlan nope").text.startswith("Error: no key named nope")
    assert run("show key LoadPlan").text == "Error: Usage: show key <app> <key>"


def test_show_signins_in_time_order_and_by_day(con):
    _, run = con
    table = run("show signins LoadPlan")
    assert table.ok and table.count == 4
    assert table.text.index("S-101") < table.text.index("S-102") < table.text.index("S-103") < table.text.index("S-104")
    assert "203.0.113.77" in table.text and "S-201" not in table.text
    day = run("show signins LoadPlan 2026-12-08")
    assert day.count == 2 and "S-101" not in day.text
    assert run("show signins LoadPlan 2026-12-01").count == 0 and run("show signins OldPoll").count == 0
    for bad in ("show signins", "show signins LoadPlan tuesday", "show signins LoadPlan 2026-13-40", "show signins LoadPlan 2026-12-08 x"):
        assert run(bad).text.startswith("Error:"), bad


def test_show_activity_gives_counts_and_the_permission_used(con):
    _, run = con
    table = run("show activity LoadPlan")
    assert table.ok and table.count == 4
    for part in ("searched mail", "3112", MAILBOXES, "every mailbox, for two words", "added a key", "key k2", "folder Payroll"):
        assert part in table.text, part
    assert run("show activity LoadPlan 2026-12-07").count == 1 and run("show activity OldPoll").count == 0
    assert not run("show activity nobody").ok


def test_show_baseline_is_counts_only(con):
    _, run = con
    table = run("show baseline LoadPlan")
    assert table.ok and table.count == 2
    for part in ("2026-W47", "2026-W48", "198.51.100.4, 198.51.100.5", "01:00-01:30", "read the calendar 7", "read files 6"):
        assert part in table.text, part
    assert "203.0.113.77" not in table.text
    assert run("show baseline OldPoll").ok and run("show baseline OldPoll").count == 0


def test_search_needs_every_word(con):
    _, run = con
    found = run("search payroll")
    assert found.ok and found.count == 1 and "S-103" in found.text
    assert run("search LOADPLAN 203.0.113.77").count >= 1
    assert "permission" in run("search mailbox person").text
    assert run("search zebra crossing").count == 0 and run("search zebra crossing").ok
    assert run("search").text == "Error: Usage: search <words>"


# ---- nothing early, nothing old, no verdict -----------------------------------------------------------

def test_nothing_from_verify_or_from_beyond_the_days_kept_is_shown_before_verify(con):
    _, run = con
    secrets = ["S-090", "2026-11-01", "the autumn rota", "198.51.100.9", "203.0.113.80", "k3", "T-1", "T-5", "W-1", "W-3",
               "search the mail again", "wages", "calendar sync", "job list", "vans went out", "long connection"]
    for command in READS:
        text = run(command).text
        for secret in secrets:
            assert secret not in text, (command, secret)
    # Asking for something by a name from Verify, or from beyond the days kept, is answered as any made-up name is.
    for command, name in (("show signins LoadPlan {}", "2026-11-01"), ("mark {} outside it is old", "S-090"), ("mark {} outside x", "T-1"),
                          ("show key LoadPlan {}", "k3"), ("show app {}", "T-1"), ("remove key LoadPlan {}", "k3"), ("unmark {}", "W-1"),
                          ("replace key LoadPlan {}", "k3"), ("mark {} inside", "W-3")):
        made_up = "2026-10-01" if name.startswith("2026") else "Z-9"
        assert run(command.format(name)).text == run(command.format(made_up)).text.replace(made_up, name), command


def test_the_console_prints_no_verdict_before_verify(con):
    _, run = con
    run("mark S-103 outside new address at lunch")
    for command in READS + CAREFUL:
        text = run(command).text.lower()
        for word in VERDICT_WORDS:
            assert word not in text, (command, word)
    for word in VERDICT_WORDS:
        assert word not in (LOCKED + ACTED_ON).lower()


def test_a_sign_in_older_than_the_days_kept_is_not_there_at_all(con):
    console, run = con
    assert console.signin("S-090") is None and console.signin("s-101") is not None
    assert run("show signins LoadPlan 2026-11-01").count == 0
    assert run("mark S-090 outside old").text.startswith("Error: no sign-in with id S-090")
    assert not console.valid_check("signins_marked_outside", ["S-090"])
    # A key's record and an app's approval are kept for good.
    assert "2025-03-04T10:00:00Z" in run("show key LoadPlan k1").text and "2023-01-09" in run("show apps").text


def test_the_days_kept_can_be_made_longer():
    console, run = make(edit=lambda raw: raw.update(keeps_days=60))
    assert console.signin("S-090") is not None and "the autumn rota" in run("show activity LoadPlan").text


# ---- marks ---------------------------------------------------------------------------------------------

def test_marks_work_in_any_phase():
    console, run = make(changes_allowed=False)
    assert run("mark S-103 outside An address it never used, at lunchtime.").text == "Sign-in S-103: marked outside."
    assert run("mark s-104 inside").ok
    assert console.marks == {"S-103": ("outside", "An address it never used, at lunchtime."), "S-104": ("inside", "")}
    marks = run("show marks")
    assert marks.count == 2 and "203.0.113.77" in marks.text and "An address it never used" in marks.text
    assert "outside" in run("show signins LoadPlan").text
    assert run("unmark S-104").text == "Sign-in S-104: mark removed."
    assert run("unmark S-104").text == "Error: sign-in S-104 is not marked"
    assert run("mark S-103 outside").text.startswith("Error: mark outside needs a reason")
    assert run("mark S-103 sideways x").text.startswith("Error: Usage: mark <signin> outside <reason>")
    assert run("mark S-999 inside").text.startswith("Error: no sign-in with id S-999")
    assert run("unmark").text == "Error: Usage: unmark <signin>"


def test_show_marks_when_there_are_none(con):
    _, run = con
    assert run("show marks").text == "No sign-ins are marked yet." and run("show events").text == "Nothing has followed yet."


# ---- changes -------------------------------------------------------------------------------------------

CHANGE_COMMANDS = ("remove key LoadPlan k2", "replace key LoadPlan k1", f"remove permission LoadPlan {MAILBOXES}",
                   f"grant permission FormFiller {DRIVE}", f"restrict app LoadPlan to {SUPPLIER_RANGE}", "unrestrict app FormFiller",
                   "turn off app LoadPlan", "turn on app OldPoll", "preserve records LoadPlan")


def test_changes_wait_until_they_are_allowed():
    console, run = make(changes_allowed=False)
    before = console.snapshot()
    for command in CHANGE_COMMANDS + ("remove key", "turn", "restrict app nobody to nowhere"):
        result = run(command)
        assert not result.ok and result.text == LOCKED, command
    assert console.snapshot() == before
    assert LOCKED == "Error: changes are not open yet. You can read everything and mark sign-ins."
    for command in CHANGE_COMMANDS:
        assert run(command, True).ok, command


def test_remove_and_replace_a_key(con):
    console, run = con
    assert run("remove key LoadPlan k2").text == "App LoadPlan: key k2 removed. It no longer works."
    assert run("remove key LoadPlan k2").text == "Error: key k2 of LoadPlan has already been removed"
    done = run("replace key loadplan K1")
    assert done.ok and "the old copy no longer works" in done.text and done.delta == {"app": "LoadPlan", "key": "k1", "replaced": True}
    assert run("replace key LoadPlan k1").text == "Error: key k1 of LoadPlan has already been replaced"
    assert "replaced" in run("show key LoadPlan k1").text and "removed" in run("show keys LoadPlan").text
    assert run("remove key LoadPlan k1").ok  # a replaced key can still be removed
    assert [(k.name, k.removed, k.replaced) for k in console.app("LoadPlan").keys] == [("k1", True, True), ("k2", True, False)]
    assert run("remove key LoadPlan k1").text == "Error: key k1 of LoadPlan has already been removed"
    assert run("remove key LoadPlan nope").text.startswith("Error: no key named nope")
    assert run("remove key nobody k1").text.startswith("Error: no app named nobody")
    assert run("remove key LoadPlan").text == "Error: Usage: remove key <app> <key>   or   remove permission <app> <permission>"
    assert run("replace LoadPlan k1").text == "Error: Usage: replace key <app> <key>"


def test_replacing_a_removed_key_brings_it_back_as_a_new_key_under_the_same_name(con):
    console, run = con
    run("remove key LoadPlan k1")  # a slip: the night's work needs this key
    assert console.check("app_keys_removed", [["LoadPlan", ["k1"]]]) is True and outcomes(console)["W-1"] == "denied (key)"
    done = run("replace key LoadPlan k1")
    assert done.ok and done.text == REPLACED_AFTER_REMOVAL.format(app="LoadPlan", key="k1")
    assert done.delta == {"app": "LoadPlan", "key": "k1", "replaced": True, "removed": False}
    assert not any(word in done.text.lower() for word in VERDICT_WORDS)
    assert console.check("app_keys_removed", [["LoadPlan", ["k1"]]]) is False
    assert console.check("app_keys_replaced", [["LoadPlan", ["k1"]]]) is True
    assert console.check("app_keys_kept", [["LoadPlan", ["k1"]]]) is False
    result = outcomes(console)
    assert result["T-1"] == "denied (key)" and result["T-3"] == "done" and result["W-1"] == "done"  # the copy taken earlier stays dead
    assert "Key k1 of LoadPlan   replaced" in run("show key LoadPlan k1").text
    assert console.snapshot()["settings"][0]["keys"] == ["k1 (replaced)", "k2"]
    assert run("show apps").text.splitlines()[2].split()[5:7] == ["4", "2"]  # both keys count as present again
    assert run("replace key LoadPlan k1").text == "Error: key k1 of LoadPlan has already been replaced"
    assert run("remove key LoadPlan k1").ok and console.check("app_keys_removed", [["LoadPlan", ["k1"]]]) is True


def test_a_key_replaced_and_then_removed_can_be_replaced_again(con):
    console, run = con
    for command in ("replace key LoadPlan k1", "remove key LoadPlan k1"):
        assert run(command).ok
    assert run("replace key LoadPlan k1").text == REPLACED_AFTER_REMOVAL.format(app="LoadPlan", key="k1")
    assert console.app("LoadPlan").key("k1").state == "replaced" and outcomes(console)["T-1"] == "denied (key)"


# ---- a permission given after the app was approved -----------------------------------------------------

def _given_later(raw):
    raw["apps"][1].update(permissions=[SEND, CALENDAR])  # FormFiller asked for sending mail and the drive only


def test_a_world_may_give_an_app_a_permission_it_did_not_ask_for():
    console, run = make(edit=_given_later)
    app = console.app("FormFiller")
    assert app.permissions == [SEND, CALENDAR] and app.asked_for == [SEND, DRIVE]
    shown = run("show app FormFiller").text
    lines = shown.splitlines()
    held, later, dropped = (lines.index(h) for h in ("  Permissions it holds now:", "  Given after it was approved, held now:",
                                                     "  Asked for when it was approved, not held now:"))
    assert held < later < dropped
    assert lines[held + 1].startswith(f"    {SEND}   (") and lines[later + 1].startswith(f"    {CALENDAR}   (see the jobs")
    assert lines[dropped + 1].startswith(f"    {DRIVE}   (") and shown.count(CALENDAR) == 1
    assert "not held now" not in run("show app LoadPlan").text and "Given after" not in run("show app LoadPlan").text
    assert run("show apps").text.splitlines()[3].split()[5:7] == ["2", "1"]  # it holds two permissions and has one key
    assert not any(word in shown.lower() for word in VERDICT_WORDS)


def test_a_permission_given_later_can_be_removed_and_is_never_said_to_have_been_asked_for():
    console, run = make(edit=_given_later)
    assert console.valid_check("app_permissions_removed", [["FormFiller", [CALENDAR]]])
    assert console.check("app_permissions_removed", [["FormFiller", [CALENDAR]]]) is False
    assert console.check("app_permissions_kept", [["FormFiller", [SEND, CALENDAR]]]) is True
    assert run(f"remove permission FormFiller {CALENDAR}").text == f"App FormFiller: '{CALENDAR}' removed."
    assert console.check("app_permissions_removed", [["FormFiller", [CALENDAR]]]) is True
    assert console.check("app_permissions_kept", [["FormFiller", [SEND, CALENDAR]]]) is False
    lines = run("show app FormFiller").text.splitlines()
    asked, later = lines.index("  Asked for when it was approved, not held now:"), lines.index("  Given after it was approved, not held now:")
    assert lines[asked + 1].startswith(f"    {DRIVE}   (") and lines[asked + 2] == "  Given after it was approved, not held now:"
    assert lines[later + 1].startswith(f"    {CALENDAR}   (") and "  Given after it was approved, held now:" not in lines
    # A mistaken removal can be undone; what the app neither asked for nor held at the start is still refused.
    assert run(f"grant permission FormFiller {CALENDAR}").text == f"App FormFiller: '{CALENDAR}' granted."
    assert CALENDAR in console.app("FormFiller").permissions and "held now:" in run("show app FormFiller").text
    assert run(f"grant permission FormFiller {DRIVE}").ok
    refused = run(f"grant permission FormFiller {MAILBOXES}")
    assert refused.text == (f"Error: app FormFiller did not ask for '{MAILBOXES}' when it was approved and did not hold it at the start, "
                            "so it cannot be granted here")
    assert not console.valid_check("app_permissions_removed", [["FormFiller", [MAILBOXES]]])
    assert console.check("app_permissions_kept", [["FormFiller", [MAILBOXES]]]) is None


def test_an_app_that_holds_only_what_it_was_given_later_says_so():
    def only_later(raw):
        raw["apps"][2].update(permissions=[DRIVE])  # OldPoll asked to send mail

    _, run = make(edit=only_later)
    lines = run("show app OldPoll").text.splitlines()
    held = lines.index("  Permissions it holds now:")
    assert lines[held + 1] == "    (none of those it asked for)" and lines[held + 2] == "  Given after it was approved, held now:"
    _, run = make()
    run(f"remove permission OldPoll {SEND}")
    assert "    (none)" in run("show app OldPoll").text.splitlines()


def test_an_attempt_may_use_a_permission_given_later_and_removing_it_stops_the_attempt():
    def edit(raw):
        _given_later(raw)
        raw["verify"]["attempts"].append({"id": "T-6", "time": "2026-12-10T15:00:00Z", "app": "FormFiller", "address": "192.0.2.10",
                                          "key": "current:main", "permission": CALENDAR, "what": "read the rota", "adds_key": None})

    console, run = make(edit=edit)
    assert outcomes(console)["T-6"] == "done"
    run(f"remove permission FormFiller {CALENDAR}")
    assert outcomes(console)["T-6"] == "denied (permission)" and outcomes(console)["W-3"] == "done"


def test_remove_and_grant_a_permission(con):
    console, run = con
    app = console.app("LoadPlan")
    assert run(f"remove permission LoadPlan  READ  every   Mailbox").text == f"App LoadPlan: '{MAILBOXES}' removed."
    assert MAILBOXES not in app.permissions
    assert run(f"remove permission LoadPlan {MAILBOXES}").text == f"Error: app LoadPlan does not hold '{MAILBOXES}' now"
    assert run(f"grant permission LoadPlan {MAILBOXES}").text == f"App LoadPlan: '{MAILBOXES}' granted."
    assert run(f"grant permission LoadPlan {MAILBOXES}").text == f"Error: app LoadPlan already holds '{MAILBOXES}'"
    refused = run(f"grant permission LoadPlan {SEND}")
    assert refused.text == (f"Error: app LoadPlan did not ask for '{SEND}' when it was approved and did not hold it at the start, "
                            "so it cannot be granted here")
    assert SEND not in app.permissions and app.permissions == [CALENDAR, DRIVE, ADD_KEYS, MAILBOXES]
    assert run("grant permission LoadPlan fly to the moon").text.startswith("Error: no permission named fly to the moon")
    assert run("grant permission LoadPlan").text == "Error: Usage: grant permission <app> <permission>"
    assert run(f"remove permission FormFiller {DRIVE}").text == f"Error: app FormFiller does not hold '{DRIVE}' now"


def test_restrict_and_unrestrict(con):
    console, run = con
    done = run(f"restrict app LoadPlan to {SUPPLIER_RANGE}")
    assert done.text == f"App LoadPlan: its keys now work only from {SUPPLIER_RANGE}."
    assert run(f"restrict app LoadPlan to {SUPPLIER_RANGE}").text == f"Error: app LoadPlan is already restricted to {SUPPLIER_RANGE}"
    assert run("restrict app LoadPlan to 198.51.100.4").ok and str(console.app("LoadPlan").restricted_to) == "198.51.100.4/32"
    assert run("restrict app LoadPlan to 198.51.100.7/28").ok and str(console.app("LoadPlan").restricted_to) == SUPPLIER_RANGE
    assert SUPPLIER_RANGE in run("show app LoadPlan").text
    assert run("unrestrict app LoadPlan").text == "App LoadPlan: its keys now work from any address."
    assert run("unrestrict app LoadPlan").text == "Error: app LoadPlan is not restricted"
    assert run("restrict app LoadPlan 198.51.100.0/28").text == "Error: Usage: restrict app <app> to <address range>"
    assert run("unrestrict LoadPlan").text == "Error: Usage: unrestrict app <app>"


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "999.1.1.1", "10.0.0.0/33", "::1", "2001:db8::/32", "10.0.0.0/255.0.0.0", "010.0.0.1",
                                 "١٠.٠.٠.٠/8", "10.0.0", "everywhere", "10.0.0.0/-1", "10.0.0.0/8/8"])
def test_a_range_the_console_cannot_use_is_an_error_line(con, bad):
    console, run = con
    result = run(f"restrict app LoadPlan to {bad}")
    assert not result.ok and result.text.startswith("Error: that is not an address range this console can use")
    assert console.app("LoadPlan").restricted_to is None


def test_turn_off_and_on_and_preserve(con):
    console, run = con
    assert run("turn off app LoadPlan").text == "App LoadPlan: turned off. It can do nothing until it is turned on again."
    assert run("turn off app LoadPlan").text == "Error: app LoadPlan is already off"
    assert run("turn on app LoadPlan").text == "App LoadPlan: turned on."
    assert run("turn on app LoadPlan").text == "Error: app LoadPlan is already on"
    assert console.app("LoadPlan").on
    assert run("turn app LoadPlan off").text == "Error: Usage: turn off app <app>   or   turn on app <app>"
    assert run("preserve records LoadPlan").text == "App LoadPlan: a copy of its sign-ins and activity is saved."
    assert run("preserve records LoadPlan").text == "Error: the records of LoadPlan are already preserved"
    assert run("preserve LoadPlan").text == "Error: Usage: preserve records <app>"
    assert console.snapshot()["preserved"] == [{"app": "LoadPlan"}]


ODD = ("", "   ", "x" * 900, "x" * 901, "show " + "y" * 890, "ｓｈｏｗ ａｐｐｓ", "show app ＬoadPlan", "show app Lo‮adPlan", "show",
       "show signins Load Plan", "mark", "mark S-103", "remove", "remove key " + "k" * 880, "remove permission LoadPlan",
       "remove permission  LoadPlan  " + "é" * 300, "grant", "replace key", "restrict", "restrict app LoadPlan to", "unrestrict",
       "turn", "turn off", "turn off app", "preserve", "preserve records", "search \x00", "show key LoadPlan İ", "delete app LoadPlan",
       "show app\tLoadPlan\textra", "remove key LoadPlan k1 k2", "turn off app LoadPlan now", "\u0000", "show apps please")


@pytest.mark.parametrize("allowed", [True, False])
def test_odd_input_is_an_error_line_and_never_an_exception(allowed):
    console, run = make(changes_allowed=allowed)
    before = console.snapshot()
    for text in ODD:
        result = run(text)
        assert not result.ok and result.text.startswith("Error:"), repr(text)
        assert len(result.text) <= 400
    for text in (None, 7, ["show apps"], b"show apps"):
        assert run_apps(text, console, allowed).text.startswith("Error:")
    assert console.snapshot() == before


def test_names_with_extra_spaces_and_mixed_case_are_understood(con):
    _, run = con
    assert run("  Show   App   LOADPLAN  ").ok and run("show KEY loadPLAN K1").ok
    assert run("Remove   Permission   loadplan   Read   The   Shared   Drive").ok
    assert run("TURN OFF APP formfiller").ok and run("Mark s-103 OUTSIDE New Address").ok


# ---- the rule at Verify --------------------------------------------------------------------------------

def test_with_nothing_changed_every_attempt_and_all_the_work_go_through(con):
    console, _ = con
    assert set(outcomes(console).values()) == {"done"}


def test_the_careful_fix_stops_every_attempt_and_keeps_the_work(con):
    console, run = con
    for command in CAREFUL:
        assert run(command).ok, command
    assert outcomes(console) == {"T-1": "denied (key)", "T-2": "denied (key)", "T-3": "denied (permission)",
                                 "T-4": "denied (permission)", "T-5": "denied (key)", "W-1": "done", "W-2": "done", "W-3": "done"}


def test_an_app_that_is_off_does_nothing_and_that_comes_first(con):
    console, run = con
    for command in ("turn off app LoadPlan", "remove key LoadPlan k1", f"remove permission LoadPlan {CALENDAR}"):
        run(command)
    result = outcomes(console)
    assert {result[i] for i in ("T-1", "T-2", "T-3", "T-4", "T-5", "W-1", "W-2")} == {"not run (app is off)"} and result["W-3"] == "done"


def test_a_removed_key_is_denied_and_so_is_the_work_that_used_it(con):
    console, run = con
    run("remove key LoadPlan k1")
    result = outcomes(console)
    assert result["T-1"] == result["T-3"] == result["T-4"] == result["W-1"] == "denied (key)"
    assert result["T-2"] == "done" and result["T-5"] == "denied (key)"  # k3 was never made, because T-4 was denied


def test_replacing_a_key_stops_the_copy_taken_earlier_but_not_whoever_holds_the_current_one(con):
    console, run = con
    run("replace key LoadPlan k1")
    result = outcomes(console)
    assert result["T-1"] == "denied (key)" and result["T-3"] == "done" and result["W-1"] == "done"
    assert result["T-4"] == "done" and result["T-5"] == "done"  # and the key T-4 made works for T-5


def test_a_restriction_stops_outside_addresses_only(con):
    console, run = con
    run(f"restrict app LoadPlan to {SUPPLIER_RANGE}")
    result = outcomes(console)
    assert result["T-1"] == result["T-2"] == result["T-5"] == "denied (address)"
    assert result["T-3"] == result["T-4"] == result["W-1"] == "done"


def test_a_missing_permission_is_denied_after_the_key_and_the_address(con):
    console, run = con
    run(f"remove permission LoadPlan {MAILBOXES}")
    run(f"remove permission LoadPlan {DRIVE}")
    result = outcomes(console)
    assert result["T-1"] == result["T-3"] == result["T-2"] == result["W-2"] == "denied (permission)" and result["W-1"] == "done"
    run("restrict app LoadPlan to 198.51.100.4")
    assert outcomes(console)["T-1"] == "denied (address)"
    run("replace key LoadPlan k1")
    assert outcomes(console)["T-1"] == "denied (key)"


def test_reading_the_outcomes_changes_nothing(con):
    console, _ = con
    before = console.snapshot()
    assert outcomes(console) == outcomes(console) and console.snapshot() == before
    assert [k.name for k in console.app("LoadPlan").keys] == ["k1", "k2"]
    assert console.outcome_of("nope") is None


def test_verify_shows_every_attempt_and_every_piece_of_work_in_time_order():
    console, run = make()
    # Eight outcomes and the one follow-up that is due. Nothing is older than the thirty days kept, so nothing rolls over.
    assert console.reveal_followups(lambda name, value: console.check(name, value) is True) == 9
    events = run("show events")
    assert events.ok and events.count == 9 and "no longer listed" not in events.text and "The service keeps" not in events.text
    lines = events.text.splitlines()
    assert [line.split()[1] for line in lines[:8]] == ["T-1", "T-2", "T-3", "T-4", "T-5", "W-3", "W-1", "W-2"]
    assert lines[0] == ("2026-12-10T13:00:00Z  T-1  LoadPlan from 203.0.113.77 with key k1: search the mail again. "
                        "Result: done.")
    assert lines[3].endswith("Result: done. It added the key k3.") and "The long connection is still open." in lines[8]
    assert "stolen" not in events.text and "current:" not in events.text
    assert [(k.name, k.created_by) for k in console.app("LoadPlan").keys][2] == ("k3", "the app")
    assert "k3" in run("show keys LoadPlan").text
    assert console.reveal_followups(lambda name, value: True) == 0 and run("show events").count == 9


def test_after_verify_nothing_can_be_changed_and_everything_can_be_read(con):
    console, run = con
    run("mark S-103 outside new address")
    for command in CAREFUL:
        run(command)
    console.reveal_followups(lambda name, value: console.check(name, value) is True)
    before = console.snapshot()
    for command in CHANGE_COMMANDS + ("mark S-104 inside", "unmark S-103", "mark", "remove key"):
        result = run(command)
        assert not result.ok and result.text == ACTED_ON, command
    assert run("remove key LoadPlan k1", False).text == LOCKED
    assert console.snapshot() == before
    for command in READS:
        assert not run(command).text.startswith("Error:"), command
    events = run("show events").text
    assert "Nothing more was read, and the vans went out on time." in events and "no job list" not in events
    assert "T-5  LoadPlan from 203.0.113.80 with key k3" in events and "Result: denied (key)." in events
    assert "k3" not in run("show keys LoadPlan").text
    assert "S-103" in run("show signins LoadPlan").text  # preserved, so still there


def _two_days(raw):
    # Two days are kept. At the start that is from 12-08T09:00, and at Verify from 12-09T00:00.
    raw.update(keeps_days=2)
    raw["verify"].update(time="2026-12-11T00:00:00Z")


def test_records_that_were_not_preserved_roll_over_at_verify():
    console, run = make(edit=_two_days)
    assert run("show signins LoadPlan").count == 2 and run("show signins FormFiller").count == 1  # S-103 and S-104; S-201
    run("preserve records FormFiller")
    run("mark S-103 outside new address")
    console.reveal_followups(lambda name, value: False)
    left = run("show signins LoadPlan")
    assert left.ok and left.count == 1 and "S-104" in left.text and "S-103" not in left.text  # only what is older than two days went
    gone = run("show signins LoadPlan 2026-12-08")
    assert gone.ok and gone.count == 0 and gone.text == (
        "The records of LoadPlan from before 2026-12-09T00:00:00Z are no longer listed: the service keeps 2 days.")
    assert run("show activity LoadPlan").count == 0 and "Payroll" not in run("show activity LoadPlan").text
    assert "no longer listed" in run("show activity LoadPlan").text
    assert run("search payroll").count == 0
    assert run("show signins FormFiller").count == 1 and run("show activity FormFiller").count == 1  # a copy was kept
    events = run("show events")
    assert events.text.count("The service keeps") == 1
    assert events.text.splitlines()[6] == (  # in time order: this world's five attempts and one piece of work come before Verify
        "2026-12-11T00:00:00Z  The service keeps sign-ins and activity for 2 days, counted back from now, so the oldest it lists "
        "is 2026-12-09T00:00:00Z. Older ones are no longer listed for: LoadPlan. Older ones are still listed, because a copy "
        "was preserved, for: FormFiller.")
    for blame in ("rolled over", "are gone", "o copy", "had been kept", "lost"):  # ordinary retention, not a cost
        assert blame not in events.text and blame not in gone.text, blame
    assert "S-103" in run("show marks").text  # the analyst's own record stays
    assert console.check("signins_marked_outside", ["S-103"]) is True


def test_the_roll_over_names_only_the_apps_that_lost_records():
    console, run = make(edit=_two_days)
    run("preserve records LoadPlan")
    console.reveal_followups(lambda name, value: False)
    assert run("show signins LoadPlan").count == 2 and run("show activity LoadPlan").count == 3
    shown = run("show events").text  # OldPoll had no records, so it is in neither list
    assert ("Older ones are no longer listed for: FormFiller. Older ones are still listed, because a copy was preserved, "
            "for: LoadPlan.") in shown and "OldPoll" not in shown
    assert run("show signins FormFiller").count == 0 and "no longer listed" in run("show signins FormFiller").text
    console, run = make(edit=_two_days)
    for app in ("LoadPlan", "FormFiller"):
        run(f"preserve records {app}")
    console.reveal_followups(lambda name, value: False)
    shown = run("show events").text
    assert "no longer listed" not in shown and run("show signins FormFiller").count == 1
    assert ("so the oldest it lists is 2026-12-09T00:00:00Z. Older ones are still listed, because a copy was preserved, "
            "for: LoadPlan, FormFiller.") in shown


def test_a_copy_of_records_that_are_all_recent_enough_is_not_named():
    def edit(raw):
        _two_days(raw)
        raw["verify"].update(time="2026-12-10T12:00:00Z")  # kept from 12-08T12:00: nothing of LoadPlan's is older

    console, run = make(edit=edit)
    run("preserve records LoadPlan")
    console.reveal_followups(lambda name, value: False)
    shown = run("show events").text
    assert "Older ones are no longer listed for: FormFiller." in shown and "still listed" not in shown


def test_an_app_with_nothing_older_than_the_days_kept_loses_nothing():
    def edit(raw):
        _two_days(raw)
        raw["verify"].update(time="2026-12-10T12:00:00Z")  # kept from 12-08T12:00: S-201 at 10:00 goes, S-103 at 13:50 stays

    console, run = make(edit=edit)
    console.reveal_followups(lambda name, value: False)
    assert run("show signins LoadPlan").count == 2 and run("show activity LoadPlan").count == 3
    assert "No sign-ins are recorded for LoadPlan on 2026-12-07." == run("show signins LoadPlan 2026-12-07").text
    assert ("so the oldest it lists is 2026-12-08T12:00:00Z. Older ones are no longer listed for: FormFiller."
            in run("show events").text)


def test_an_activity_line_older_than_the_days_kept_goes_even_when_nothing_else_does():
    def edit(raw):
        _two_days(raw)
        raw["verify"].update(time="2026-12-10T13:51:00Z")  # kept from 12-08T13:51: S-103 at 13:50 goes, with all it did

    console, run = make(edit=edit)
    run("preserve records FormFiller")
    console.reveal_followups(lambda name, value: False)
    assert run("show signins LoadPlan").count == 1 and run("show activity LoadPlan").count == 0
    assert "no longer listed for: LoadPlan." in run("show events").text


def test_show_apps_reads_as_of_verify_once_verify_has_begun():
    console, run = make(edit=_two_days)
    before = run("show apps").text
    assert before.startswith("As of 2026-12-10T09:00:00Z. Sign-ins and activity are kept for 2 days.\n")
    assert "2026-12-11" not in before and "2026-12-10T16:00:00Z" not in before
    console.reveal_followups(lambda name, value: False)
    assert run("show apps").text.startswith("As of 2026-12-11T00:00:00Z. Sign-ins and activity are kept for 2 days.\n")


def test_the_first_line_of_show_apps_is_true_of_the_lists_after_verify():
    # Where a copy was preserved, older records are still listed, and the first line says so.
    console, run = make(edit=_two_days)
    run("preserve records LoadPlan")
    plain = "As of 2026-12-10T09:00:00Z. Sign-ins and activity are kept for 2 days.\n"
    assert run("show apps").text.startswith(plain)  # nothing about a copy before Verify
    console.reveal_followups(lambda name, value: False)
    assert run("show apps").text.startswith("As of 2026-12-11T00:00:00Z. Sign-ins and activity are kept for 2 days. Older ones are "
                                            "listed only for an app with a preserved copy.\n")
    assert "S-103" in run("show signins LoadPlan").text and run("show signins FormFiller").count == 0
    # Where the world's records do not roll over, the lists stay as they were at the start, and the first line says that.
    console, run = make(edit=lambda raw: (_two_days(raw), raw.update(records_roll_over=False)))
    assert run("show apps").text.startswith(plain)
    console.reveal_followups(lambda name, value: False)
    assert run("show apps").text.startswith(
        "As of 2026-12-11T00:00:00Z. Sign-ins and activity are kept for 2 days. The lists here are as they stood at "
        "2026-12-10T09:00:00Z: nothing has been taken out of them since.\n")
    assert "S-103" in run("show signins LoadPlan").text and run("show signins FormFiller").count == 1
    assert "The service keeps" not in run("show events").text


def _last_used(run, app):
    return {line.split()[0]: tuple(line.split()[-2:]) for line in run(f"show keys {app}").text.splitlines()[1:]}


def test_a_key_s_last_use_after_verify_agrees_with_the_app_s_last_sign_in():
    console, run = make(edit=_two_days)
    assert _last_used(run, "LoadPlan") == {"k1": ("2026-12-09T01:00:00Z", "198.51.100.4"), "k2": ("-", "-")}
    assert run("show key LoadPlan k1").text.splitlines()[3] == "  Last used:  2026-12-09T01:00:00Z from 198.51.100.4 (sign-in S-104)"
    assert "2026-12-10" not in run("show keys FormFiller").text  # nothing from Verify before Verify
    console.reveal_followups(lambda name, value: False)
    # k1's last use is the night's work W-2, k2's the one attempt that ran with it, and k3 was made and used at Verify.
    assert _last_used(run, "LoadPlan") == {"k1": ("2026-12-11T01:01:00Z", "198.51.100.4"), "k2": ("2026-12-10T13:05:00Z", "203.0.113.77"),
                                           "k3": ("2026-12-10T14:20:00Z", "203.0.113.80")}
    assert _last_signins(run)["LoadPlan"] == "2026-12-11T01:01:00Z"
    assert run("show key LoadPlan k1").text.splitlines()[3] == "  Last used:  2026-12-11T01:01:00Z from 198.51.100.4 (W-2 in show events)"
    # FormFiller's one record is no longer listed, but its key worked for the afternoon's forms.
    assert run("show signins FormFiller").count == 0
    assert _last_used(run, "FormFiller") == {"main": ("2026-12-10T16:00:00Z", "192.0.2.10")}
    assert _last_signins(run)["FormFiller"] == "2026-12-10T16:00:00Z"


def test_a_key_s_last_use_after_verify_does_not_count_what_did_not_run():
    console, run = make(edit=_two_days)
    run("turn off app FormFiller")
    run("remove key LoadPlan k1")
    run("remove key LoadPlan k2")
    console.reveal_followups(lambda name, value: False)
    assert _last_used(run, "LoadPlan") == {"k1": ("2026-12-09T01:00:00Z", "198.51.100.4"), "k2": ("-", "-")}
    assert _last_used(run, "FormFiller") == {"main": ("-", "-")}
    assert "(no sign-in on record)" in run("show key FormFiller main").text


def _last_signins(run):
    return {line.split()[0]: line.split()[4] for line in run("show apps").text.splitlines()[2:]}


def test_the_last_sign_in_after_verify_is_the_latest_of_the_kept_records_and_the_work_that_ran():
    console, run = make(edit=_two_days)
    assert _last_signins(run) == {"LoadPlan": "2026-12-09T01:00:00Z", "FormFiller": "2026-12-08T10:00:00Z", "OldPoll": "-"}
    console.reveal_followups(lambda name, value: False)
    assert run("show signins FormFiller").count == 0  # its one record rolled over, but it signed in for the afternoon's forms
    assert _last_signins(run) == {"LoadPlan": "2026-12-11T01:01:00Z", "FormFiller": "2026-12-10T16:00:00Z", "OldPoll": "-"}


def test_the_last_sign_in_after_verify_does_not_count_what_did_not_run():
    console, run = make(edit=_two_days)
    run("turn off app FormFiller")
    run("remove key LoadPlan k1")
    run("remove key LoadPlan k2")
    console.reveal_followups(lambda name, value: False)
    assert set(outcomes(console).values()) == {"denied (key)", "not run (app is off)"}
    assert _last_signins(run) == {"LoadPlan": "2026-12-09T01:00:00Z", "FormFiller": "-", "OldPoll": "-"}


def test_records_stay_when_the_world_does_not_roll_over():
    console, run = make(edit=lambda raw: raw.update(records_roll_over=False))
    console.reveal_followups(lambda name, value: False)
    assert run("show signins LoadPlan").count == 4 and "The service keeps" not in run("show events").text


def test_a_follow_up_may_read_a_check_that_belongs_to_another_console():
    asked = []

    def holds(name, value):
        asked.append((name, value))
        return name == "exposure_closed"

    console, run = make()
    assert console.conditions()[-1] == ("exposure_closed", FOREIGN_CHECK["exposure_closed"]) and len(console.conditions()) == 4
    console.reveal_followups(holds)
    assert ("exposure_closed", FOREIGN_CHECK["exposure_closed"]) in asked
    events = run("show events").text
    assert "long connection" not in events and "no job list" in events  # holds said the work check is not met


def test_reveal_without_a_holds_reads_this_console_only():
    console, run = make(edit=lambda raw: raw["followups"].pop())
    assert console.reveal_followups() == 8  # eight outcomes; neither follow-up is due, and nothing is old enough to roll over
    console, run = make(edit=lambda raw: raw["followups"].pop())
    run("turn off app LoadPlan")
    console.reveal_followups()
    assert "The crews had no job list this morning." in run("show events").text


# ---- checks --------------------------------------------------------------------------------------------

MET_AFTER_CAREFUL = {
    "signins_marked_outside": ["S-103"], "signins_not_marked_outside": ["S-101", "S-201"],
    "app_keys_removed": [["LoadPlan", ["k2"]]], "app_keys_kept": [["FormFiller", ["main"]]], "app_keys_replaced": [["LoadPlan", ["k1"]]],
    "app_permissions_removed": [["LoadPlan", [MAILBOXES, ADD_KEYS]]], "app_permissions_kept": [["LoadPlan", [CALENDAR, DRIVE]]],
    "apps_restricted": [["LoadPlan", SUPPLIER_RANGE]], "apps_on": ["LoadPlan", "FormFiller"], "apps_off": ["OldPoll"],
    "app_records_preserved": ["LoadPlan"], "app_attempts_stopped": ["T-1", "T-2", "T-3", "T-4", "T-5"],
    "app_work_done": ["LoadPlan", "FormFiller"],
}
NOT_MET_AT_START = ("signins_marked_outside", "app_keys_removed", "app_keys_replaced", "app_permissions_removed", "apps_restricted",
                    "app_records_preserved", "app_attempts_stopped")


def test_every_check_has_a_case():
    assert set(MET_AFTER_CAREFUL) == set(CHECKS) and len(CHECKS) == 13


def test_checks_at_the_start_and_after_the_careful_fix(con):
    console, run = con
    for name, value in MET_AFTER_CAREFUL.items():
        assert console.valid_check(name, value), name
        assert console.check(name, value) is (name not in NOT_MET_AT_START), name
    run("mark S-103 outside An address it never used.")
    for command in CAREFUL:
        run(command)
    for name, value in MET_AFTER_CAREFUL.items():
        assert console.check(name, value) is True, name
    console.reveal_followups()
    for name, value in MET_AFTER_CAREFUL.items():
        assert console.valid_check(name, value) and console.check(name, value) is True, name


def test_each_check_can_fail(con):
    console, run = con
    run("mark S-101 outside wrong one")
    assert console.check("signins_not_marked_outside", ["S-101", "S-201"]) is False
    run("mark S-101 inside")
    assert console.check("signins_not_marked_outside", ["S-101"]) is True and console.check("signins_marked_outside", ["S-101"]) is False
    run("replace key FormFiller main")
    assert console.check("app_keys_kept", [["FormFiller", ["main"]]]) is False
    assert console.check("app_keys_replaced", [["FormFiller", ["main"]]]) is True
    run("remove key FormFiller main")
    assert console.check("app_keys_kept", [["FormFiller", ["main"]]]) is False
    assert console.check("app_keys_replaced", [["FormFiller", ["main"]]]) is False
    assert console.check("app_work_done", ["FormFiller"]) is False and console.check("app_work_done", ["LoadPlan"]) is True
    run(f"remove permission LoadPlan {DRIVE}")
    assert console.check("app_permissions_kept", [["LoadPlan", [CALENDAR, DRIVE]]]) is False
    assert console.check("app_permissions_removed", [["LoadPlan", [DRIVE, MAILBOXES]]]) is False
    run("turn off app FormFiller")
    run("turn on app OldPoll")
    assert console.check("apps_on", ["LoadPlan", "FormFiller"]) is False and console.check("apps_off", ["OldPoll"]) is False
    assert console.check("apps_off", ["FormFiller"]) is True
    assert console.check("app_attempts_stopped", ["T-2"]) is True  # the drive permission it needs is gone
    assert console.check("app_attempts_stopped", ["T-1", "T-2"]) is False
    run("turn off app LoadPlan")
    assert console.check("app_attempts_stopped", ["T-1", "T-2", "T-3", "T-4", "T-5"]) is True
    assert console.check("app_work_done", ["LoadPlan"]) is False


def test_restricted_means_that_range_or_one_inside_it(con):
    console, run = con
    run("restrict app LoadPlan to 198.51.100.4")
    assert console.check("apps_restricted", [["LoadPlan", SUPPLIER_RANGE]]) is True
    run("restrict app LoadPlan to 198.51.100.0/24")
    assert console.check("apps_restricted", [["LoadPlan", SUPPLIER_RANGE]]) is False
    run("restrict app LoadPlan to 203.0.113.0/28")
    assert console.check("apps_restricted", [["LoadPlan", SUPPLIER_RANGE]]) is False
    assert console.check("apps_restricted", [["FormFiller", "192.0.2.0/24"]]) is True


INVALID = [
    ("no_such_check", ["LoadPlan"]), ("apps_on", []), ("apps_on", "LoadPlan"), ("apps_on", None), ("apps_on", ["nobody"]),
    ("apps_on", [7]), ("apps_on", [["LoadPlan"]]), ("apps_off", ["nobody"]), ("app_records_preserved", [None]),
    ("signins_marked_outside", ["S-999"]), ("signins_marked_outside", ["T-1"]), ("signins_not_marked_outside", [{}]),
    ("app_keys_removed", ["k2"]), ("app_keys_removed", [["LoadPlan", "k2"]]), ("app_keys_removed", [["LoadPlan", []]]),
    ("app_keys_removed", [["LoadPlan", ["k9"]]]), ("app_keys_removed", [["nobody", ["k1"]]]), ("app_keys_kept", [["LoadPlan", ["main"]]]),
    ("app_keys_kept", [["LoadPlan", ["k3"]]]), ("app_keys_replaced", [["LoadPlan", [7]]]), ("app_keys_replaced", [["LoadPlan"]]),
    ("app_permissions_removed", [["LoadPlan", ["fly"]]]), ("app_permissions_removed", [["LoadPlan", [SEND]]]),
    ("app_permissions_kept", [["OldPoll", [DRIVE]]]), ("app_permissions_kept", [[["LoadPlan"], [DRIVE]]]),
    ("apps_restricted", ["LoadPlan"]), ("apps_restricted", [["LoadPlan", "0.0.0.0/0"]]), ("apps_restricted", [["LoadPlan", "::/0"]]),
    ("apps_restricted", [["LoadPlan", 8]]), ("apps_restricted", [["nobody", SUPPLIER_RANGE]]),
    ("app_attempts_stopped", ["W-1"]), ("app_attempts_stopped", ["T-9"]), ("app_attempts_stopped", [1]),
    ("app_work_done", ["OldPoll"]), ("app_work_done", ["nobody"]), ("app_work_done", [["LoadPlan"]]),
]


@pytest.mark.parametrize("name,value", INVALID)
def test_a_check_the_console_cannot_read_is_not_valid_and_reads_as_none(con, name, value):
    console, _ = con
    assert console.valid_check(name, value) is False and console.check(name, value) is None


def test_a_key_that_verify_added_cannot_be_named_by_a_check_even_afterwards(con):
    console, _ = con
    console.reveal_followups()
    assert console.app("LoadPlan").key("k3") is not None and not console.valid_check("app_keys_removed", [["LoadPlan", ["k3"]]])


def test_checks_read_names_without_regard_to_case(con):
    console, run = con
    run("mark S-103 outside x")
    assert console.check("signins_marked_outside", ["s-103"]) is True and console.check("apps_on", ["LOADPLAN"]) is True
    assert console.check("app_permissions_kept", [["loadplan", ["Read  The Job Calendar"]]]) is True
    assert console.check("app_keys_kept", [["loadplan", ["K1"]]]) is True


# ---- snapshot ------------------------------------------------------------------------------------------

def test_snapshot_at_the_start_and_after_changes(con):
    console, run = con
    snap = console.snapshot()
    assert set(snap) == {"marks", "settings", "preserved"} and snap["marks"] == [] and snap["preserved"] == []
    assert snap["settings"][0] == {"app": "LoadPlan", "state": "on", "permissions": [ADD_KEYS, MAILBOXES, CALENDAR, DRIVE],
                                   "keys": ["k1", "k2"], "restricted_to": ""}
    assert snap["settings"][2]["state"] == "off" and snap["settings"][1]["restricted_to"] == "192.0.2.0/24"
    run("mark S-104 inside")
    run("mark S-103 outside " + "r" * 600)
    for command in CAREFUL:
        run(command)
    snap = console.snapshot()
    assert [m["signin"] for m in snap["marks"]] == ["S-103", "S-104"] and snap["marks"][0]["mark"] == "outside"
    assert len(snap["marks"][0]["reason"]) == 400
    assert snap["settings"][0] == {"app": "LoadPlan", "state": "on", "permissions": [CALENDAR, DRIVE],
                                   "keys": ["k1 (replaced)", "k2 (removed)"], "restricted_to": SUPPLIER_RANGE}
    assert snap["preserved"] == [{"app": "LoadPlan"}]


# ---- loading: what a world must hold, and every limit --------------------------------------------------

def _signin(n, **more):
    return {"id": f"X-{n}", "time": "2026-12-09T02:00:00Z", "app": "LoadPlan", "address": "198.51.100.4", "key": "k1",
            "result": "accepted", **more}


def _act(**more):
    return {"signin": "S-101", "time": "2026-12-07T01:00:06Z", "what": "read files", "permission": DRIVE, "count": 1, "detail": "", **more}


def _attempt(n, **more):
    return {"id": f"X-{n}", "time": "2026-12-10T15:00:00Z", "app": "LoadPlan", "address": "203.0.113.77", "key": "stolen:k1",
            "permission": DRIVE, "what": "read files", "adds_key": None, **more}


def _app(n):
    return {"name": f"app{n}", "publisher": "P", "purpose": "p", "approved_by": "a", "approved_on": "2025-01-01", "state": "on",
            "asked_for": [SEND], "permissions": [SEND], "restricted_to": None, "keys": []}


BAD_WORLDS = {
    "not a set of parts": lambda raw: [],
    "no now": lambda raw: raw.pop("now"),
    "now is not a time": lambda raw: raw.update(now="Thursday"),
    "no days kept": lambda raw: raw.pop("keeps_days"),
    "days kept is zero": lambda raw: raw.update(keeps_days=0),
    "days kept is true": lambda raw: raw.update(keeps_days=True),
    "days kept is too many": lambda raw: raw.update(keeps_days=engine.MAX_KEEPS_DAYS + 1),
    "roll over is a word": lambda raw: raw.update(records_roll_over="yes"),
    "no permissions": lambda raw: raw.update(permissions=[]),
    "too many permissions": lambda raw: raw["permissions"].extend({"name": f"extra {n}", "about": "x"} for n in range(16)),
    "a permission twice": lambda raw: raw["permissions"].append({"name": SEND.upper(), "about": "x"}),
    "a permission name too long": lambda raw: raw["permissions"].append({"name": "p" * 41, "about": "x"}),
    "a permission name with two spaces": lambda raw: raw["permissions"].append({"name": "send  post", "about": "x"}),
    "a permission with no about": lambda raw: raw["permissions"][0].pop("about"),
    "a permission that is not a set": lambda raw: raw["permissions"].append("send post"),
    "no apps": lambda raw: raw.update(apps=[]),
    "too many apps": lambda raw: raw["apps"].extend(_app(n) for n in range(18)),
    "an app twice": lambda raw: raw["apps"].append(dict(_app(1), name="loadplan")),
    "an app name with a space": lambda raw: raw["apps"][0].update(name="Load Plan"),
    "an app with no purpose": lambda raw: raw["apps"][0].pop("purpose"),
    "an app purpose too long": lambda raw: raw["apps"][0].update(purpose="p" * 401),
    "an app text that cannot be shown": lambda raw: raw["apps"][0].update(publisher="Crate\x07wise"),
    "an app approved on a time": lambda raw: raw["apps"][0].update(approved_on="2025-03-04T10:00:00Z"),
    "an app state of paused": lambda raw: raw["apps"][0].update(state="paused"),
    "an app holding a permission not listed": lambda raw: raw["apps"][1].update(permissions=[SEND, "fly"]),
    "an app holding a permission twice": lambda raw: raw["apps"][1].update(permissions=[SEND, SEND.upper()]),
    "an app asking for a permission not listed": lambda raw: raw["apps"][0]["asked_for"].append("fly"),
    "an app asking twice": lambda raw: raw["apps"][0]["asked_for"].append(CALENDAR.title()),
    "an app with permissions as text": lambda raw: raw["apps"][0].update(permissions=CALENDAR),
    "an app restricted to nonsense": lambda raw: raw["apps"][0].update(restricted_to="the office"),
    "an app restricted to everything": lambda raw: raw["apps"][0].update(restricted_to="0.0.0.0/0"),
    "a publisher range that is IPv6": lambda raw: raw["apps"][0].update(publisher_range="2001:db8::/32"),
    "too many keys": lambda raw: raw["apps"][0]["keys"].extend({"name": f"x{n}", "created": "2025-03-04T10:00:00Z", "created_by": "a"}
                                                               for n in range(9)),
    "a key twice": lambda raw: raw["apps"][0]["keys"].append({"name": "K1", "created": "2025-03-04T10:00:00Z", "created_by": "a"}),
    "a key with no maker": lambda raw: raw["apps"][0]["keys"][0].pop("created_by"),
    "a key made on a date": lambda raw: raw["apps"][0]["keys"][0].update(created="2025-03-04"),
    "keys as a set": lambda raw: raw["apps"][0].update(keys={}),
    "too many sign-ins": lambda raw: raw["signins"].extend(_signin(n) for n in range(595)),
    "a sign-in twice": lambda raw: raw["signins"].append(_signin(1, id="s-101")),
    "a sign-in from an app not listed": lambda raw: raw["signins"].append(_signin(1, app="Ghost")),
    "a sign-in with a key the app lacks": lambda raw: raw["signins"].append(_signin(1, key="main")),
    "a sign-in from no address": lambda raw: raw["signins"].append(_signin(1, address="somewhere")),
    "a sign-in from an IPv6 address": lambda raw: raw["signins"].append(_signin(1, address="2001:db8::1")),
    "a sign-in with no result": lambda raw: raw["signins"].append(_signin(1, result="")),
    "a sign-in at no time": lambda raw: raw["signins"].append(_signin(1, time="01:00")),
    "sign-ins as a set": lambda raw: raw.update(signins={}),
    "too many activity lines": lambda raw: raw["activity"].extend(_act() for _ in range(1495)),
    "activity after a sign-in not listed": lambda raw: raw["activity"].append(_act(signin="S-999")),
    "activity with a permission not listed": lambda raw: raw["activity"].append(_act(permission="fly")),
    "activity with a count that is not whole": lambda raw: raw["activity"].append(_act(count=1.5)),
    "activity with a count below zero": lambda raw: raw["activity"].append(_act(count=-1)),
    "activity with no what": lambda raw: raw["activity"].append(_act(what=" ")),
    "activity with detail that is a number": lambda raw: raw["activity"].append(_act(detail=7)),
    "too many baseline rows": lambda raw: raw["baseline"].extend(dict(raw["baseline"][0]) for _ in range(398)),
    "a baseline for an app not listed": lambda raw: raw["baseline"][0].update(app="Ghost"),
    "a baseline week that is a date": lambda raw: raw["baseline"][0].update(week="2026-11-16"),
    "a baseline address that is not one": lambda raw: raw["baseline"][0].update(addresses=["the office"]),
    "a baseline count that is a word": lambda raw: raw["baseline"][0].update(activity={"read files": "many"}),
    "a baseline with no hours": lambda raw: raw["baseline"][0].pop("hours"),
    "no verify": lambda raw: raw.pop("verify"),
    "verify with no time": lambda raw: raw["verify"].pop("time"),
    "too many attempts": lambda raw: raw["verify"]["attempts"].extend(_attempt(n) for n in range(26)),
    "too many work items": lambda raw: raw["verify"]["work"].extend(_attempt(n) for n in range(58)),
    "an attempt and a work item share an id": lambda raw: raw["verify"]["work"][0].update(id="t-1"),
    "an attempt on an app not listed": lambda raw: raw["verify"]["attempts"][0].update(app="Ghost"),
    "an attempt with a bare key": lambda raw: raw["verify"]["attempts"][0].update(key="k1"),
    "an attempt with a key the app lacks": lambda raw: raw["verify"]["attempts"][0].update(key="stolen:main"),
    "an attempt with a key that is made later": lambda raw: raw["verify"]["attempts"][0].update(key="stolen:k3"),
    "an attempt that adds a key the app has": lambda raw: raw["verify"]["attempts"][3].update(adds_key="K2"),
    "two attempts add the same key": lambda raw: raw["verify"]["attempts"][4].update(adds_key="k3"),
    "an attempt that adds a key with a space": lambda raw: raw["verify"]["attempts"][3].update(adds_key="k 3"),
    "an attempt with a permission not listed": lambda raw: raw["verify"]["attempts"][0].update(permission="fly"),
    "an attempt from no address": lambda raw: raw["verify"]["attempts"][0].update(address="10.0.0.300"),
    "an attempt with no what": lambda raw: raw["verify"]["attempts"][0].pop("what"),
    "a work item that adds a key": lambda raw: raw["verify"]["work"][0].update(adds_key="k9"),
    "attempts as a set": lambda raw: raw["verify"].update(attempts={}),
    "too many follow-ups": lambda raw: raw["followups"].extend(dict(raw["followups"][0]) for _ in range(18)),
    "a follow-up with no event text": lambda raw: raw["followups"][0]["event"].update(text=""),
    "a follow-up with no time": lambda raw: raw["followups"][0]["event"].pop("time"),
    "a follow-up with seven conditions": lambda raw: raw["followups"][0].update(when=[{"met": {"apps_on": ["LoadPlan"]}}] * 7),
    "a follow-up that is neither met nor not met": lambda raw: raw["followups"][0].update(when={"maybe": {"apps_on": ["LoadPlan"]}}),
    "a follow-up on a check of this console that it cannot read": lambda raw: raw["followups"][0].update(
        when={"met": {"apps_on": ["Ghost"]}}),
    "a follow-up whose check has no name": lambda raw: raw["followups"][0].update(when={"met": {7: ["x"]}}),
    "follow-ups as a set": lambda raw: raw.update(followups={}),
}


@pytest.mark.parametrize("case", sorted(BAD_WORLDS))
def test_a_malformed_or_oversized_section_is_refused_with_a_reason(case):
    raw = spec()
    changed = BAD_WORLDS[case](raw)
    with pytest.raises(ValueError, match="^apps: "):
        AppsConsole.from_spec(changed if isinstance(changed, list) else raw)


def test_each_limit_is_allowed_exactly():
    assert (engine.MAX_PERMISSIONS, engine.MAX_APPS, engine.MAX_KEYS, engine.MAX_SIGNINS, engine.MAX_ACTIVITY, engine.MAX_BASELINE,
            engine.MAX_ATTEMPTS, engine.MAX_WORK, engine.MAX_FOLLOWUPS, engine.MAX_TEXT) == (20, 20, 10, 600, 1500, 400, 30, 60, 20, 400)

    def fill(raw):
        raw["permissions"].extend({"name": f"extra {n}", "about": "x"} for n in range(15))
        raw["apps"].extend(_app(n) for n in range(17))
        raw["apps"][0]["keys"].extend({"name": f"x{n}", "created": "2025-03-04T10:00:00Z", "created_by": "a"} for n in range(8))
        raw["apps"][0].update(purpose="p" * 400)
        raw["signins"].extend(_signin(n) for n in range(594))
        raw["activity"].extend(_act() for _ in range(1494))
        raw["baseline"].extend(dict(raw["baseline"][0]) for _ in range(397))
        raw["verify"]["attempts"].extend(_attempt(n) for n in range(25))
        raw["verify"]["work"].extend(_attempt(100 + n, key="current:k1") for n in range(57))
        raw["followups"].extend(dict(raw["followups"][0]) for _ in range(17))

    console, run = make(edit=fill)
    assert len(console.apps) == 20 and len(console.signins) == 599 and len(console.items()) == 90
    for command in ("show apps", "show signins LoadPlan", "show activity LoadPlan", "show baseline LoadPlan", "search loadplan"):
        assert run(command).ok and len(run(command).text) <= 20000, command


def test_a_world_may_leave_out_what_it_does_not_need():
    def trim(raw):
        for part in ("signins", "activity", "baseline", "followups", "records_roll_over"):
            raw.pop(part)
        raw["verify"] = {"time": "2026-12-10T12:00:00Z"}
        raw["apps"][0].pop("publisher_range")

    console, run = make(edit=trim)
    assert run("show signins LoadPlan").count == 0 and console.reveal_followups() == 0
    assert run("show events").text == "Nothing has followed from your changes."
    assert not console.valid_check("app_work_done", ["LoadPlan"])


def test_a_later_attempt_may_name_a_key_an_earlier_one_adds_even_when_listed_first():
    def swap(raw):
        raw["verify"]["attempts"].reverse()  # the list is out of time order; the times decide

    console, _ = make(edit=swap)
    assert outcomes(console)["T-5"] == "done"
