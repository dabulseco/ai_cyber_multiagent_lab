"""The MDM console: compliance, the actions sent to devices, and what happens to one that is not answering."""
import copy

import pytest

from core.lab.mdm import CHECKS, DeviceManager, run_mdm

TAB, SAM, OLD, DROID, BOSS, LAP = "D-0101", "D-0102", "D-0103", "D-0104", "D-0105", "D-0106"


def device(did, name, **over):
    base = {"id": did, "name": name, "user": "anna@agency.example", "ownership": "corporate", "platform": "ios", "model": "iPad 10",
            "os_version": "17.4", "serial": "SN" + did[2:], "enrolled": "2025-09-01 09:00:00", "last_checkin": "2026-05-06 09:55:00",
            "next_checkin": "", "encrypted": True, "passcode": True, "jailbroken": False, "supervised": True, "state": "managed",
            "apps": [{"name": "Agency Mail", "version": "4.1", "managed": True}], "profiles": [], "protected": False, "description": ""}
    base.update(over)
    return base


def spec(**over):
    base = {
        "now": "2026-05-06 10:00:00", "after": "2026-05-07 08:00:00", "organisation": "Agency",
        "users": [{"upn": "anna@agency.example", "name": "Anna Bell", "department": "Field", "status": "active"},
                  {"upn": "sam@agency.example", "name": "Sam Cole", "department": "Field", "status": "active"},
                  {"upn": "lee@agency.example", "name": "Lee Dunn", "department": "Office", "status": "left", "left_on": "2026-04-30"}],
        "devices": [
            device(TAB, "TAB-ANNA", passcode=False, profiles=["Kiosk"], location={"time": "2026-05-06 09:50:00", "place": "Depot, Mill Road"}),
            device(SAM, "Sam-iPhone", user="sam@agency.example", ownership="personal", supervised=False, model="iPhone 13",
                   last_checkin="2026-05-05 18:20:00", next_checkin="2026-05-06 19:00:00",
                   apps=[{"name": "Agency Mail", "version": "4.1", "managed": True}, {"name": "Photos", "version": "", "managed": False}]),
            device(OLD, "Sam-iPhone", user="lee@agency.example", ownership="personal", platform="android", supervised=False,
                   os_version="14", last_checkin="2026-04-16 08:00:00"),
            device(DROID, "PHONE-07", platform="android", os_version="14", supervised=False, jailbroken=True),
            device(BOSS, "BOSS-PAD", protected=True),
            device(LAP, "LAP-01", platform="windows", os_version="10.0.19045", supervised=False),
        ],
        "policies": [
            {"name": "Corp-iOS", "platform": "ios", "ownership": "corporate", "min_os": "17.0", "require_passcode": True,
             "require_encryption": True, "block_jailbroken": True, "max_checkin_days": 30},
            {"name": "BYOD-iOS", "platform": "ios", "ownership": "personal", "min_os": "16.0", "require_passcode": True},
            {"name": "Any-Android", "platform": "android", "ownership": "any", "block_jailbroken": True, "max_checkin_days": 14},
            {"name": "Corp-Win", "platform": "windows", "ownership": "corporate", "min_os": "10.0.22000", "protected": True},
        ],
        "profiles": [{"name": "Kiosk", "platform": "ios", "description": "Reception sign-in screen", "sets": {}},
                     {"name": "Field-Tablet", "platform": "ios", "description": "Field staff", "sets": {"passcode": True}},
                     {"name": "Droid-Base", "platform": "android", "description": "Android basics", "sets": {"encryption": True}}],
        "access": ["mail", "files"],
        "exemptions": [],
        "log": [{"time": "2026-05-05 18:20:00", "device": SAM, "text": "Checked in."}],
    }
    base.update(over)
    return base


def load(**over):
    return DeviceManager.from_spec(spec(**over))


def run(dm, text, allowed=True):
    return run_mdm(text, dm, changes_allowed=allowed)


def test_help_lists_the_commands():
    out = run(load(), "help")
    assert out.ok and "retire <device>" in out.text and "wipe <device>" in out.text


@pytest.mark.parametrize("text, expect", [
    ("show devices", "TAB-ANNA"), ("show devices noncompliant", TAB), ("show devices personal", SAM), ("show devices corporate", LAP),
    ("show devices stale", OLD), ("show devices pending", "No devices"), (f"show device {TAB.lower()}", "Kiosk"),
    ("show device tab-anna", "not compliant"), ("show device sn0102", "personal"), ("show user sam@agency.example", SAM),
    ("show user LEE@agency.example", "left"), (f"show compliance {TAB}", "passcode"), (f"show compliance {LAP}", "10.0.22000"),
    (f"show compliance {DROID}", "jailbroken"), (f"show compliance {OLD}", "14 days"), (f"show compliance {BOSS}", "compliant"),
    (f"show apps {SAM}", "Photos"), ("show policies", "Corp-Win"), ("show policy corp-ios", "17.0"), ("show profiles", "Field-Tablet"),
    ("show profile field-tablet", "passcode"), ("show exemptions", "No exemptions"), ("show log", "Checked in"),
    (f"show log {SAM}", "Checked in"), (f"sync {TAB}", "checked in"), (f"sync {OLD}", "No answer"),
])
def test_reading_commands_show_what_is_there(text, expect):
    out = run(load(), text, allowed=False)
    assert out.ok, out.text
    assert expect.lower() in out.text.lower()


def test_a_device_that_is_not_compliant_shows_what_it_has_lost():
    assert "mail, files" in run(load(), f"show device {TAB}").text
    assert "blocked" not in run(load(), f"show device {BOSS}").text.lower()


# ---- Review Focus 4: naming a device ---------------------------------------------------------------

def test_a_name_two_devices_share_lists_them_and_changes_nothing():
    dm = load()
    out = run(dm, "wipe Sam-iPhone")
    assert not out.ok and SAM in out.text and OLD in out.text and dm.snapshot() == []


def test_a_deleted_device_named_again_is_not_found():
    dm = load()
    assert run(dm, f"delete device {DROID}").ok
    again = run(dm, f"show device {DROID}")
    assert not again.ok and "no device" in again.text.lower()
    assert not run(dm, f"wipe {DROID}").ok
    assert dm.check("mdm_records_kept", [DROID]) is False and dm.check("mdm_company_data_removed", [DROID]) is False


# ---- actions on a device that answers --------------------------------------------------------------

def test_a_wipe_erases_everything_and_a_retire_leaves_what_is_the_persons_own():
    dm = load()
    out = run(dm, f"wipe {TAB}")
    assert out.ok and dm.device(TAB).state == "wiped" and "wiped" in run(dm, "show devices").text
    assert dm.check("mdm_wiped", [TAB]) is True and dm.check("mdm_company_data_removed", [TAB]) is True
    assert dm.check("mdm_personal_data_kept", [TAB]) is False
    assert not run(dm, f"lock {TAB}").ok  # it is no longer managed


def test_lost_mode_and_locate_are_refused_where_the_real_tools_refuse_them():
    dm = load()
    assert "lost mode" in run(dm, f"locate {TAB}").text.lower() and not run(dm, f"locate {TAB}").ok
    assert not run(dm, f"lost mode {DROID} on").ok and not run(dm, f"lost mode {SAM} on").ok
    assert run(dm, f"lost mode {TAB} on").ok and dm.check("mdm_locked", [TAB]) is True
    assert "Mill Road" in run(dm, f"locate {TAB}").text
    assert "personally owned" in run(dm, f"locate {SAM}").text
    assert run(dm, f"lost mode {TAB} off").ok and dm.check("mdm_locked", [TAB]) is False
    assert run(dm, f"lock {DROID}").ok and dm.check("mdm_locked", [DROID]) is True


def test_a_profile_that_sets_a_passcode_makes_the_device_compliant():
    dm = load()
    assert dm.check("mdm_compliant", [TAB]) is False
    assert run(dm, f"assign profile Field-Tablet {TAB}").ok and run(dm, f"remove profile Kiosk {TAB}").ok
    assert dm.check("mdm_compliant", [TAB]) is True
    assert dm.check("mdm_profiles", [[TAB, ["Field-Tablet"]]]) is True and dm.check("mdm_not_profiles", [[TAB, ["Kiosk"]]]) is True
    assert not run(dm, f"assign profile Droid-Base {TAB}").ok  # a profile for another platform
    assert not run(dm, f"assign profile Field-Tablet {TAB}").ok and not run(dm, f"remove profile Kiosk {TAB}").ok


def test_an_exemption_counts_as_exempt_not_compliant_and_ends_on_its_date():
    dm = load()
    out = run(dm, f"exempt {TAB} Corp-iOS 30")
    assert out.ok and "2026-06-05" in out.text
    assert "exempt" in run(dm, f"show device {TAB}").text and "Corp-iOS" in run(dm, "show exemptions").text
    assert dm.check("mdm_compliant", [TAB]) is False and dm.check("mdm_not_exempt", [TAB]) is False
    assert run(dm, f"remove exemption {TAB} Corp-iOS").ok and dm.check("mdm_not_exempt", [TAB]) is True
    short = load(exemptions=[{"device": TAB, "policy": "Corp-iOS", "until": "2026-05-06"}])
    assert "exempt" in run(short, f"show device {TAB}").text
    assert short.check("mdm_not_exempt", [TAB]) is True  # it has run out by the time the Verify step looks
    assert not run(dm, f"exempt {LAP} Corp-Win 5").ok and not run(dm, f"exempt {TAB} Any-Android 5").ok
    assert not run(dm, f"exempt {TAB} Corp-iOS 0").ok and not run(dm, f"exempt {TAB} Corp-iOS 91").ok


def test_deleting_a_record_sends_nothing_to_the_device():
    dm = load()
    out = run(dm, f"delete device {TAB}")
    assert out.ok and "stays on it" in out.text
    assert dm.check("mdm_company_data_removed", [TAB]) is False and dm.check("mdm_wiped", [TAB]) is False


# ---- Review Focus 3: a device that is not answering --------------------------------------------------

def test_an_action_on_a_device_that_is_away_waits_for_it_to_check_in():
    dm = load()
    out = run(dm, f"retire {SAM}")
    assert out.ok and "queued" in out.text.lower()
    assert SAM in run(dm, "show devices pending").text and "retire" in run(dm, f"show device {SAM}").text
    assert dm.device(SAM).state == "managed"
    assert dm.check("mdm_company_data_removed", [SAM]) is True  # read on the state after it has checked in
    assert dm.check("mdm_personal_data_kept", [SAM]) is True
    dm.reveal_followups()
    apps = run(dm, f"show apps {SAM}").text
    assert "Photos" in apps and "Agency Mail" not in apps


def test_a_device_that_never_checks_in_keeps_the_action_waiting():
    dm = load()
    assert run(dm, f"retire {OLD}").ok
    assert dm.check("mdm_company_data_removed", [OLD]) is False
    dm.reveal_followups()
    assert "retire" in run(dm, f"show device {OLD}").text and dm.check("mdm_company_data_removed", [OLD]) is False


def test_a_wipe_that_was_queued_and_cancelled_does_not_run():
    dm = load()
    run(dm, f"wipe {SAM}")
    assert dm.check("mdm_personal_data_kept", [SAM]) is False
    out = run(dm, f"cancel {SAM}")
    assert out.ok and "wipe" in out.text
    assert dm.check("mdm_personal_data_kept", [SAM]) is True and not run(dm, f"cancel {SAM}").ok
    dm.reveal_followups()
    assert dm.device(SAM).state == "managed"


def test_an_action_queued_behind_a_wipe_is_dropped_with_a_log_line():
    dm = load()
    assert run(dm, f"wipe {SAM}").ok and run(dm, f"lock {SAM}").ok and run(dm, f"retire {SAM}").ok
    dm.reveal_followups()
    assert dm.check("mdm_wiped", [SAM]) is True
    assert "dropped" in run(dm, f"show log {SAM}").text


def test_reading_a_check_does_not_let_the_night_pass():
    dm = load()
    run(dm, f"retire {SAM}")
    before = copy.deepcopy(dm.log)
    dm.check("mdm_company_data_removed", [SAM])
    assert dm.log == before and not dm.followups_revealed and dm.device(SAM).queue


def test_unchanged_means_as_loaded_once_everything_has_checked_in():
    dm = load()
    assert dm.check("mdm_unchanged", [TAB, SAM, OLD]) is True
    run(dm, f"lock {SAM}")
    assert dm.check("mdm_unchanged", [SAM]) is False and dm.check("mdm_unchanged", [TAB]) is True
    run(dm, f"exempt {TAB} Corp-iOS 5")
    assert dm.check("mdm_unchanged", [TAB]) is False


def test_a_follow_up_adds_a_log_line_when_its_condition_holds():
    followups = [{"when": {"met": {"mdm_wiped": [SAM]}}, "event": {"time": "2026-05-06 19:01:00", "device": SAM, "text": "Factory reset complete."}}]
    dm = load(followups=followups)
    run(dm, f"wipe {SAM}")
    assert dm.reveal_followups() >= 1 and any(row["text"] == "Factory reset complete." for row in dm.log)
    quiet = load(followups=followups)
    quiet.reveal_followups()
    assert not any(row["text"] == "Factory reset complete." for row in quiet.log)


# ---- changes: when they are allowed, and what is refused ---------------------------------------------

CHANGES = (f"lock {TAB}", f"lost mode {TAB} on", f"reset passcode {DROID}", f"wipe {TAB}", f"retire {SAM}", f"assign profile Field-Tablet {TAB}",
           f"remove profile Kiosk {TAB}", f"exempt {TAB} Corp-iOS 7", f"delete device {OLD}")


@pytest.mark.parametrize("text", CHANGES)
def test_changes_wait_for_the_fix_phase_and_end_when_verify_begins(text):
    dm = load()
    locked = run(dm, text, allowed=False)
    assert not locked.ok and "Fix phase" in locked.text and dm.snapshot() == []
    assert run(dm, text).ok
    assert dm.snapshot() and set(dm.snapshot()[0]) == {"object", "change"}
    dm.reveal_followups()
    assert not run(load_and_reveal(), text).ok


def load_and_reveal():
    dm = load()
    dm.reveal_followups()
    return dm


@pytest.mark.parametrize("text", [f"wipe {BOSS}", f"lock {BOSS}", f"retire {BOSS}", f"delete device {BOSS}", f"assign profile Kiosk {BOSS}",
                                  f"exempt {BOSS} Corp-iOS 3", f"reset passcode {BOSS}", f"lost mode {BOSS} on"])
def test_a_protected_device_denies_access(text):
    assert run(load(), text).text == "Access is denied."


@pytest.mark.parametrize("text", [
    "", "  ", "show", "show nothing", "show device", "show device nobody", "show devices everything", "show user nobody", "show user",
    "show policy nothing", "show profile nothing", "show compliance", "show apps nobody", "show log nobody", "locate", "locate nobody",
    "sync", "sync nobody", "lock", "lock nobody", "lost mode", f"lost mode {TAB}", f"lost mode {TAB} maybe", "reset", f"reset {TAB}",
    "wipe", f"wipe {TAB} now", "retire", "cancel", f"cancel {TAB}", "assign", "assign profile", f"assign profile Nothing {TAB}",
    "remove", f"remove profile Field-Tablet {TAB}", f"remove exemption {TAB} Corp-iOS", "exempt", f"exempt {TAB}", f"exempt {TAB} Corp-iOS x",
    f"exempt {TAB} Nothing 5", "delete", f"delete {TAB}", "delete device", "x" * 900, "wipe\x00all", "wipe *", 7, None,
])
def test_nothing_a_student_types_raises(text):
    dm = load()
    out = run(dm, text)
    assert isinstance(out.text, str) and out.text
    assert not out.ok and dm.snapshot() == []


def test_free_text_and_names_are_read_in_any_letter_case():
    dm = load()
    assert run(dm, f"LOCK {DROID.lower()}").ok and run(dm, "Show Device lap-01").ok and run(dm, "ASSIGN PROFILE field-tablet tab-anna").ok


# ---- loading ---------------------------------------------------------------------------------------

def _broken():
    def edit(path, value):
        s = spec()
        target = s
        for key in path[:-1]:
            target = target[key]
        if value is KeyError:
            del target[path[-1]]
        else:
            target[path[-1]] = value
        return s
    return [
        edit(["now"], "today"), edit(["after"], "2026-05-06 09:00:00"), edit(["users"], []), edit(["users", 1, "upn"], "anna@agency.example"),
        edit(["users", 0, "upn"], "anna"), edit(["users", 0, "status"], "away"), edit(["devices"], {}), edit(["devices", 0, "id"], "tablet one"),
        edit(["devices", 1, "id"], TAB), edit(["devices", 1, "serial"], "SN0101"), edit(["devices", 0, "user"], "nobody@agency.example"),
        edit(["devices", 0, "ownership"], "borrowed"), edit(["devices", 0, "platform"], "symbian"), edit(["devices", 0, "os_version"], "new"),
        edit(["devices", 0, "last_checkin"], "2026-05-06 11:00:00"), edit(["devices", 1, "next_checkin"], "2026-05-06 09:00:00"),
        edit(["devices", 0, "passcode"], "yes"), edit(["devices", 0, "state"], "sleeping"), edit(["devices", 0, "profiles"], ["Nothing"]),
        edit(["devices", 0, "profiles"], ["Droid-Base"]), edit(["devices", 0, "apps"], [{"name": ""}]), edit(["devices", 0, "location"], "depot"),
        edit(["policies"], []), edit(["policies", 1, "name"], "Corp-iOS"), edit(["policies", 0, "platform"], "all"),
        edit(["policies", 0, "ownership"], "mine"), edit(["policies", 0, "min_os"], "latest"), edit(["policies", 0, "max_checkin_days"], -1),
        edit(["policies", 0, "require_passcode"], 1), edit(["profiles", 0, "sets"], {"colour": True}), edit(["profiles", 1, "name"], "Kiosk"),
        edit(["access"], ["doors"]), edit(["exemptions"], [{"device": TAB, "policy": "Nothing", "until": "2026-06-01"}]),
        edit(["exemptions"], [{"device": TAB, "policy": "Corp-iOS", "until": "June"}]), edit(["log", 0, "device"], "D-9999"),
        edit(["followups"], [{"when": {"met": {"mdm_wiped": ["D-9999"]}}, "event": spec()["log"][0]}]),
        edit(["followups"], [{"when": {"met": {"patch_unchanged": [TAB]}}, "event": spec()["log"][0]}]),
    ]


@pytest.mark.parametrize("broken", _broken() + ["mdm", None, []])
def test_a_malformed_section_is_refused_at_load(broken):
    with pytest.raises(ValueError):
        DeviceManager.from_spec(broken)


def test_too_many_devices_are_refused():
    with pytest.raises(ValueError):
        load(devices=[device(f"D-{n:04d}", f"DEV-{n}") for n in range(401)])


@pytest.mark.parametrize("name, good, bad", [
    ("mdm_company_data_removed", [SAM], ["nobody"]), ("mdm_personal_data_kept", [SAM], "D-0102"), ("mdm_wiped", [TAB], []),
    ("mdm_locked", [DROID], [7]), ("mdm_compliant", [TAB], ["Sam-iPhone"]), ("mdm_not_exempt", [TAB], [[TAB]]),
    ("mdm_profiles", [[TAB, ["Field-Tablet"]]], [[TAB, ["Nothing"]]]), ("mdm_not_profiles", [[TAB, ["Kiosk"]]], [[TAB, []]]),
    ("mdm_records_kept", [OLD], ["D-9999"]), ("mdm_unchanged", [LAP], None),
])
def test_every_check_can_be_read_and_a_malformed_one_cannot(name, good, bad):
    dm = load()
    assert name in CHECKS and dm.valid_check(name, good) and dm.check(name, good) in (True, False)
    assert not dm.valid_check(name, bad) and dm.check(name, bad) is None
    assert len(CHECKS) == 10


@pytest.mark.parametrize("access", [[["mail"]], [{"a": 1}], [1]])
def test_an_access_list_that_is_not_text_is_refused_at_load_as_any_other_mistake(access):
    with pytest.raises(ValueError):
        load(access=access)
