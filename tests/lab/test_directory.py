"""The directory console: a restricted set of the Active Directory PowerShell commands."""
import copy
import random

import pytest

from core.lab.directory import CHECKS, Directory, run_directory

SPEC = {
    "domain": "corp.example", "now": "2026-11-16 08:40:00",
    "users": [
        {"sam": "ann.lee", "name": "Ann Lee", "ou": "Staff", "title": "Clerk", "department": "Finance", "manager": "bo.diaz",
         "locked": True, "bad_logons": 5, "last_bad": "2026-11-16 08:31:10", "last_logon": "2026-11-13 16:02:00",
         "password_last_set": "2026-11-13 09:00:00"},
        {"sam": "bo.diaz", "name": "Bo Diaz", "ou": "Staff", "department": "Finance", "title": "Manager"},
        {"sam": "cy.okoro", "name": "Cy Okoro", "ou": "Contractors", "expires": "2026-11-14", "department": "IT"},
        {"sam": "dee.park", "name": "Dee Park", "ou": "Staff/Stores", "enabled": False},
        {"sam": "adm.root", "name": "Root Admin", "ou": "Admins", "protected": True},
    ],
    "computers": [
        {"name": "LT-0147", "ou": "Workstations", "os": "Windows 11", "last_logon": "2026-11-16 08:30:00",
         "description": "Replaced by LT-0212"},
        {"name": "LT-0212", "ou": "Workstations"},
    ],
    "groups": [
        {"name": "Finance-RW", "ou": "Groups", "description": "Finance share", "managed_by": "bo.diaz", "members": ["bo.diaz"]},
        {"name": "All-Staff", "ou": "Groups", "members": ["Finance-RW", "dee.park"]},
        {"name": "Domain Admins", "ou": "Admins", "members": ["adm.root"], "protected": True},
    ],
    "events": [
        {"index": 9001, "time": "2026-11-16 08:31:10", "id": 4740,
         "message": "A user account was locked out. Account Name: ann.lee. Caller Computer Name: LT-0147."},
        {"index": 9000, "time": "2026-11-16 08:00:00", "id": 4624, "message": "An account was successfully logged on. Account Name: bo.diaz."},
    ],
    "followups": [
        {"when": {"not_met": {"dir_disabled": ["LT-0147"]}}, "lock": "ann.lee",
         "event": {"time": "2026-11-16 09:10:00", "id": 4740,
                   "text": "A user account was locked out. Account Name: ann.lee. Caller Computer Name: LT-0147."}},
    ],
}


@pytest.fixture
def d():
    return Directory.from_spec(copy.deepcopy(SPEC))


def run(d, text, allowed=True):
    return run_directory(text, d, allowed)


def fields(text):
    """A list-layout block as {property: value}."""
    return {k.strip(): v.strip() for k, _, v in (line.partition(" : ") for line in text.splitlines()) if _}


# ---- loading -------------------------------------------------------------------------------------

def bad(**change):
    spec = copy.deepcopy(SPEC)
    spec.update(change)
    return spec


@pytest.mark.parametrize("spec", [
    None, [], {}, bad(users=[]), bad(domain="no spaces allowed"), bad(now="yesterday"),
    bad(users=[{"sam": "a b"}]), bad(users=SPEC["users"] + [{"sam": "ANN.LEE", "name": "Other"}]),
    bad(users=[{"sam": "x", "name": "X", "expires": "2026-13-40"}]), bad(users=[{"sam": "x", "name": "X", "expires": "9999-01-01"}]),
    bad(users=[{"sam": "x", "name": "X", "manager": "nobody"}]),
    bad(computers=[{"name": "bo.diaz"}]), bad(computers="LT-1"),
    bad(groups=[{"name": "G", "members": ["nobody"]}]), bad(groups=[{"name": "G", "members": "bo.diaz"}]),
    bad(groups=[{"name": "G", "managed_by": "nobody"}]),
    bad(events=[{"index": "1", "time": "2026-11-16 08:00:00", "id": 1, "message": "m"}]),
    bad(events=[{"index": 1, "time": "08:00", "id": 1, "message": "m"}]),
    bad(followups=[{"when": {"met": {"dir_disabled": ["nobody"]}}, "event": {"time": "2026-11-16 09:00:00", "text": "x"}}]),
    bad(followups=[{"when": {"met": {"dir_disabled": ["LT-0147"]}}, "lock": "LT-0147", "event": {"time": "2026-11-16 09:00:00", "text": "x"}}]),
    bad(followups=[{"when": {"met": {"dir_disabled": ["LT-0147"]}}, "event": {"time": "soon", "text": "x"}}]),
    bad(users=[{"sam": f"u{i}", "name": f"U {i}"} for i in range(501)]),
])
def test_a_malformed_section_is_refused(spec):
    with pytest.raises(ValueError):
        Directory.from_spec(spec)


def test_a_minimal_section_loads():
    d = Directory.from_spec({"domain": "x.example", "now": "2026-01-01 00:00:00", "users": [{"sam": "a", "name": "A"}]})
    assert run(d, "Get-ADUser a").ok and d.snapshot() == []


# ---- reading -------------------------------------------------------------------------------------

def test_help_lists_the_commands(d):
    out = run(d, "help")
    assert out.ok and all(name in out.text for name in ("Get-ADUser", "Search-ADAccount", "Unlock-ADAccount", "Format-Table", "Get-EventLog"))


@pytest.mark.parametrize("command", ["Get-ADUser ann.lee", "get-aduser -identity ANN.LEE", "GET-ADUSER -Identity:'ann.lee'",
                                     'Get-ADUser "Ann Lee"'])
def test_a_user_is_shown_in_powershell_list_layout_with_the_default_properties(d, command):
    out = run(d, command)
    got = fields(out.text)
    assert out.ok and out.count == 1
    assert list(got) == ["DistinguishedName", "Enabled", "GivenName", "Name", "ObjectClass", "ObjectGUID", "SamAccountName", "SID",
                         "Surname", "UserPrincipalName"]
    assert got["DistinguishedName"] == "CN=Ann Lee,OU=Staff,DC=corp,DC=example" and got["Enabled"] == "True"
    assert got["UserPrincipalName"] == "ann.lee@corp.example" and got["Surname"] == "Lee" and got["SID"].startswith("S-1-5-21-")
    assert "LockedOut" not in got  # not a default property: it has to be asked for


def test_properties_star_adds_the_account_state(d):
    got = fields(run(d, "Get-ADUser ann.lee -Properties *").text)
    assert got["LockedOut"] == "True" and got["BadLogonCount"] == "5" and got["LastBadPasswordAttempt"] == "2026-11-16 08:31:10"
    assert got["Manager"] == "CN=Bo Diaz,OU=Staff,DC=corp,DC=example" and got["Department"] == "Finance"
    assert got["PasswordLastSet"] == "2026-11-13 09:00:00" and got["AccountExpirationDate"] == ""
    assert list(got) == sorted(got, key=str.lower)


def test_named_properties_are_added_to_the_default_ones(d):
    got = fields(run(d, "Get-ADUser cy.okoro -Properties AccountExpirationDate, lockedout").text)
    assert got["AccountExpirationDate"] == "2026-11-14 00:00:00" and got["LockedOut"] == "False" and "Department" not in got
    assert not run(d, "Get-ADUser cy.okoro -Properties Shoesize").ok


def test_a_nested_ou_and_group_membership_are_shown_as_distinguished_names(d):
    got = fields(run(d, "Get-ADUser dee.park -Properties MemberOf").text)
    assert got["DistinguishedName"] == "CN=Dee Park,OU=Stores,OU=Staff,DC=corp,DC=example"
    assert got["MemberOf"] == "{CN=All-Staff,OU=Groups,DC=corp,DC=example}"


def test_a_missing_identity_gives_the_real_error(d):
    out = run(d, "Get-ADUser nobody")
    assert not out.ok and out.text == "Get-ADUser : Cannot find an object with identity: 'nobody' under: 'DC=corp,DC=example'."


def test_filter_star_lists_everyone_and_a_clause_narrows_it(d):
    assert run(d, "Get-ADUser -Filter *").count == 5
    assert run(d, "Get-ADUser -Filter \"Department -eq 'Finance'\"").count == 2
    assert run(d, "Get-ADUser -Filter {Name -like '*o*'}").count == 3
    assert run(d, "Get-ADUser -Filter 'Enabled -eq $false'").count == 1
    nothing = run(d, "Get-ADUser -Filter \"Department -eq 'Sales'\"")
    assert nothing.ok and nothing.count == 0 and "no output" in nothing.text
    assert not run(d, "Get-ADUser -Filter nonsense").ok and not run(d, "Get-ADUser").ok


def test_a_computer_is_read_without_the_dollar_but_its_account_name_has_one(d):
    got = fields(run(d, "Get-ADComputer LT-0147 -Properties *").text)
    assert got["SamAccountName"] == "LT-0147$" and got["Description"] == "Replaced by LT-0212" and got["OperatingSystem"] == "Windows 11"
    assert got["DNSHostName"] == "LT-0147.corp.example" and got["LastLogonDate"] == "2026-11-16 08:30:00"
    assert run(d, "Get-ADComputer 'LT-0147$'").ok and run(d, "Get-ADComputer -Filter *").count == 2


def test_groups_members_and_memberships(d):
    got = fields(run(d, "Get-ADGroup Finance-RW -Properties *").text)
    assert got["ManagedBy"] == "CN=Bo Diaz,OU=Staff,DC=corp,DC=example" and got["Description"] == "Finance share"
    assert got["GroupScope"] == "Global" and got["GroupCategory"] == "Security"
    direct = run(d, "Get-ADGroupMember All-Staff")
    assert direct.count == 2 and "objectClass" in direct.text and "group" in direct.text
    everyone = run(d, "Get-ADGroupMember All-Staff -Recursive")
    assert everyone.count == 2 and "bo.diaz" in everyone.text and "Finance-RW" not in fields(everyone.text).get("name", "")
    assert run(d, "Get-ADPrincipalGroupMembership bo.diaz").count == 1
    assert "'Domain Admins'" not in run(d, "Get-ADGroup 'Domain Admins'").text and run(d, "Get-ADGroup 'Domain Admins'").ok
    assert run(d, "Get-ADGroup -Filter *").count == 3


@pytest.mark.parametrize("switch,names", [("-LockedOut", ["ann.lee"]), ("-AccountDisabled", ["dee.park"]),
                                          ("-AccountExpired", ["cy.okoro"]), ("-PasswordExpired", [])])
def test_search_adaccount_finds_accounts_by_state(d, switch, names):
    out = run(d, f"Search-ADAccount {switch}")
    assert out.ok and out.count == len(names) and all(name in out.text for name in names)


def test_search_adaccount_needs_exactly_one_kind_of_search(d):
    assert not run(d, "Search-ADAccount").ok and not run(d, "Search-ADAccount -LockedOut -AccountDisabled").ok
    assert run(d, "Search-ADAccount -AccountDisabled -ComputersOnly").count == 0
    assert run(d, "Search-ADAccount -AccountDisabled -UsersOnly").count == 1


def test_the_event_log_is_a_table_that_cuts_messages_short_until_format_list_is_used(d):
    table = run(d, "Get-EventLog -LogName Security")
    assert table.ok and table.count == 2 and "Index" in table.text.splitlines()[0]
    assert "LT-0147" not in table.text and "..." in table.text
    assert table.text.index("9001") < table.text.index("9000")  # newest first
    full = run(d, "Get-EventLog -LogName Security -InstanceId 4740 | Format-List")
    assert full.count == 1 and "Caller Computer Name: LT-0147" in full.text and fields(full.text)["InstanceId"] == "4740"
    assert run(d, "Get-EventLog -LogName Security -Newest 1").count == 1
    assert not run(d, "Get-EventLog").ok and not run(d, "Get-EventLog -LogName System").ok
    assert not run(d, "Get-EventLog -LogName Security -Newest many").ok


# ---- the pipe ------------------------------------------------------------------------------------

def test_format_table_and_select_pick_properties(d):
    table = run(d, "Get-ADUser -Filter * | ft Name, SamAccountName, Enabled")
    lines = table.text.splitlines()
    assert lines[0].split() == ["Name", "SamAccountName", "Enabled"] and set(lines[1].split()) == {"----", "--------------", "-------"}
    assert len(lines) == 7 and table.count == 5
    chosen = run(d, "Get-ADUser -Filter * -Properties LockedOut | Select-Object SamAccountName,LockedOut")
    assert chosen.text.splitlines()[0].split() == ["SamAccountName", "LockedOut"]  # four or fewer properties: a table
    wide = run(d, "Get-ADUser ann.lee | select Name,Enabled,Surname,GivenName,SID")
    assert list(fields(wide.text)) == ["Name", "Enabled", "Surname", "GivenName", "SID"]  # more than four: a list
    assert fields(run(d, "Get-ADUser ann.lee | fl Name, Nonsense").text) == {"Name": "Ann Lee", "Nonsense": ""}


def test_measure_object_counts(d):
    assert fields(run(d, "Search-ADAccount -LockedOut | Measure-Object").text)["Count"] == "1"
    assert fields(run(d, "Get-ADUser -Filter * | measure").text)["Count"] == "5"


@pytest.mark.parametrize("command", ["Get-ADUser ann.lee |", "Get-ADUser ann.lee | fl | fl", "Get-ADUser ann.lee | Out-File x",
                                     "| fl", "Unlock-ADAccount ann.lee | fl"])
def test_a_pipe_the_console_cannot_run_is_an_error(d, command):
    assert not run(d, command).ok


# ---- errors ---------------------------------------------------------------------------------------

def test_real_style_errors(d):
    assert run(d, "Get-Thing x").text.startswith("Get-Thing : The term 'Get-Thing' is not recognized as the name of a cmdlet")
    assert run(d, "Get-ADUser ann.lee -Colour red").text == "Get-ADUser : A parameter cannot be found that matches parameter name 'Colour'."
    assert run(d, "Get-ADUser ann.lee -Properties").text == "Get-ADUser : Missing an argument for parameter 'Properties'."
    assert "positional parameter" in run(d, "Get-ADUser ann.lee bo.diaz").text
    assert not run(d, "").ok and not run(d, "   ").ok and not run(d, "x" * 500).ok


# ---- changes --------------------------------------------------------------------------------------

CHANGES = ["Unlock-ADAccount ann.lee", "Disable-ADAccount bo.diaz", "Enable-ADAccount dee.park", "Set-ADAccountPassword ann.lee -Reset",
           "Set-ADUser ann.lee -ChangePasswordAtLogon $true", "Add-ADGroupMember Finance-RW -Members ann.lee",
           "Remove-ADGroupMember Finance-RW -Members bo.diaz", "Set-ADAccountExpiration cy.okoro -DateTime 2027-02-01",
           "Clear-ADAccountExpiration cy.okoro"]


@pytest.mark.parametrize("command", CHANGES)
def test_changes_are_locked_until_allowed_and_then_report_no_output(d, command):
    locked = run(d, command, allowed=False)
    assert not locked.ok and "Fix phase" in locked.text and d.snapshot() == []
    done = run(d, command)
    assert done.ok and done.count == 1 and done.text == "(no output: the command completed)" and done.delta and len(d.snapshot()) == 1


def test_unlock_clears_the_lock_and_the_bad_password_count(d):
    run(d, "Unlock-ADAccount -Identity ann.lee")
    got = fields(run(d, "Get-ADUser ann.lee -Properties *").text)
    assert got["LockedOut"] == "False" and got["BadLogonCount"] == "0" and d.check("dir_unlocked", ["ann.lee"]) is True
    assert run(d, "Unlock-ADAccount bo.diaz").ok and len(d.snapshot()) == 1  # nothing to unlock: no error, and no change


def test_a_password_reset_and_change_at_logon_show_the_way_the_real_properties_do(d):
    run(d, "Set-ADAccountPassword ann.lee -Reset")
    got = fields(run(d, "Get-ADUser ann.lee -Properties *").text)
    assert got["PasswordLastSet"] == "2026-11-16 08:40:00" and got["PasswordExpired"] == "False"
    assert d.check("dir_password_reset", ["ann.lee"]) is True and d.check("dir_password_not_reset", ["ann.lee"]) is False
    assert d.check("dir_must_change", ["ann.lee"]) is False
    run(d, "Set-ADUser ann.lee -ChangePasswordAtLogon $true")
    got = fields(run(d, "Get-ADUser ann.lee -Properties *").text)
    assert got["PasswordLastSet"] == "" and got["PasswordExpired"] == "True" and d.check("dir_must_change", ["ann.lee"]) is True
    assert not run(d, "Set-ADAccountPassword ann.lee").ok and not run(d, "Set-ADUser ann.lee -ChangePasswordAtLogon yes").ok
    assert not run(d, "Set-ADUser ann.lee").ok


def test_disabling_a_computer_needs_its_account_name_with_the_dollar(d):
    assert "Cannot find an object with identity: 'LT-0147'" in run(d, "Disable-ADAccount LT-0147").text
    assert run(d, "Disable-ADAccount 'LT-0147$'").ok
    assert fields(run(d, "Get-ADComputer LT-0147").text)["Enabled"] == "False"
    assert d.check("dir_disabled", ["LT-0147"]) is True and d.check("dir_disabled", ["LT-0147$"]) is True
    assert d.check("dir_enabled", ["LT-0212", "bo.diaz"]) is True


def test_group_membership_changes(d):
    assert run(d, "Add-ADGroupMember Finance-RW -Members ann.lee, cy.okoro").ok
    assert d.check("dir_members", [["Finance-RW", "ann.lee"], ["All-Staff", "cy.okoro"]]) is True  # nested membership counts
    assert d.check("dir_not_members", [["Domain Admins", "ann.lee"]]) is True and d.check("dir_not_members", [["All-Staff", "ann.lee"]]) is False
    assert "already a member" in run(d, "Add-ADGroupMember Finance-RW -Members ann.lee").text
    assert "not a member" in run(d, "Remove-ADGroupMember Finance-RW -Members dee.park").text
    assert not run(d, "Add-ADGroupMember Finance-RW -Members ann.lee,nobody").ok
    assert not run(d, "Add-ADGroupMember Finance-RW").ok
    assert run(d, "Add-ADGroupMember Finance-RW -Members All-Staff").ok  # the real directory allows groups inside each other
    assert run(d, "Get-ADGroupMember All-Staff -Recursive").count == 4 and d.check("dir_members", [["Finance-RW", "dee.park"]]) is True
    assert run(d, "Remove-ADGroupMember Finance-RW -Members All-Staff").ok
    assert run(d, "Remove-ADGroupMember Finance-RW -Members cy.okoro -Confirm:$false").ok
    assert [row["change"] for row in d.snapshot()] == ["added to Finance-RW", "added to Finance-RW", "added to Finance-RW", "removed from Finance-RW",
                                                     "removed from Finance-RW"]


def test_a_protected_object_refuses_changes_with_the_real_wording(d):
    for command in ("Add-ADGroupMember 'Domain Admins' -Members ann.lee", "Set-ADAccountPassword adm.root -Reset",
                    "Disable-ADAccount adm.root", "Remove-ADGroupMember 'Domain Admins' -Members adm.root"):
        out = run(d, command)
        assert not out.ok and out.text.endswith("Insufficient access rights to perform the operation")
    assert d.snapshot() == []


@pytest.mark.parametrize("typed,stored", [("2027-02-01", "2027-02-01"), ("'02/01/2027'", "2027-02-01"),
                                          ('"2027-02-01 17:00:00"', "2027-02-01")])
def test_an_expiry_date_can_be_set_in_the_usual_forms_and_cleared(d, typed, stored):
    assert run(d, f"Set-ADAccountExpiration cy.okoro -DateTime {typed}").ok
    assert fields(run(d, "Get-ADUser cy.okoro -Properties *").text)["AccountExpirationDate"] == f"{stored} 00:00:00"
    assert d.check("dir_expiry", [["cy.okoro", ["2027-01-31", stored]]]) is True and run(d, "Search-ADAccount -AccountExpired").count == 0
    run(d, "Clear-ADAccountExpiration cy.okoro")
    assert d.check("dir_expiry", [["cy.okoro", ["never"]]]) is True and d.check("dir_expiry", [["cy.okoro", [stored]]]) is False


@pytest.mark.parametrize("typed", ["tomorrow", "2027-13-01", "31/31/2027", "9999-01-01", "1600-01-01"])
def test_a_date_that_cannot_be_read_is_an_error(d, typed):
    out = run(d, f"Set-ADAccountExpiration cy.okoro -DateTime {typed}")
    assert not out.ok and "System.DateTime" in out.text and d.snapshot() == []


# ---- checks, follow-ups, snapshot -----------------------------------------------------------------

def test_unchanged_is_met_until_something_about_the_object_changes(d):
    assert d.check("dir_unchanged", ["bo.diaz", "Finance-RW", "LT-0212"]) is True
    run(d, "Add-ADGroupMember Finance-RW -Members ann.lee")
    assert d.check("dir_unchanged", ["Finance-RW"]) is False and d.check("dir_unchanged", ["ann.lee"]) is False
    assert d.check("dir_unchanged", ["bo.diaz"]) is True


@pytest.mark.parametrize("name,value", [("dir_unlocked", ["nobody"]), ("dir_unlocked", []), ("dir_unlocked", "ann.lee"),
                                        ("dir_unlocked", ["LT-0147"]), ("dir_members", [["Finance-RW"]]), ("dir_members", [["nope", "ann.lee"]]),
                                        ("dir_expiry", [["cy.okoro", []]]), ("dir_expiry", [["cy.okoro", ["soon"]]]),
                                        ("dir_expiry", [["LT-0147", ["never"]]]), ("something_else", ["ann.lee"]), ("dir_unchanged", [5])])
def test_a_check_the_section_cannot_read_is_not_valid_and_is_none(d, name, value):
    assert d.valid_check(name, value) is False and d.check(name, value) is None


def test_every_check_name_is_valid_with_a_sound_value(d):
    sound = {"dir_members": [["Finance-RW", "bo.diaz"]], "dir_not_members": [["Finance-RW", "ann.lee"]],
             "dir_expiry": [["cy.okoro", ["never", "2027-02-01"]]]}
    assert all(d.valid_check(name, sound.get(name, ["ann.lee"])) for name in CHECKS)


def test_a_follow_up_that_applies_adds_its_event_locks_the_account_and_ends_changes(d):
    run(d, "Unlock-ADAccount ann.lee")
    assert d.reveal_followups() == 1 and d.reveal_followups() == 0
    assert fields(run(d, "Get-ADUser ann.lee -Properties *").text)["LockedOut"] == "True"
    log = run(d, "Get-EventLog -LogName Security -InstanceId 4740 | fl")
    assert log.count == 2 and "2026-11-16 09:10:00" in log.text
    after = run(d, "Unlock-ADAccount ann.lee")
    assert not after.ok and "can no longer be changed" in after.text and run(d, "Get-ADUser ann.lee").ok


def test_a_follow_up_whose_condition_is_not_met_adds_nothing(d):
    run(d, "Unlock-ADAccount ann.lee")
    run(d, "Disable-ADAccount LT-0147$")
    assert d.reveal_followups() == 0 and d.check("dir_unlocked", ["ann.lee"]) is True


def test_the_snapshot_lists_changes_in_order_and_is_bounded(d):
    for _ in range(150):
        run(d, "Disable-ADAccount bo.diaz")
        run(d, "Enable-ADAccount bo.diaz")
    snap = d.snapshot()
    assert len(snap) == 200 and snap[0] == {"object": "bo.diaz", "change": "disabled"} and snap[1]["change"] == "enabled"


def test_text_from_the_world_file_is_printed_without_control_characters():
    spec = copy.deepcopy(SPEC)
    spec["users"][0]["title"] = "Clerk\x1b[31m‮"
    d = Directory.from_spec(spec)
    assert fields(run(d, "Get-ADUser ann.lee -Properties Title").text)["Title"] == "Clerk[31m"


def test_no_input_raises():
    d = Directory.from_spec(copy.deepcopy(SPEC))
    rng = random.Random(5)
    words = ["Get-ADUser", "get-adgroup", "Search-ADAccount", "-Filter", "*", "-Properties", "|", "fl", "ft", "select", "ann.lee", "'", '"',
             "{", "}", "-LockedOut", "Add-ADGroupMember", "-Members", ",", "Finance-RW", "$true", "-Identity:", "Set-ADAccountExpiration",
             "-DateTime", "2027-02-01", "LT-0147$", "Get-EventLog", "-LogName", "Security", "-Newest", "-1", "‮", "\x00", "measure",
             "Name", "-like", "-eq", "Unlock-ADAccount", "Remove-ADGroupMember", "", "  ", "é", "9" * 30]
    for _ in range(6000):
        text = " ".join(rng.choice(words) for _ in range(rng.randint(0, 8)))
        out = run(d, text, rng.random() < 0.7)
        assert isinstance(out.text, str) and isinstance(out.ok, bool)
    for text in (None, 5, ["Get-ADUser"]):
        assert run(d, text).ok is False
