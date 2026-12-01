"""The patch manager: what installs, what fails and why, and what the overnight run leaves behind."""
import copy

import pytest

from core.lab.patch import CHECKS, PatchManager, run_patch

SSU, CUM, OLD, NET, DRV, MAC = "KB5030001", "KB5030002", "KB5020002", "KB5030003", "KB5030004", "KB5030005"


def machine(name, **over):
    base = {"name": name, "kind": "workstation", "os": "Windows 11 23H2", "ring": "Pilot", "role": "Office PC", "user": "a.user",
            "online": True, "returns": False, "last_seen": "2026-03-12 10:30:00", "free_gb": 40, "reclaimable_gb": 0,
            "pending_restart": False, "always_signed_in": False, "apps": [{"name": "Ledger", "version": "9.2"}],
            "installed": [OLD], "protected": False, "description": ""}
    base.update(over)
    return base


def patch(pid, **over):
    base = {"id": pid, "title": f"Update {pid}", "product": "Windows 11", "class": "security", "severity": "important",
            "released": "2026-03-10", "size_mb": 300, "needs_gb": 2, "applies_to": ["Windows 11 23H2", "Windows Server 2022"],
            "requires": [], "supersedes": [], "restart": False, "exploited": False, "notes": "", "breaks": []}
    base.update(over)
    return base


def spec(**over):
    base = {
        "now": "2026-03-12 10:40:00", "after": "2026-03-13 08:00:00",  # a Thursday morning; Verify looks on Friday morning
        "work_hours": {"start": "08:00", "end": "18:00", "days": ["mon", "tue", "wed", "thu", "fri"]},
        "rings": [
            {"name": "Pilot", "description": "First to get patches", "restart": "overnight"},
            {"name": "Servers", "description": "Servers", "restart": "window", "window": {"day": "thu", "start": "22:00", "end": "23:30"}},
            {"name": "Hold", "description": "No patches", "restart": "never"},
            {"name": "Locked", "description": "Not yours", "restart": "never", "protected": True},
        ],
        "machines": [
            machine("PC-01"),
            machine("PC-02", free_gb=1, reclaimable_gb=6),
            machine("PC-03", online=False, last_seen="2026-03-02 17:00:00"),
            machine("PC-04", pending_restart=True),
            machine("PC-05", os="Windows 10 22H2"),
            machine("PC-06", online=False, returns=True),
            machine("SRV-01", kind="server", os="Windows Server 2022", ring="Servers", apps=[]),
            machine("SRV-02", kind="server", os="Windows Server 2022", ring="Pilot", pending_restart=True, always_signed_in=True, apps=[]),
            machine("BOSS", protected=True),
        ],
        "patches": [
            patch(OLD, released="2026-02-10"),
            patch(SSU, **{"class": "critical"}),
            patch(CUM, requires=[SSU], supersedes=[OLD], restart=True, exploited=True, severity="critical"),
            patch(NET, breaks=["Ledger"], notes="Vendor note: Ledger 9.x may not start after this update."),
            patch(DRV, **{"class": "driver"}, applies_to=["Windows 10 22H2"]),
            patch(MAC, applies_to=["Windows 11 23H2"], restart=True),
        ],
        "approvals": [{"patch": CUM, "ring": "Pilot", "state": "approved"}, {"patch": DRV, "ring": "Pilot", "state": "declined"}],
        "history": [{"time": "2026-03-11 03:10:00", "patch": CUM, "machine": "PC-01", "result": "failed", "code": "0x800f0823",
                     "message": "A required update is not installed."}],
    }
    base.update(over)
    return base


def load(**over):
    return PatchManager.from_spec(spec(**over))


def run(pm, text, allowed=True):
    return run_patch(text, pm, changes_allowed=allowed)


def test_the_section_loads_and_help_lists_the_commands():
    pm = load()
    out = run(pm, "help")
    assert out.ok and "show compliance" in out.text and "approve <patch> <ring>" in out.text


@pytest.mark.parametrize("text, expect", [
    ("show rings", "Servers"), ("show ring servers", "thu 22:00"), ("show machines", "SRV-02"), ("show machines hold", "No machines"),
    ("show machine pc-02", "1 GB free"), ("show patches", CUM), ("show patches approved", CUM), ("show patches declined", DRV),
    ("show patches unapproved", SSU), ("show patches missing", CUM), (f"show patch {NET.lower()}", "Vendor note"),
    ("show approvals", "declined"), ("show approvals pilot", CUM), ("show compliance", "PC-01"), (f"show compliance {CUM}", "missing"),
    ("show compliance pilot", "PC-04"), ("show history", "0x800f0823"), ("show history pc-01", CUM), (f"show history {CUM}", "PC-01"),
    ("show schedule", CUM),
])
def test_reading_commands_show_what_is_there(text, expect):
    out = run(load(), text, allowed=False)
    assert out.ok, out.text
    assert expect in out.text


def test_the_hidden_list_of_programs_a_patch_breaks_is_never_shown():
    pm = load()
    shown = " ".join(run(pm, text).text for text in (f"show patch {NET}", "show patches", "show schedule", "help"))
    assert "breaks" not in shown.lower() and "Ledger 9.x may not start" in shown


# ---- Review Focus 1: a patch that cannot install ---------------------------------------------------

@pytest.mark.parametrize("patch_id, name, code, words", [
    (SSU, "PC-03", "", "No response"),
    (SSU, "PC-02", "0x80070070", "disk"),
    (CUM, "PC-01", "0x800f0823", "required"),
    (SSU, "PC-04", "0x80240016", "restart"),
    (SSU, "PC-05", "0x80240017", "not applicable"),
])
def test_an_install_that_cannot_happen_says_why_and_changes_nothing(patch_id, name, code, words):
    pm = load()
    before = len(pm.history)
    out = run(pm, f"install {patch_id} {name}")
    assert out.ok and out.delta.get("failed") is True
    assert code in out.text and words.lower() in out.text.lower()
    assert patch_id not in pm.machine(name).installed and patch_id not in pm.machine(name).pending
    assert len(pm.history) == before + 1 and pm.history[-1]["code"] == code


def test_a_patch_already_installed_or_replaced_by_a_newer_one_is_refused():
    pm = load()
    assert "already installed" in run(pm, f"install {OLD} PC-01").text
    run(pm, f"install {SSU} PC-01"), run(pm, f"install {CUM} PC-01"), run(pm, "restart PC-01")
    assert CUM in pm.machine("PC-01").installed
    pm.machine("PC-01").installed.remove(OLD)
    out = run(pm, f"install {OLD} PC-01")
    assert out.delta.get("failed") is True and "replaced" in out.text and OLD not in pm.machine("PC-01").installed


def test_an_install_that_needs_a_restart_counts_once_the_machine_restarts():
    pm = load()
    run(pm, f"install {SSU} PC-01")
    out = run(pm, f"install {CUM} PC-01")
    assert "restart" in out.text.lower() and CUM in pm.machine("PC-01").pending
    assert pm.check("patch_no_restart_pending", ["PC-01"]) is not None
    assert "restart pending" in run(pm, f"show compliance {CUM}").text
    assert "finished installing" in run(pm, "restart PC-01").text
    assert CUM in pm.machine("PC-01").installed and not pm.machine("PC-01").pending_restart


def test_cleanup_frees_the_space_once():
    pm = load()
    assert "6 GB" in run(pm, "cleanup PC-02").text and pm.machine("PC-02").free_gb == 7
    assert not run(pm, "cleanup PC-02").ok
    assert run(pm, f"install {SSU} PC-02").delta.get("failed") is None


def test_a_patch_that_breaks_a_program_stops_it_until_the_patch_is_gone():
    pm = load()
    run(pm, f"install {NET} PC-01")
    assert "not starting" in run(pm, "show machine PC-01").text
    assert pm.check("patch_apps_working", ["PC-01"]) is False
    out = run(pm, f"uninstall {NET} PC-01")
    assert out.ok and "not starting" not in run(pm, "show machine PC-01").text
    assert pm.check("patch_apps_working", ["PC-01"]) is True


def test_a_patch_another_installed_patch_needs_cannot_be_removed():
    pm = load()
    run(pm, f"install {SSU} PC-01"), run(pm, f"install {CUM} PC-01"), run(pm, "restart PC-01")
    out = run(pm, f"uninstall {SSU} PC-01")
    assert not out.ok and CUM in out.text


# ---- the overnight run ---------------------------------------------------------------------------

def test_the_overnight_run_installs_prerequisites_first_and_restarts_by_the_rings_rule():
    pm = load()
    run(pm, f"approve {SSU} Pilot")
    assert pm.reveal_followups() > 0
    pc1 = pm.machine("PC-01")
    assert SSU in pc1.installed and CUM in pc1.installed and not pc1.pending_restart
    assert CUM in pm.machine("PC-06").installed  # it came back online overnight
    assert CUM not in pm.machine("PC-03").installed  # it did not
    assert CUM in pm.machine("PC-04").installed  # restarted first, then patched, then restarted again
    srv2 = pm.machine("SRV-02")  # a service account is always signed in, so the overnight restart never comes
    assert srv2.pending_restart and CUM not in srv2.installed
    assert any(h["machine"] == "PC-02" and h["code"] == "0x80070070" for h in pm.history)
    assert pm.reveal_followups() == 0


def test_without_the_prerequisite_approved_the_run_fails_the_same_way_again():
    pm = load()
    pm.reveal_followups()
    assert pm.check("patch_installed", [[CUM, "PC-01"]]) is False
    assert sum(1 for h in pm.history if h["machine"] == "PC-01" and h["code"] == "0x800f0823") == 2


def test_a_server_moved_to_a_ring_with_a_window_restarts_in_it():
    pm = load()
    assert pm.check("patch_no_restart_pending", ["SRV-02"]) is False
    run(pm, "move SRV-02 Servers")
    assert pm.check("patch_no_restart_pending", ["SRV-02"]) is True  # read on the state after the overnight run
    assert pm.machine("SRV-02").pending_restart  # which has not happened yet
    assert pm.check("patch_ring", [["SRV-02", ["Servers"]]]) is True
    assert pm.check("patch_not_restarted_at_work", ["SRV-02"]) is True


def test_a_window_that_does_not_fall_before_verify_gives_no_restart():
    rings = spec()["rings"]
    rings[1]["window"] = {"day": "sat", "start": "22:00", "end": "23:30"}
    pm = load(rings=rings)
    run(pm, "move SRV-02 Servers")
    assert pm.check("patch_no_restart_pending", ["SRV-02"]) is False


def test_a_server_restarted_in_working_hours_is_recorded_and_out_of_hours_is_not():
    pm = load()
    assert "restarted" in run(pm, "restart SRV-02").text
    assert pm.check("patch_not_restarted_at_work", ["SRV-02"]) is False
    late = load(now="2026-03-12 19:30:00")
    run(late, "restart SRV-02")
    assert late.check("patch_not_restarted_at_work", ["SRV-02"]) is True


def test_a_faulty_patch_removed_by_hand_and_left_approved_comes_back_overnight():
    approvals = spec()["approvals"] + [{"patch": NET, "ring": "Pilot", "state": "approved"}]
    machines = spec()["machines"]
    machines[0]["installed"] = [OLD, NET]
    pm = load(approvals=approvals, machines=machines)
    assert pm.check("patch_apps_working", ["PC-01"]) is False
    run(pm, f"uninstall {NET} PC-01")
    assert pm.check("patch_apps_working", ["PC-01"]) is False and pm.check("patch_not_installed", [[NET, "PC-01"]]) is False
    run(pm, f"decline {NET} Pilot")
    assert pm.check("patch_apps_working", ["PC-01"]) is True and pm.check("patch_not_installed", [[NET, "PC-01"]]) is True
    assert pm.check("patch_not_approved", [[NET, "Pilot"]]) is True and pm.check("patch_approved", [[CUM, "Pilot"]]) is True


def test_unchanged_means_as_the_overnight_run_alone_would_have_left_it():
    pm = load()
    assert pm.check("patch_unchanged", ["PC-01", "SRV-01"]) is True
    run(pm, f"install {SSU} PC-01")
    assert pm.check("patch_unchanged", ["PC-01"]) is False and pm.check("patch_unchanged", ["SRV-01"]) is True
    pm.reveal_followups()
    assert pm.check("patch_unchanged", ["PC-01"]) is False and pm.check("patch_unchanged", ["SRV-01"]) is True


def test_a_follow_up_adds_a_history_line_when_its_condition_holds():
    followups = [{"when": {"not_met": {"patch_installed": [[CUM, "PC-01"]]}},
                  "event": {"time": "2026-03-13 07:55:00", "patch": CUM, "machine": "PC-01", "result": "failed", "code": "",
                            "message": "Scanner: still missing"}}]
    pm = load(followups=followups)
    pm.reveal_followups()
    assert any(h["message"] == "Scanner: still missing" for h in pm.history)
    met = load(followups=followups)
    run(met, f"approve {SSU} Pilot")
    met.reveal_followups()
    assert not any(h["message"] == "Scanner: still missing" for h in met.history)


# ---- changes: when they are allowed, and what is refused ---------------------------------------------

CHANGES = (f"approve {SSU} Pilot", f"decline {CUM} Pilot", f"unapprove {CUM} Pilot", f"install {SSU} PC-01", f"uninstall {OLD} PC-01",
           "move PC-01 Hold", "cleanup PC-02", "restart PC-01")


@pytest.mark.parametrize("text", CHANGES)
def test_changes_wait_for_the_fix_phase_and_end_when_verify_begins(text):
    pm = load()
    locked = run(pm, text, allowed=False)
    assert not locked.ok and "Fix phase" in locked.text and pm.snapshot() == []
    assert run(pm, text).ok
    assert pm.snapshot() and set(pm.snapshot()[0]) == {"object", "change"}
    pm.reveal_followups()
    assert not run(pm, text).ok


@pytest.mark.parametrize("text", [f"approve {SSU} Locked", "move PC-01 Locked", f"install {SSU} BOSS", "restart BOSS", "move BOSS Hold",
                                  "cleanup BOSS", f"uninstall {OLD} BOSS"])
def test_a_protected_ring_or_machine_denies_access(text):
    assert run(load(), text).text == "Access is denied."


@pytest.mark.parametrize("text", [
    "", "   ", "show", "show nothing", "show machine", "show machine nobody", "show patch KB1", "show ring", "show ring nowhere",
    "show machines nowhere", "show compliance nothing", "show history nobody", "approve", f"approve {SSU}", f"approve {SSU} Nowhere",
    "approve KB999 Pilot", f"approve {CUM} Pilot", f"unapprove {SSU} Pilot", f"decline {DRV} Pilot", f"install {SSU}",
    f"install {SSU} nobody", "install nothing PC-01", f"uninstall {SSU} PC-01", "move PC-01", "move PC-01 Pilot", "move nobody Pilot",
    "cleanup", "cleanup PC-01", "restart", "restart PC-03", "restart PC-01 now", f"install {SSU} PC-01 extra", "x" * 900, "show\x00patches",
    "install '; drop table' PC-01", "approve * *", 7, None,
])
def test_nothing_a_student_types_raises(text):
    pm = load()
    out = run(pm, text)
    assert isinstance(out.text, str) and out.text
    assert not out.ok and pm.snapshot() == []


def test_commands_and_names_are_read_in_any_letter_case():
    pm = load()
    assert run(pm, f"APPROVE {SSU.lower()} pilot").ok and run(pm, "Show Machine srv-01").ok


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
        edit(["now"], "today"), edit(["after"], "2026-03-12 09:00:00"), edit(["work_hours"], {"start": "18:00", "end": "08:00", "days": ["mon"]}),
        edit(["work_hours", "days"], ["someday"]), edit(["rings"], []), edit(["rings", 0, "restart"], "sometimes"),
        edit(["rings", 1, "window"], KeyError), edit(["rings", 1, "window", "day"], "thursday"), edit(["rings", 1, "name"], "Pilot"),
        edit(["machines"], "none"), edit(["machines", 0, "ring"], "Nowhere"), edit(["machines", 1, "name"], "PC-01"),
        edit(["machines", 0, "kind"], "toaster"), edit(["machines", 0, "free_gb"], -1), edit(["machines", 0, "installed"], ["KB1234567"]),
        edit(["machines", 0, "apps"], [{"name": ""}]), edit(["machines", 0, "online"], "yes"), edit(["patches", 0, "id"], "PATCH-1"),
        edit(["patches", 1, "id"], OLD), edit(["patches", 2, "requires"], [CUM]), edit(["patches", 2, "requires"], ["KB7777777"]),
        edit(["patches", 1, "requires"], [CUM]), edit(["patches", 0, "class"], "nice"), edit(["patches", 0, "severity"], "huge"),
        edit(["patches", 0, "released"], "March"), edit(["patches", 0, "applies_to"], []), edit(["patches", 0, "needs_gb"], "2"),
        edit(["approvals", 0, "ring"], "Nowhere"), edit(["approvals", 0, "state"], "maybe"), edit(["approvals", 1], spec()["approvals"][0]),
        edit(["history", 0, "machine"], "nobody"), edit(["history", 0, "result"], "fine"), edit(["history", 0, "time"], "yesterday"),
        edit(["followups"], [{"when": {"met": {"patch_installed": [[CUM, "nobody"]]}}, "event": spec()["history"][0]}]),
        edit(["followups"], [{"when": {"met": {"backup_verified": ["P-1"]}}, "event": spec()["history"][0]}]),
    ]


@pytest.mark.parametrize("broken", _broken() + ["patch", None, []])
def test_a_malformed_section_is_refused_at_load(broken):
    with pytest.raises(ValueError):
        PatchManager.from_spec(broken)


def test_too_many_machines_are_refused():
    with pytest.raises(ValueError):
        load(machines=[machine(f"PC-{n:03d}") for n in range(201)])


@pytest.mark.parametrize("name, good, bad", [
    ("patch_installed", [[CUM, "PC-01"]], [[CUM, "nobody"]]), ("patch_not_installed", [[NET, "PC-01"]], [["KB1", "PC-01"]]),
    ("patch_apps_working", ["PC-01"], ["nobody"]), ("patch_no_restart_pending", ["SRV-02"], "SRV-02"),
    ("patch_not_restarted_at_work", ["SRV-01"], []), ("patch_approved", [[CUM, "Pilot"]], [[CUM, "Nowhere"]]),
    ("patch_not_approved", [[NET, "Pilot"]], [[NET]]), ("patch_ring", [["SRV-02", ["Servers"]]], [["SRV-02", ["Nowhere"]]]),
    ("patch_unchanged", ["PC-01"], [7]),
])
def test_every_check_can_be_read_and_a_malformed_one_cannot(name, good, bad):
    pm = load()
    assert name in CHECKS and pm.valid_check(name, good) and pm.check(name, good) in (True, False)
    assert not pm.valid_check(name, bad) and pm.check(name, bad) is None
    assert len(CHECKS) == 10


def test_reading_a_check_does_not_run_the_night():
    pm = load()
    before = copy.deepcopy(pm.history)
    pm.check("patch_installed", [[CUM, "PC-01"]])
    assert pm.history == before and not pm.followups_revealed


def test_a_machine_in_a_ring_with_a_window_is_patched_and_restarted_in_the_window():
    approvals = spec()["approvals"] + [{"patch": MAC, "ring": "Servers", "state": "approved"}]
    patches = spec()["patches"]
    patches[-1]["applies_to"] = ["Windows Server 2022"]
    pm = load(approvals=approvals, patches=patches)
    pm.reveal_followups()
    lines = [h for h in pm.history if h["machine"] == "SRV-01"]
    assert [h["result"] for h in lines] == ["restart_pending", "installed"]
    assert {h["time"] for h in lines} == {"2026-03-12 22:00:00"}


# ---- found in the final review ---------------------------------------------------------------------

def test_a_section_can_say_that_no_night_passes_before_verify():
    pm = load(overnight_run=False)
    run(pm, f"approve {SSU} Pilot")
    assert pm.check("patch_installed", [[CUM, "PC-01"]]) is False  # nothing will install it before the Verify step looks
    before = len(pm.history)
    assert pm.reveal_followups() == 0 and len(pm.history) == before
    assert SSU not in pm.machine("PC-01").installed and not pm.machine("PC-06").online
    assert not run(pm, f"install {SSU} PC-01").ok  # changes still end when Verify begins
    with pytest.raises(ValueError):
        load(overnight_run="no")


def test_a_patch_taken_off_by_hand_is_recorded_even_when_the_night_puts_it_back():
    machines = spec()["machines"]
    machines[0]["installed"] = [OLD, SSU, CUM]
    pm = load(machines=machines, approvals=spec()["approvals"] + [{"patch": SSU, "ring": "Pilot", "state": "approved"}])
    assert pm.check("patch_not_removed", [[CUM, "PC-01"]]) is True and pm.check("patch_unchanged", ["PC-01"]) is True
    assert run(pm, f"uninstall {CUM} PC-01").ok
    assert pm.check("patch_installed", [[CUM, "PC-01"]]) is True  # tonight's run installs it again
    assert pm.check("patch_not_removed", [[CUM, "PC-01"]]) is False and pm.check("patch_unchanged", ["PC-01"]) is False
    assert pm.check("patch_not_removed", [[SSU, "PC-01"]]) is True
    assert pm.valid_check("patch_not_removed", [[CUM, "PC-01"]]) and not pm.valid_check("patch_not_removed", [[CUM, "nobody"]])
    assert "patch_not_removed" in CHECKS and len(CHECKS) == 10


@pytest.mark.parametrize("days", [[["mon"]], [{"day": "mon"}], [1]])
def test_work_days_that_are_not_text_are_refused_at_load_as_any_other_mistake(days):
    with pytest.raises(ValueError):
        load(work_hours={"start": "08:00", "end": "18:00", "days": days})
