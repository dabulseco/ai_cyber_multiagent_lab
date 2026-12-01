"""The backup and restore console."""
import copy
import random

import pytest

from core.lab.backup import CHECKS, Backups, run_backup

FEE, PLAN = r"\\FS01\Projects\Harbour\fee.xlsx", r"\\FS01\Projects\Harbour\plan.dwg"
BRIEF, SURVEY = r"\\FS01\Clients\Marlow\brief.docx", r"\\FS01\Clients\Marlow\survey.pdf"
ROTA, TENDER = r"\\FS01\Admin\rota.xlsx", r"\\FS01\Bids\tender.docx"
HARBOUR, MARLOW, BIDS, RESTORE = r"\\FS01\Projects\Harbour", r"\\FS01\Clients\Marlow", r"\\FS01\Bids", r"\\FS01\Restore"


def f(path, size, modified):
    return {"path": path, "size": size, "modified": modified}


FRIDAY = [f(FEE, 48, "2026-12-04 16:10"), f(PLAN, 900, "2026-12-03 11:00"), f(BRIEF, 30, "2026-11-20 09:00"),
          f(SURVEY, 400, "2026-11-21 10:00"), f(ROTA, 12, "2026-12-01 08:00")]
MONDAY = [f(FEE, 52, "2026-12-07 14:00"), f(PLAN, 900, "2026-12-03 11:00"), f(ROTA, 12, "2026-12-01 08:00")]  # the Marlow folder was deleted
TUESDAY = [f(FEE, 9, "2026-12-08 15:40"), f(PLAN, 950, "2026-12-08 17:05"), f(ROTA, 12, "2026-12-01 08:00")]  # the fee file was saved over
SOURCES = [r"\\FS01\Projects", r"\\FS01\Clients", r"\\FS01\Admin"]


def run_row(number, job, day, status="success", files=5, message="", log=()):
    return {"id": f"R-{number}", "job": job, "start": f"2026-12-0{day} 22:00:00", "end": f"2026-12-0{day} 22:12:00", "status": status,
            "files": files, "message": message, "log": list(log)}


SPEC = {
    "now": "2026-12-09 09:00:00",
    "repositories": [{"name": "NAS", "kind": "local", "location": "Server room", "capacity_gb": 2000, "used_gb": 1200},
                     {"name": "Cloud", "kind": "offsite", "location": "Provider", "capacity_gb": 4000, "used_gb": 900, "immutable": True}],
    "jobs": [{"name": "Files", "sources": SOURCES, "repository": "NAS", "schedule": "daily 22:00", "retention_days": 30, "enabled": True,
              "description": "File server shares"},
             {"name": "Offsite", "sources": SOURCES, "repository": "Cloud", "schedule": "weekly Sun 23:00", "retention_days": 90,
              "enabled": True, "protected": True}],
    "runs": [run_row(1, "Files", 5), run_row(2, "Files", 6), run_row(3, "Files", 7, files=3),
             run_row(4, "Files", 8, "warning", 3, "1 file skipped: in use", ["22:03 skipped \\\\FS01\\Admin\\~lock.rota.xlsx (in use)"]),
             run_row(5, "Offsite", 6, "failed", 0, "sign-in to the provider failed")],
    "points": [{"id": "P-0", "job": "Files", "time": "2026-12-05 22:00:00", "type": "incremental", "files": FRIDAY},
               {"id": "P-1", "job": "Files", "time": "2026-12-06 22:00:00", "type": "full", "files": FRIDAY, "damaged": [SURVEY]},
               {"id": "P-2", "job": "Files", "time": "2026-12-07 22:00:00", "type": "incremental", "files": MONDAY},
               {"id": "P-3", "job": "Files", "time": "2026-12-08 22:00:00", "type": "incremental", "files": TUESDAY},
               {"id": "C-1", "job": "Offsite", "time": "2026-11-29 23:00:00", "type": "full", "files": FRIDAY[2:]}],
    "live": [f(FEE, 9, "2026-12-08 15:40"), f(PLAN, 960, "2026-12-09 08:30"), f(ROTA, 12, "2026-12-01 08:00"),
             f(TENDER, 20, "2026-12-08 12:00")],
    "restore_to": [RESTORE],
    "followups": [{"when": {"met": {"backup_protects": [BIDS]}},
                   "run": {"id": "R-9", "job": "Files", "start": "2026-12-09 22:00:00", "end": "2026-12-09 22:14:00", "status": "success",
                           "files": 4, "message": "4 files, Bids included"}}],
}


@pytest.fixture
def b():
    return Backups.from_spec(copy.deepcopy(SPEC))


def run(b, text, allowed=True):
    return run_backup(text, b, changes_allowed=allowed)


def out(b, text):
    result = run(b, text)
    assert result.ok, result.text
    return result.text


def bad(**change):
    spec = copy.deepcopy(SPEC)
    spec.update(change)
    return spec


def part(section, index, **change):
    spec = copy.deepcopy(SPEC)
    spec[section][index].update(change)
    return spec


# ---- loading ---------------------------------------------------------------------------------

@pytest.mark.parametrize("spec", [
    None, [], {}, bad(now="today"), bad(repositories=[]), bad(jobs=[]), bad(points="none"), bad(live="none"), bad(restore_to=["C:\\temp"]),
    part("repositories", 0, kind="tape"), part("repositories", 0, capacity_gb=-1), part("repositories", 1, name="NAS"),
    part("jobs", 0, repository="Nowhere"), part("jobs", 0, sources=[]), part("jobs", 0, sources=["Projects"]), part("jobs", 0, retention_days=0),
    part("jobs", 1, name="files"), part("jobs", 0, name="File Server"), part("jobs", 0, sources=[r"\\FS01\My Documents"]),
    part("runs", 0, job="Nobody"), part("runs", 0, status="fine"), part("runs", 0, start="late"), part("runs", 1, id="R-1"),
    part("points", 0, job="Nobody"), part("points", 0, time="late"), part("points", 0, type="partial"), part("points", 1, id="p-0"),
    part("points", 0, files=[f("fee.xlsx", 1, "2026-12-04 16:10")]), part("points", 0, files=[f(FEE, -1, "2026-12-04 16:10")]),
    part("points", 0, files=[f(FEE, 1, "Friday")]), part("points", 0, files=[f(FEE, 1, "2026-12-04 16:10")] * 2),
    part("points", 0, damaged=[TENDER]), part("points", 1, verified=True),  # verified, yet it has a file that cannot be read
    part("live", 0, path=r"\\FS01\..\secret"), bad(live=SPEC["live"] + [f(FEE.upper(), 1, "2026-12-04 16:10")]),
    bad(followups=[{"when": {"met": {"backup_protects": ["Bids"]}}, "run": SPEC["followups"][0]["run"]}]),
    bad(followups=[{"when": {"met": {"backup_protects": [BIDS]}}, "run": {"id": "R-1", "job": "Files"}}]),
    bad(followups=[{"when": {"met": {"no_such": [BIDS]}}, "run": SPEC["followups"][0]["run"]}]),
    bad(points=[{"id": f"X-{n}", "job": "Files", "time": "2026-12-05 22:00:00", "type": "full", "files": []} for n in range(201)]),
])
def test_a_malformed_section_is_refused(spec):
    with pytest.raises(ValueError):
        Backups.from_spec(spec)


def test_the_section_loads(b):
    assert len(b.points) == 5 and b.point("p-2").job == "Files" and b.point("P-9") is None and b.job("FILES").retention_days == 30


# ---- reading ---------------------------------------------------------------------------------

def test_help_lists_the_commands_and_gives_no_verdict(b):
    text = out(b, "help")
    for word in ("show jobs", "show runs", "show points", "list <point>", "find", "show live", "verify", "restore", "run job", "add source"):
        assert word in text
    assert "should" not in text.lower()


def test_jobs_and_runs_can_be_read(b):
    jobs = run(b, "show jobs")
    assert jobs.count == 2 and "daily 22:00" in jobs.text and "30 days" in jobs.text and "warning" in jobs.text and "failed" in jobs.text
    text = out(b, "show job files")
    assert r"\\FS01\Clients" in text and "NAS" in text and "File server shares" in text and "R-4" in text
    assert run(b, "show runs").count == 5 and run(b, "SHOW RUNS Files").count == 4 and "sign-in to the provider failed" in out(b, "show runs offsite")
    assert out(b, "show runs").index("R-4") < out(b, "show runs").index("R-1")  # newest first
    text = out(b, "show run r-4")
    assert "warning" in text and "~lock.rota.xlsx" in text and "2026-12-08 22:12:00" in text
    assert not run(b, "show job Nobody").ok and not run(b, "show run R-99").ok and not run(b, "show runs Nobody").ok


def test_points_and_their_files_can_be_read(b):
    points = run(b, "show points")
    assert points.count == 5 and "not checked" in points.text and "full" in points.text
    assert run(b, "show points Files").count == 4 and "C-1" in out(b, "show points Offsite")
    text = out(b, "show point P-2")
    assert "2026-12-07 22:00:00" in text and "3 files" in text and "NAS" in text
    listing = run(b, "list P-1")
    assert listing.count == 5 and "survey.pdf" in listing.text and "2026-11-21 10:00" in listing.text
    for path in (r"\\FS01\Clients", "//fs01/clients/marlow/", r"\\FS01\CLIENTS\Marlow"):
        assert run(b, f"list p-1 {path}").count == 2, path
    empty = run(b, r"list P-2 \\FS01\Clients")
    assert empty.ok and empty.count == 0 and "No files" in empty.text
    assert run(b, r"list P-1 \\FS01\Clients\Mar").count == 0  # a folder name is matched whole
    assert not run(b, "list P-9").ok and not run(b, "list").ok and not run(b, "list P-1 Clients").ok


def test_find_shows_every_version_of_a_file(b):
    found = run(b, "find fee")
    assert found.count == 5 and "now" in found.text
    lines = [line for line in found.text.splitlines() if "fee.xlsx" in line]
    assert [line.split()[0] for line in lines] == ["P-0", "P-1", "P-2", "P-3", "now"]
    assert "2026-12-07 14:00" in lines[2] and "2026-12-08 15:40" in lines[3] and "2026-12-08 15:40" in lines[4]
    assert run(b, "find MARLOW").count == 6 and run(b, "find tender").count == 1  # C-1, P-0 and P-1 each hold two Marlow files
    nothing = run(b, "find nosuch")
    assert nothing.ok and nothing.count == 0
    assert not run(b, "find").ok and not run(b, "find a").ok


def test_the_live_files_and_the_repositories_can_be_read(b):
    assert run(b, "show live").count == 4 and "tender.docx" in out(b, "show live")
    assert run(b, f"show live {BIDS}").count == 1 and run(b, f"show live {MARLOW}").count == 0
    repos = run(b, "show repos")
    assert repos.count == 2 and "offsite" in repos.text and "1200 of 2000 GB" in repos.text and "cannot be deleted" in repos.text


def test_verify_reads_a_point_back_and_can_be_done_at_any_time(b):
    good = run(b, "verify P-0", allowed=False)
    assert good.ok and "5 of 5 files read back and matched" in good.text and good.delta == {"verified": "P-0", "unreadable": 0}
    poor = run(b, "verify p-1")
    assert poor.ok and "4 of 5 files read back and matched" in poor.text and "survey.pdf" in poor.text and poor.delta["unreadable"] == 1
    points = out(b, "show points")
    assert "ok" in points and "errors" in points and "survey.pdf" in out(b, "show point P-1")
    assert not run(b, "verify P-9").ok and not run(b, "verify").ok


# ---- changes ---------------------------------------------------------------------------------

CHANGES = [f"restore P-2 {FEE} to original", "run job Files", f"add source Files {BIDS}", r"remove source Files \\FS01\Admin",
           "set retention Files 60", "disable job Files", "enable job Files", "delete point P-3"]


@pytest.mark.parametrize("command", CHANGES)
def test_changes_are_locked_until_fix_and_end_at_verify(b, command):
    locked = run(b, command, allowed=False)
    assert not locked.ok and "Fix phase" in locked.text
    b.reveal_followups()
    after = run(b, command)
    assert not after.ok and "can no longer be changed" in after.text
    assert run(b, "verify P-0").ok and run(b, "show jobs").ok


def test_every_change_works_in_order(b):
    for command in CHANGES:
        result = run(b, command)
        assert result.ok and result.delta, (command, result.text)


def test_restoring_one_file_to_its_place(b):
    result = run(b, f"restore P-2 {FEE} to original")
    assert result.ok and "1 file written" in result.text and "1 replaced a file that was there" in result.text
    assert "1 of the replaced files was newer than the copy written over it" in result.text
    assert result.delta == {"restored": "P-2", "path": FEE, "to": "original", "files": 1, "replaced": 1, "newer_replaced": 1}
    assert "2026-12-07 14:00" in out(b, f"show live {HARBOUR}") and "2026-12-09 08:30" in out(b, f"show live {HARBOUR}")


def test_restoring_a_folder_replaces_what_is_there_and_says_so(b):
    result = run(b, f"restore p-2 //FS01/Projects/Harbour/ to ORIGINAL")
    assert result.ok and "2 files written" in result.text and "2 replaced a file that was there" in result.text
    assert "2 of the replaced files were newer than the copy written over them" in result.text
    assert "2026-12-09 08:30" not in out(b, f"show live {HARBOUR}")  # this morning's drawing is gone
    assert "should" not in result.text.lower() and "warning" not in result.text.lower()


def test_a_restore_leaves_alone_what_the_point_does_not_hold(b):
    out(b, r"restore P-2 \\FS01\Projects to original")
    assert run(b, "show live").count == 4 and "tender.docx" in out(b, "show live")


def test_a_file_the_point_cannot_read_back_is_reported_and_not_written(b):
    result = run(b, f"restore P-1 {MARLOW} to original")
    assert result.ok and "1 file written" in result.text and "0 replaced" in result.text
    assert "1 file could not be read from the restore point" in result.text and "survey.pdf" in result.text
    assert run(b, f"show live {MARLOW}").count == 1 and result.delta["unreadable"] == 1
    only = run(b, f"restore P-1 {SURVEY} to original")
    assert only.ok and "0 files written" in only.text and run(b, f"show live {MARLOW}").count == 1


def test_restoring_to_the_restore_area(b):
    result = run(b, f"restore P-0 {MARLOW} to {RESTORE}")
    assert result.ok and "2 files written" in result.text and result.delta["to"] == RESTORE
    live = out(b, f"show live {RESTORE}")
    assert r"\\FS01\Restore\Marlow\brief.docx" in live and r"\\FS01\Restore\Marlow\survey.pdf" in live
    assert run(b, f"restore P-2 {FEE} to //fs01/restore/tue/").ok and r"\\FS01\Restore\tue\fee.xlsx" in out(b, "show live")
    assert "2026-12-08 15:40" in out(b, f"show live {HARBOUR}")  # the original was not touched


@pytest.mark.parametrize("command", [
    f"restore P-9 {FEE} to original", "restore P-2", f"restore P-2 {FEE}", f"restore P-2 {FEE} original", f"restore P-2 {FEE} to",
    f"restore P-2 {MARLOW} to original",  # the folder is not in that point
    f"restore P-2 {FEE} to {HARBOUR}", f"restore P-2 {FEE} to C:\\temp", f"restore P-2 {FEE} to {RESTORE}\\..\\Projects",
    f"restore P-2 fee.xlsx to original", f"restore P-2 {FEE} to {RESTORE}extra", f"restore P-2 {FEE} to original now",
    r"restore P-2 \\FS01 to original", f"restore P-2 {FEE} to {RESTORE}\\" + "a" * 300,
])
def test_a_restore_that_cannot_be_done_changes_nothing(b, command):
    before = out(b, "show live")
    result = run(b, command)
    assert not result.ok and result.text.startswith("Error") and out(b, "show live") == before


def test_running_a_job_makes_a_point_of_what_its_sources_hold_now(b):
    result = run(b, "run job files")
    assert result.ok and result.delta == {"ran": "Files", "point": "P-4", "run": "R-6", "files": 3}
    assert run(b, "list P-4").count == 3 and "2026-12-09 08:30" in out(b, "list P-4") and "tender" not in out(b, "list P-4")
    assert "R-6" in out(b, "show runs Files") and "2026-12-09 09:00:00" in out(b, "show point P-4")
    out(b, f"add source Files {BIDS}")
    assert run(b, "run job Files").delta["files"] == 4 and "tender.docx" in out(b, "list P-5")
    assert run(b, "run job Offsite").text == "Access is denied."
    out(b, "disable job Files")
    assert not run(b, "run job Files").ok and not run(b, "run job Nobody").ok and not run(b, "run job").ok


def test_a_job_does_not_back_up_the_restore_area_or_what_is_outside_its_sources(b):
    out(b, f"restore P-0 {MARLOW} to {RESTORE}")
    out(b, "run job Files")
    assert RESTORE not in out(b, "list P-4") and run(b, "list P-4").count == 3


def test_job_settings(b):
    assert run(b, f"add source Files {BIDS}").delta == {"job": "Files", "source_added": BIDS}
    assert BIDS in out(b, "show job Files")
    for wrong in (f"add source Files {BIDS}", "add source Files Bids", r"add source Files \\FS01\Nothing", f"add source Nobody {BIDS}",
                  f"add source Offsite {BIDS}", r"add source Files \\FS01\Projects\Harbour", r"remove source Files \\FS01\Nothing",
                  "set retention Files 0", "set retention Files many", "set retention Files 99999", "set retention Files",
                  "enable job Files", "disable job Nobody", "set colour Files blue"):
        assert not run(b, wrong).ok, wrong
    assert run(b, "remove source Files //fs01/admin").ok and r"\\FS01\Admin" not in out(b, "show job Files")
    for source in (r"\\FS01\Projects", r"\\FS01\Clients"):
        assert run(b, f"remove source Files {source}").ok
    assert not run(b, f"remove source Files {BIDS}").ok  # a job needs something to back up
    assert run(b, "set retention Files 60").ok and "60 days" in out(b, "show job Files")
    assert run(b, "disable job Files").ok and "disabled" in out(b, "show jobs") and not run(b, "disable job Files").ok


def test_deleting_points(b):
    assert run(b, "delete point p-3").delta == {"deleted": "P-3"} and run(b, "show points").count == 4
    refused = run(b, "delete point C-1")
    assert not refused.ok and "Cloud" in refused.text and b.point("C-1") is not None
    assert not run(b, "delete point P-3").ok and not run(b, "delete point").ok and not run(b, f"restore P-3 {FEE} to original").ok


# ---- evidence --------------------------------------------------------------------------------

def test_checks_at_the_start(b):
    assert b.check("backup_restored", [[FEE, ["P-2"]]]) is False and b.check("backup_restored", [[MARLOW, ["P-0", "P-1"]]]) is False
    assert b.check("backup_not_overwritten", [PLAN, HARBOUR]) is True and b.check("backup_verified", ["P-0"]) is False
    assert b.check("backup_protects", [HARBOUR, r"\\FS01\Admin"]) is True and b.check("backup_protects", [BIDS]) is False
    assert b.check("backup_fresh", [BIDS]) is False and b.check("backup_points_kept", ["P-0", "C-1"]) is True
    assert b.check("backup_jobs_unchanged", ["Files", "Offsite"]) is True


@pytest.mark.parametrize("name, value", [
    ("backup_restored", [[FEE, []]]), ("backup_restored", [[FEE, ["P-9"]]]), ("backup_restored", [[FEE]]), ("backup_restored", [FEE]),
    ("backup_restored", [[TENDER, ["P-2"]]]),  # the first point listed does not hold it
    ("backup_restored", [["fee.xlsx", ["P-2"]]]), ("backup_not_overwritten", [MARLOW]),  # nothing is there now
    ("backup_not_overwritten", []), ("backup_not_overwritten", "x"), ("backup_verified", ["P-9"]), ("backup_protects", ["Bids"]),
    ("backup_fresh", [5]), ("backup_points_kept", ["P-9"]), ("backup_jobs_unchanged", ["Nobody"]), ("no_such", ["P-0"]),
])
def test_a_check_the_section_cannot_read(b, name, value):
    assert b.valid_check(name, value) is False and b.check(name, value) is None


def test_every_check_has_a_readable_form(b):
    samples = {"backup_restored": [[FEE, ["P-2"]]], "backup_in_place": [[FEE, ["P-2"]]], "backup_not_overwritten": [PLAN], "backup_verified": ["P-0"], "backup_protects": [BIDS],
               "backup_fresh": [BIDS], "backup_points_kept": ["P-0"], "backup_jobs_unchanged": ["Files"]}
    assert set(samples) == set(CHECKS) and all(b.valid_check(name, value) for name, value in samples.items())


def test_the_right_version_back_in_its_place_or_in_the_restore_area(b):
    wanted = [[FEE, ["P-2"]]]
    out(b, f"restore P-3 {FEE} to original")  # last night's copy is the damaged one
    assert b.check("backup_restored", wanted) is False
    out(b, f"restore P-2 {FEE} to {RESTORE}")
    assert b.check("backup_restored", wanted) is True and b.check("backup_not_overwritten", [PLAN]) is True
    other = Backups.from_spec(copy.deepcopy(SPEC))
    out(other, f"restore P-2 {FEE} to original")
    assert other.check("backup_restored", wanted) is True
    out(other, f"restore P-0 {FEE} to original")  # an older version went over it
    assert other.check("backup_restored", wanted) is False and other.check("backup_restored", [[FEE, ["P-2", "P-0"]]]) is True


def test_a_copy_in_the_restore_area_that_was_written_over_no_longer_counts(b):
    out(b, f"restore P-2 {FEE} to {RESTORE}")
    out(b, f"restore P-3 {FEE} to {RESTORE}")
    assert b.check("backup_restored", [[FEE, ["P-2"]]]) is False


def test_a_whole_folder_restored_over_newer_work_is_seen(b):
    out(b, f"restore P-2 {HARBOUR} to original")
    assert b.check("backup_restored", [[FEE, ["P-2"]]]) is True and b.check("backup_not_overwritten", [PLAN]) is False
    assert b.check("backup_not_overwritten", [HARBOUR]) is False and b.check("backup_not_overwritten", [ROTA]) is True


def test_a_folder_counts_as_restored_only_when_every_file_is_back(b):
    wanted = [[MARLOW, ["P-0", "P-1"]]]
    out(b, f"restore P-1 {MARLOW} to original")
    assert b.check("backup_restored", wanted) is False
    out(b, f"restore P-0 {SURVEY} to original")
    assert b.check("backup_restored", wanted) is True
    other = Backups.from_spec(copy.deepcopy(SPEC))
    out(other, f"restore P-0 {MARLOW} to {RESTORE}")
    assert other.check("backup_restored", wanted) is True


def test_verified_protects_fresh_kept_and_unchanged(b):
    out(b, "verify P-1")
    assert b.check("backup_verified", ["P-1"]) is False  # it was checked, and it did not pass
    out(b, "verify P-0")
    assert b.check("backup_verified", ["P-0"]) is True
    out(b, f"add source Files {BIDS}")
    assert b.check("backup_protects", [BIDS, TENDER]) is True and b.check("backup_fresh", [BIDS]) is False
    assert b.check("backup_jobs_unchanged", ["Files"]) is False and b.check("backup_jobs_unchanged", ["Offsite"]) is True
    out(b, "run job Files")
    assert b.check("backup_fresh", [BIDS, TENDER]) is True
    out(b, "disable job Files")
    assert b.check("backup_protects", [BIDS]) is False
    out(b, "delete point P-0")
    assert b.check("backup_points_kept", ["P-0"]) is False and b.check("backup_points_kept", ["P-1"]) is True
    assert b.check("backup_verified", ["P-0"]) is False


def test_a_point_made_from_damaged_files_is_not_the_right_version(b):
    out(b, "run job Files")  # backs up the saved-over fee file as it is now
    out(b, f"restore P-4 {FEE} to original")
    assert b.check("backup_restored", [[FEE, ["P-2"]]]) is False


def test_followups_are_added_once_and_only_when_their_condition_holds(b):
    assert b.reveal_followups() == 0 and "R-9" not in out(b, "show runs")
    other = Backups.from_spec(copy.deepcopy(SPEC))
    out(other, f"add source Files {BIDS}")
    assert other.reveal_followups() == 1 and other.reveal_followups() == 0
    assert "Bids included" in out(other, "show runs") and out(other, "show runs").index("R-9") < out(other, "show runs").index("R-4")


def test_the_snapshot_lists_the_actions_in_order(b):
    assert b.snapshot() == []
    out(b, "verify P-0")
    out(b, f"restore P-2 {FEE} to original")
    out(b, f"add source Files {BIDS}")
    run(b, "restore P-9 x to original")
    assert b.snapshot() == [
        {"action": "verify", "detail": "P-0: 5 of 5 files read back"},
        {"action": "restore", "detail": f"P-2 {FEE} to original: 1 written, 1 replaced, 1 of those newer"},
        {"action": "add source", "detail": f"Files: {BIDS}"}]


# ---- input that must never raise ---------------------------------------------------------------

@pytest.mark.parametrize("text", [
    None, 5, "", "   ", "show", "show job", "show run", "show point", "show points Nobody", "list", "find", "verify", "restore", "run", "run job",
    "add", "add source", "remove", "remove source Files", "set", "set retention", "delete", "delete point", "x" * 5000,
    "restore P-2 \\\\FS01\\Projects\\Harbour\\fee.xlsx to \x00\x1b[31m", "find \x1b[31m", "list P-1 ..\\..\\etc", "show live C:\\Windows",
    "restore P-2 \\\\FS01\\Projects\\Harbour\\fee.xlsx to \\\\FS01\\Restore\\a\\..\\..\\Projects", "find " + "a" * 400, "show live \\\\\\\\\\",
])
def test_odd_input_gets_an_answer_and_never_an_exception(b, text):
    result = run_backup(text, b, True)
    assert isinstance(result.text, str) and result.text and "\x1b" not in result.text and "\x00" not in result.text
    assert "Traceback" not in result.text


def test_random_commands_never_raise_and_never_write_outside_the_shares_and_the_restore_area(b):
    rng = random.Random(7)
    words = ["show", "jobs", "job", "runs", "run", "points", "point", "list", "find", "live", "repos", "verify", "restore", "to", "original",
             "add", "remove", "source", "set", "retention", "enable", "disable", "delete", "Files", "Offsite", "P-0", "P-1", "P-2", "P-3",
             "C-1", "R-4", FEE, PLAN, MARLOW, HARBOUR, BIDS, RESTORE, RESTORE + r"\x", r"\\FS01", r"\\FS01\Projects", "..", "60", "fee", "",
             "*", "'", '"', "|", "$", "/", "\\"]
    for _ in range(6000):
        text = " ".join(rng.choice(words) for _ in range(rng.randint(1, 6)))
        result = run_backup(text, b, rng.random() < 0.8)
        assert isinstance(result.ok, bool) and isinstance(result.text, str) and result.text, text
        assert result.text != "Error: the command could not be run. Check it and try again.", text
    allowed = (r"\\fs01\projects", r"\\fs01\clients", r"\\fs01\admin", r"\\fs01\bids", r"\\fs01\restore")
    assert all(path.startswith(allowed) for path in b.live)


def test_a_path_can_be_required_to_be_in_one_particular_job(b):
    admin = r"\\FS01\Admin"
    assert b.check("backup_protects", [[admin, "Files"], [admin, "offsite"]]) is True
    out(b, f"remove source Files {admin}")
    assert b.check("backup_protects", [admin]) is True  # the offsite job still lists it
    assert b.check("backup_protects", [[admin, "Files"]]) is False and b.check("backup_protects", [[admin, "Offsite"]]) is True
    for value in ([[admin, "Nobody"]], [[admin]], [["Admin", "Files"]], [[admin, "Files", "x"]]):
        assert b.valid_check("backup_protects", value) is False and b.check("backup_protects", value) is None


def test_back_in_its_place_does_not_count_a_copy_in_the_restore_area(b):
    wanted = [[FEE, ["P-2"]]]
    assert b.valid_check("backup_in_place", wanted) and b.check("backup_in_place", wanted) is False
    out(b, f"restore P-2 {FEE} to {RESTORE}")
    assert b.check("backup_restored", wanted) is True and b.check("backup_in_place", wanted) is False
    out(b, f"restore P-2 {FEE} to original")
    assert b.check("backup_in_place", wanted) is True
    assert not b.valid_check("backup_in_place", [[TENDER, ["P-2"]]]) and b.check("backup_in_place", [[FEE]]) is None
