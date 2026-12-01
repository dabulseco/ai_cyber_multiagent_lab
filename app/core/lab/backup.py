"""A simulated backup and restore console.

The world file lists the backup jobs, their run history, the restore points with the
files each one holds, and the files on the servers now. A student reads those, checks
that a restore point can be read back, restores files to their place or to a restore
area, and changes or runs a job. The console says what it did and what it replaced,
and never says whether that was the right thing to do. Everything here is
deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import re

from core.lab.network import NAME_RE, ToolResult, _text, clip

MAX_REPOS = 20
MAX_JOBS = 40
MAX_RUNS = 400
MAX_POINTS = 200
MAX_POINT_FILES = 400
MAX_LIVE = 600
MAX_FOLLOWUPS = 20
MAX_MADE = 30  # points a student may make by running jobs
MAX_LIVE_AFTER = 2000
MAX_CHANGES = 100  # the newest are kept
MAX_COMMAND_CHARS = 700
MAX_PATH = 240
MAX_RETENTION = 3650
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
FILE_TIME = "%Y-%m-%d %H:%M"
ID_RE = re.compile(r"[A-Za-z]{1,6}-?\d{1,8}")
PATH_RE = re.compile(r"\\\\[A-Za-z0-9._$-]{1,40}(\\[A-Za-z0-9._$~()#&+,=@-]{1,80}){1,12}")
STATUSES = ("success", "warning", "failed")
POINT_CHECKS = ("backup_verified", "backup_points_kept")
PATH_CHECKS = ("backup_not_overwritten", "backup_protects", "backup_fresh")
RESTORE_CHECKS = ("backup_restored", "backup_in_place")  # in its place or in the restore area; in its place only
CHECKS = RESTORE_CHECKS + PATH_CHECKS + POINT_CHECKS + ("backup_jobs_unchanged",)

HELP_TEXT = (
    "Backup console commands:\n"
    "  show jobs                show job <name>       the backup jobs: what each copies, where to, and how long it is kept\n"
    "  show runs [<job>]        show run <id>         the history of runs, newest first, and one run's log\n"
    "  show points [<job>]      show point <id>       the restore points: each is the files as they were at one backup\n"
    "  list <point> [<path>]                          the files a restore point holds\n"
    "  find <text>                                    every copy of the files whose path holds the text, in each point and now\n"
    "  show live [<path>]                             the files on the servers now\n"
    "  show repos                                     where backups are stored\n"
    "  verify <point>                                 read a restore point back and check every file in it\n"
    "Changes:\n"
    "  restore <point> <path> to original             put a file or a folder back where it was\n"
    "  restore <point> <path> to <folder>             put a copy in the restore area instead\n"
    "  run job <name>                                 back up now\n"
    "  add source <job> <path>  remove source <job> <path>\n"
    "  set retention <job> <days>\n"
    "  enable job <name>        disable job <name>\n"
    "  delete point <id>\n"
    "  help\n"
    "A path looks like \\\\SERVER\\Share\\Folder\\file.ext. A restore replaces a file that is already there.\n"
    "The console shows what the backups hold. What to restore, and from when, is your decision."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = ("Error: restores and changes to jobs are locked until the Fix phase. "
          "You can read everything, and verify a restore point, now.")
ACTED_ON = "Error: restores and jobs can no longer be changed. The Verify step looks at the files as you left them."
DENIED = "Access is denied."
CHANGE_VERBS = ("restore", "run", "add", "remove", "set", "enable", "disable", "delete")


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Job:
    name: str
    sources: List[str]
    repository: str
    schedule: str
    retention_days: int
    enabled: bool = True
    protected: bool = False
    description: str = ""

    def settings(self) -> tuple:
        return (tuple(s.lower() for s in self.sources), self.retention_days, self.enabled)


@dataclass
class Point:
    id: str
    job: str
    time: str
    type: str
    files: Dict[str, dict]  # lower-case path -> {"path", "size", "modified"}
    damaged: List[str] = field(default_factory=list)  # lower-case paths that cannot be read back
    verified: Optional[bool] = None  # None: nobody has checked it
    made_here: bool = False  # made by the student running a job


# ---- small readers ---------------------------------------------------------------------------

def _time(value, label: str, fmt: str = TIME_FORMAT) -> str:
    try:
        if datetime.strptime(value, fmt).strftime(fmt) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"backup: {label} must look like {datetime(2026, 12, 8, 22, 0).strftime(fmt)}") from None
    return value


def _path(value) -> Optional[str]:
    """A UNC path with backslashes and no trailing one, or None when it is not a path this console can use."""
    if not isinstance(value, str) or len(value) > MAX_PATH + 2:
        return None
    text = value.strip().replace("/", "\\")
    text = "\\\\" + text[2:].rstrip("\\") if text.startswith("\\\\") else text
    if len(text) > MAX_PATH or not PATH_RE.fullmatch(text) or any(part in (".", "..") for part in text.split("\\")):
        return None
    return text


def _under(path: str, folder: str) -> bool:
    """Whether a path is the folder or inside it. Both in lower case."""
    return path == folder or path.startswith(folder + "\\")


def _size(kb: int) -> str:
    if kb < 1024:
        return f"{kb} KB"
    if kb < 1024 * 1024:
        return f"{kb / 1024:.1f} MB"
    return f"{kb / 1024 / 1024:.1f} GB"


def _files(n: int) -> str:
    return f"{n} file" + ("" if n == 1 else "s")


def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(str(row[i])) for row in [header] + rows) for i in range(len(header))]
    return "\n".join("  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip() for row in [header] + rows)


def _file(raw, label: str) -> dict:
    path = _path(raw.get("path")) if isinstance(raw, dict) else None
    if path is None or type(raw.get("size")) is not int or not 0 <= raw["size"] <= 10 ** 9:
        raise ValueError(f"backup: {label}: every file needs a path such as \\\\SERVER\\Share\\file.ext, without spaces, and a size in KB")
    return {"path": path, "size": raw["size"], "modified": _time(raw.get("modified"), f"{label}: a file's modified time", FILE_TIME)}


def _file_set(raw, most: int, label: str) -> Dict[str, dict]:
    if not isinstance(raw, list) or len(raw) > most:
        raise ValueError(f"backup: {label} must be a list of at most {most} files")
    found: Dict[str, dict] = {}
    for item in raw:
        entry = _file(item, label)
        if entry["path"].lower() in found:
            raise ValueError(f"backup: {label}: the path {entry['path']} is listed more than once")
        found[entry["path"].lower()] = entry
    return found


def _version(entry: Optional[dict]) -> Optional[tuple]:
    return (entry["size"], entry["modified"]) if entry else None


class Backups:
    def __init__(self):
        self.now = ""
        self.repositories: List[dict] = []
        self.jobs: List[Job] = []
        self.runs: List[dict] = []
        self.points: List[Point] = []
        self.live: Dict[str, dict] = {}
        self.restore_to: List[str] = []
        self.changes: List[dict] = []
        self.followups_revealed = False
        self._followups: List[dict] = []
        self._loaded_live: Dict[str, tuple] = {}
        self._loaded_jobs: Dict[str, tuple] = {}
        self._loaded_points: Dict[str, Point] = {}
        self._copies: Dict[str, List[str]] = {}  # a file's own path -> the places in the restore area a restore wrote it to
        self._verified_first: Optional[List[str]] = None  # the points that had been read back when the Verify step began
        self._made = 0

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "Backups":
        if not isinstance(spec, dict):
            raise ValueError("the backup section must be a set of named parts")
        self = cls()
        self.now = _time(spec.get("now"), "now")
        for name, most in (("repositories", MAX_REPOS), ("jobs", MAX_JOBS)):
            if not isinstance(spec.get(name), list) or not 1 <= len(spec[name]) <= most:
                raise ValueError(f"the backup section needs one to {most} {name}")
        for raw in spec["repositories"]:
            self.repositories.append(self._repository(raw))
        for raw in spec["jobs"]:
            self.jobs.append(self._job(raw))
        runs, points = spec.get("runs", []), spec.get("points", [])
        if not isinstance(runs, list) or len(runs) > MAX_RUNS or not isinstance(points, list) or len(points) > MAX_POINTS:
            raise ValueError(f"backup: runs and points must be lists, of at most {MAX_RUNS} runs and {MAX_POINTS} points")
        for raw in runs:
            self.runs.append(self._run(raw))
        for raw in points:
            self.points.append(self._point(raw))
        self.live = _file_set(spec.get("live"), MAX_LIVE, "live")
        targets = spec.get("restore_to", [])
        if not isinstance(targets, list) or len(targets) > 5 or None in [_path(t) for t in targets]:
            raise ValueError("backup: restore_to must be a list of at most five folders such as \\\\SERVER\\Restore")
        self.restore_to = [_path(t) for t in targets]
        self._loaded_live = {key: _version(entry) for key, entry in self.live.items()}
        self._loaded_jobs = {job.name: job.settings() for job in self.jobs}
        self._loaded_points = {point.id: point for point in self.points}
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"backup: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        return self

    def _repository(self, raw) -> dict:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("backup: every repository needs a name without spaces")
        capacity, used = raw.get("capacity_gb"), raw.get("used_gb", 0)
        if (self.repository(raw["name"]) is not None or raw.get("kind") not in ("local", "offsite")
                or type(capacity) not in (int, float) or type(used) not in (int, float) or not 0 < capacity <= 10 ** 7 or not 0 <= used <= capacity):
            raise ValueError(f"backup: repository '{raw['name']}' needs a name used once, a kind (local or offsite) and sizes that fit")
        return {"name": raw["name"], "kind": raw["kind"], "location": _text(raw.get("location"), 80), "capacity_gb": capacity,
                "used_gb": used, "immutable": raw.get("immutable") is True}

    def _job(self, raw) -> Job:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("backup: every job needs a name without spaces")
        sources, days = raw.get("sources"), raw.get("retention_days")
        if (self.job(raw["name"]) is not None or self.repository(raw.get("repository")) is None or not isinstance(sources, list)
                or not 1 <= len(sources) <= 20 or None in [_path(s) for s in sources]
                or len({_path(s).lower() for s in sources}) != len(sources) or type(days) is not int or not 1 <= days <= MAX_RETENTION):
            raise ValueError(f"backup: job '{raw['name']}' needs a name used once, a repository, sources that are paths, and days to keep")
        return Job(name=raw["name"], sources=[_path(s) for s in sources], repository=self.repository(raw["repository"])["name"],
                   schedule=_text(raw.get("schedule"), 60) or "manual", retention_days=days, enabled=raw.get("enabled", True) is True,
                   protected=raw.get("protected") is True, description=_text(raw.get("description"), 200))

    def _run(self, raw) -> dict:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
            raise ValueError("backup: every run needs an id such as R-104")
        rid, log, files = raw["id"].upper(), raw.get("log", []), raw.get("files", 0)
        if (self.run(rid) is not None or self.job(raw.get("job")) is None or raw.get("status") not in STATUSES
                or not isinstance(log, list) or len(log) > 40 or type(files) is not int or files < 0):
            raise ValueError(f"backup: run '{rid}' needs an id used once, a job, a status and a log that is a list")
        start, end = _time(raw.get("start"), f"run '{rid}': start"), _time(raw.get("end"), f"run '{rid}': end")
        return {"id": rid, "job": self.job(raw["job"]).name, "start": start, "end": end, "status": raw["status"], "files": files,
                "message": _text(raw.get("message"), 200), "log": [_text(line, 200) for line in log]}

    def _point(self, raw) -> Point:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
            raise ValueError("backup: every restore point needs an id such as P-0412")
        pid = raw["id"].upper()
        if self.point(pid) is not None or self.job(raw.get("job")) is None or raw.get("type") not in ("full", "incremental"):
            raise ValueError(f"backup: restore point '{pid}' needs an id used once, a job, and a type (full or incremental)")
        files = _file_set(raw.get("files"), MAX_POINT_FILES, f"restore point '{pid}'")
        damaged = raw.get("damaged", [])
        if not isinstance(damaged, list) or None in [_path(d) for d in damaged] or any(_path(d).lower() not in files for d in damaged):
            raise ValueError(f"backup: restore point '{pid}': 'damaged' must list files the point holds")
        verified = raw.get("verified")
        if verified not in (None, True) or (verified and damaged):
            raise ValueError(f"backup: restore point '{pid}': 'verified' can be true only for a point with no damaged file")
        return Point(id=pid, job=self.job(raw["job"]).name, time=_time(raw.get("time"), f"restore point '{pid}': time"), type=raw["type"],
                     files=files, damaged=[_path(d).lower() for d in damaged], verified=verified)

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("backup: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("backup: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not self.valid_check(name, value):
                raise ValueError(f"backup: a follow-up uses the check '{str(name)[:40]}' in a way this section cannot read")
            parsed.append((kind == "met", name, value))
        run = self._run(raw.get("run"))
        if any(item["run"]["id"] == run["id"] for item in self._followups):
            raise ValueError(f"backup: the follow-up run id '{run['id']}' is used more than once")
        return {"when": parsed, "run": run}

    # ---- lookups ----------------------------------------------------------------------

    def repository(self, name) -> Optional[dict]:
        return next((r for r in self.repositories if isinstance(name, str) and r["name"].lower() == name.lower()), None)

    def job(self, name) -> Optional[Job]:
        return next((j for j in self.jobs if isinstance(name, str) and j.name.lower() == name.lower()), None)

    def run(self, rid) -> Optional[dict]:
        return next((r for r in self.runs if isinstance(rid, str) and r["id"] == rid.upper()), None)

    def point(self, pid) -> Optional[Point]:
        return next((p for p in self.points if isinstance(pid, str) and p.id == pid.upper()), None)

    def _covering(self, path: str, only: Optional[str] = None) -> Optional[Job]:
        """An enabled job whose sources hold this path. With a job's name, only that job counts."""
        return next((j for j in self.jobs if j.enabled and (only is None or j.name.lower() == only.lower())
                     and any(_under(path, s.lower()) for s in j.sources)), None)

    @staticmethod
    def _covered(entry) -> tuple:
        """A backup_protects entry is a path, or [path, job] when one particular job has to hold it."""
        return (entry, None) if isinstance(entry, str) else (entry[0], entry[1])

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in POINT_CHECKS:
            return all(isinstance(entry, str) and entry.upper() in self._loaded_points for entry in value)
        if name == "backup_jobs_unchanged":
            return all(self.job(entry) is not None for entry in value)
        if name == "backup_protects":
            return all(_path(entry) is not None if isinstance(entry, str) else
                       isinstance(entry, (list, tuple)) and len(entry) == 2 and _path(entry[0]) is not None and self.job(entry[1]) is not None
                       for entry in value)
        if name in PATH_CHECKS:
            if None in [_path(entry) for entry in value]:
                return False
            return name != "backup_not_overwritten" or all(
                any(_under(key, _path(entry).lower()) for key in self._loaded_live) for entry in value)
        for entry in value:
            if (not isinstance(entry, (list, tuple)) or len(entry) != 2 or _path(entry[0]) is None or not isinstance(entry[1], list)
                    or not entry[1] or not all(isinstance(p, str) and p.upper() in self._loaded_points for p in entry[1])):
                return False
            if not any(_under(key, _path(entry[0]).lower()) for key in self._loaded_points[entry[1][0].upper()].files):
                return False
        return True

    def check(self, name, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name in RESTORE_CHECKS:
            return all(self._restored(_path(path).lower(), [self._loaded_points[p.upper()] for p in points], name == "backup_restored")
                       for path, points in value)
        if name == "backup_not_overwritten":
            return all(_version(self.live.get(key)) == version for entry in value
                       for key, version in self._loaded_live.items() if _under(key, _path(entry).lower()))
        if name == "backup_protects":
            return all(self._covering(_path(path).lower(), job) is not None for path, job in map(self._covered, value))
        if name == "backup_fresh":
            return all(any(p.made_here and any(_under(key, _path(entry).lower()) for key in p.files) for p in self.points)
                       for entry in value)
        if name == "backup_verified":  # read back before the work was handed over, not afterwards
            if self._verified_first is not None:
                return all(entry.upper() in self._verified_first for entry in value)
            return all(self.point(entry) is not None and self.point(entry).verified is True for entry in value)
        if name == "backup_points_kept":
            return all(self.point(entry) is not None for entry in value)
        return all(self.job(entry).settings() == self._loaded_jobs[self.job(entry).name] for entry in value)

    def _restored(self, folder: str, points: List[Point], copies: bool) -> bool:
        """Every file the first point holds under the path is back, in a version one of the points holds.

        With copies, a file written to the restore area counts as back; without, only one in its own place does.
        """
        for key in [k for k in points[0].files if _under(k, folder)]:
            good = {_version(p.files[key]) for p in points if key in p.files}
            places = [key] + (self._copies.get(key, []) if copies else [])
            if not any(_version(self.live.get(place)) in good for place in places):
                return False
        return True

    def reveal_followups(self) -> int:
        """Add the runs that follow from what the student left. Happens once, and ends changes."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        self._verified_first = [p.id for p in self.points if p.verified is True]
        due = [item for item in self._followups
               if all((self.check(name, value) is True) == wanted for wanted, name, value in item["when"])]
        for item in due:
            if self.run(item["run"]["id"]) is None:
                self.runs.append(dict(item["run"]))
        return len(due)

    def record(self, action: str, detail: str) -> None:
        row = {"action": action, "detail": detail}
        if action == "verify" and row in self.changes:
            return  # reading the same point back again adds nothing to the record
        self.changes.append(row)
        del self.changes[:-MAX_CHANGES]

    def snapshot(self) -> List[dict]:
        return [dict(row) for row in self.changes]


# ---- reading ---------------------------------------------------------------------------------

def _need_job(b: Backups, text: str) -> Job:
    found = b.job(text)
    if found is None:
        raise _Mistake(f"Error: no job named {_text(text, 40)}. See 'show jobs'.")
    return found


def _need_point(b: Backups, text: str) -> Point:
    found = b.point(text)
    if found is None:
        raise _Mistake(f"Error: no restore point with id {_text(text, 20)}. See 'show points'.")
    return found


def _need_path(text: str) -> str:
    path = _path(text)
    if path is None:
        raise _Mistake(f"Error: {_text(text, 80)} is not a path this console can use. A path looks like \\\\SERVER\\Share\\Folder\\file.ext, "
                       "with no spaces.")
    return path


def _last_run(b: Backups, job: Job) -> Optional[dict]:
    runs = [r for r in b.runs if r["job"] == job.name]
    return max(runs, key=lambda r: (r["start"], r["id"])) if runs else None


def _checked(point: Point) -> str:
    return {None: "not checked", True: "ok", False: "errors"}[point.verified]


def _file_rows(entries: List[dict]) -> List[tuple]:
    return [(_size(e["size"]), e["modified"], e["path"]) for e in sorted(entries, key=lambda e: e["path"].lower())]


def _show(b: Backups, words: List[str], raw: List[str]) -> ToolResult:
    what = words[1] if len(words) > 1 else ""
    if words[1:] == ["jobs"]:
        rows = []
        for job in b.jobs:
            last = _last_run(b, job)
            rows.append((job.name, job.repository, job.schedule, f"{job.retention_days} days", "enabled" if job.enabled else "disabled",
                         f"{last['start']} {last['status']}" if last else "never"))
        return ToolResult(True, clip(_table(("JOB", "STORED IN", "SCHEDULE", "KEPT FOR", "STATE", "LAST RUN"), rows)), count=len(rows))
    if what == "job" and len(words) == 3:
        job, last = _need_job(b, raw[2]), None
        last = _last_run(b, job)
        lines = [f"Job {job.name}   [{'enabled' if job.enabled else 'disabled'}]", f"  Description: {job.description or '(none)'}",
                 "  Backs up:"] + [f"    {source}" for source in job.sources]
        lines += [f"  Stored in:   {job.repository}", f"  Schedule:    {job.schedule}", f"  Kept for:    {job.retention_days} days",
                  f"  Last run:    {last['id']}  {last['start']}  {last['status']}" if last else "  Last run:    never",
                  f"  Restore points: {sum(1 for p in b.points if p.job == job.name)}"]
        return ToolResult(True, "\n".join(lines), count=1)
    if what == "runs" and len(words) in (2, 3):
        job = _need_job(b, raw[2]) if len(words) == 3 else None
        runs = sorted((r for r in b.runs if job is None or r["job"] == job.name), key=lambda r: (r["start"], r["id"]), reverse=True)
        if not runs:
            return ToolResult(True, "No runs.")
        rows = [(r["id"], r["job"], r["start"], r["end"], r["status"], str(r["files"]), r["message"] or "-") for r in runs]
        return ToolResult(True, clip(_table(("RUN", "JOB", "START", "END", "STATUS", "FILES", "MESSAGE"), rows)), count=len(rows))
    if what == "run" and len(words) == 3:
        found = b.run(raw[2])
        if found is None:
            raise _Mistake(f"Error: no run with id {_text(raw[2], 20)}. See 'show runs'.")
        lines = [f"Run {found['id']}   job {found['job']}   [{found['status']}]", f"  Start:   {found['start']}", f"  End:     {found['end']}",
                 f"  Files:   {found['files']}", f"  Message: {found['message'] or '(none)'}", "  Log:"]
        lines += [f"    {line}" for line in found["log"]] or ["    (nothing more was recorded)"]
        return ToolResult(True, clip("\n".join(lines)), count=1)
    if what == "points" and len(words) in (2, 3):
        job = _need_job(b, raw[2]) if len(words) == 3 else None
        points = sorted((p for p in b.points if job is None or p.job == job.name), key=lambda p: (p.time, p.id))
        if not points:
            return ToolResult(True, "No restore points.")
        rows = [(p.id, p.job, p.time, p.type, str(len(p.files)), _size(sum(e["size"] for e in p.files.values())), _checked(p))
                for p in points]
        return ToolResult(True, clip(_table(("POINT", "JOB", "TAKEN", "TYPE", "FILES", "SIZE", "READ BACK"), rows)), count=len(rows))
    if what == "point" and len(words) == 3:
        p = _need_point(b, raw[2])
        lines = [f"Restore point {p.id}   job {p.job}   {p.type}", f"  Taken:      {p.time}", f"  Stored in:  {b.job(p.job).repository}",
                 f"  Holds:      {_files(len(p.files))}, {_size(sum(e['size'] for e in p.files.values()))}",
                 f"  Read back:  {_checked(p)}"]
        if p.verified is False:
            lines += ["  Could not be read:"] + [f"    {p.files[key]['path']}" for key in p.damaged]
        return ToolResult(True, "\n".join(lines), count=1)
    if what == "live" and len(words) in (2, 3):
        folder = _need_path(raw[2]).lower() if len(words) == 3 else None
        entries = [e for key, e in b.live.items() if folder is None or _under(key, folder)]
        if not entries:
            return ToolResult(True, "No files there now.")
        return ToolResult(True, clip(_table(("SIZE", "MODIFIED", "PATH"), _file_rows(entries))), count=len(entries))
    if words[1:] == ["repos"]:
        rows = [(r["name"], r["kind"], r["location"] or "-", f"{r['used_gb']:g} of {r['capacity_gb']:g} GB",
                 "restore points cannot be deleted" if r["immutable"] else "restore points can be deleted") for r in b.repositories]
        return ToolResult(True, _table(("REPOSITORY", "KIND", "WHERE", "USED", "DELETING"), rows), count=len(rows))
    usage = {"job": "show job <name>", "runs": "show runs [<job>]", "run": "show run <id>", "points": "show points [<job>]",
             "point": "show point <id>", "live": "show live [<path>]"}.get(what)
    if usage:
        raise _Mistake(f"Error: Usage: {usage}")
    return ToolResult(False, UNKNOWN_COMMAND)


def _list(b: Backups, raw: List[str]) -> ToolResult:
    if len(raw) not in (2, 3):
        raise _Mistake("Error: Usage: list <point> [<path>]")
    p = _need_point(b, raw[1])
    folder = _need_path(raw[2]).lower() if len(raw) == 3 else None
    entries = [e for key, e in p.files.items() if folder is None or _under(key, folder)]
    if not entries:
        return ToolResult(True, f"No files under that path in {p.id}.")
    return ToolResult(True, clip(f"Restore point {p.id}, taken {p.time}\n" + _table(("SIZE", "MODIFIED", "PATH"), _file_rows(entries))),
                      count=len(entries))


def _find(b: Backups, raw: List[str]) -> ToolResult:
    text = raw[1].lower().replace("/", "\\") if len(raw) == 2 else ""
    if not 3 <= len(text) <= 120:
        raise _Mistake("Error: Usage: find <text>   Give at least three characters of a file's name or path.")
    rows = []
    for p in sorted(b.points, key=lambda p: (p.time, p.id)):
        rows += [(p.id, p.time, _size(e["size"]), e["modified"], e["path"]) for key, e in sorted(p.files.items()) if text in key]
    rows += [("now", "on the server", _size(e["size"]), e["modified"], e["path"]) for key, e in sorted(b.live.items()) if text in key]
    if not rows:
        return ToolResult(True, "No file with that in its path, in any restore point or on the servers now.")
    return ToolResult(True, clip(_table(("WHERE", "TAKEN", "SIZE", "MODIFIED", "PATH"), rows)), count=len(rows))


def _verify(b: Backups, raw: List[str]) -> ToolResult:
    if len(raw) != 2:
        raise _Mistake("Error: Usage: verify <point>")
    p = _need_point(b, raw[1])
    total, bad = len(p.files), len(p.damaged)
    p.verified = bad == 0
    lines = [f"Verifying {p.id} ({p.job}, {p.time}):", f"  {total - bad} of {_files(total)} read back and matched."]
    if bad:
        lines += [f"  {_files(bad)} could not be read:"] + [f"    {p.files[key]['path']}" for key in p.damaged]
    b.record("verify", f"{p.id}: {total - bad} of {_files(total)} read back")
    return ToolResult(True, clip("\n".join(lines)), count=1, delta={"verified": p.id, "unreadable": bad})


# ---- changes -----------------------------------------------------------------------------------

def _restore(b: Backups, raw: List[str]) -> ToolResult:
    usage = "Error: Usage: restore <point> <path> to original   or   restore <point> <path> to <folder in the restore area>"
    if len(raw) != 5 or raw[3].lower() != "to":
        raise _Mistake(usage)
    p, source = _need_point(b, raw[1]), _need_path(raw[2])
    keys = sorted(key for key in p.files if _under(key, source.lower()))
    if not keys:
        raise _Mistake(f"Error: restore point {p.id} holds no file or folder at {source}. Use 'list {p.id}' to see what it holds.")
    shown = p.files[keys[0]]["path"][: len(source)]  # the path as the backup wrote it, whatever case was typed
    if raw[4].lower() == "original":
        target, to = None, "original"
    else:
        typed = _need_path(raw[4])
        root = next((r for r in b.restore_to if _under(typed.lower(), r.lower())), None)
        if root is None:
            where = " or ".join(b.restore_to) or "(this organisation has no restore area)"
            raise _Mistake(f"Error: a restore can write to the original place, or to a folder under {where}. Nowhere else.")
        target = to = root + typed[len(root):]
    parent = source.rsplit("\\", 1)[0]
    plan = []  # (where to write, the file from the point)
    for key in keys:
        entry = p.files[key]
        place = entry["path"] if target is None else target + entry["path"][len(parent):]
        if len(place) > MAX_PATH:
            raise _Mistake("Error: the path that restore would write is too long. Choose a shorter folder.")
        plan.append((place, key, entry))
    readable = [item for item in plan if item[1] not in p.damaged]
    if len(set(b.live) | {place.lower() for place, _, _ in readable}) > MAX_LIVE_AFTER:
        raise _Mistake("Error: the server has no room for that many more files.")
    replaced = newer = 0
    for place, key, entry in readable:
        there = b.live.get(place.lower())
        if there is not None:
            replaced += 1
            newer += there["modified"] > entry["modified"]
        b.live[place.lower()] = {"path": place, "size": entry["size"], "modified": entry["modified"]}
        if target is not None and place.lower() not in b._copies.setdefault(key, []):
            b._copies[key].append(place.lower())
    unreadable = [entry["path"] for _, key, entry in plan if key in p.damaged]
    lines = [f"Restore from {p.id} ({p.job}, {p.time}) to {'the original place' if target is None else to}:",
             f"  {_files(len(readable))} written. {replaced} replaced a file that was there."]
    if newer:
        lines.append(f"  {newer} of the replaced files {'was' if newer == 1 else 'were'} newer than the copy written over "
                     f"{'it' if newer == 1 else 'them'}.")
    if unreadable:
        lines += [f"  {_files(len(unreadable))} could not be read from the restore point and {'was' if len(unreadable) == 1 else 'were'} "
                  "not written:"] + [f"    {path}" for path in unreadable]
    detail = f"{p.id} {shown} to {to}: {len(readable)} written, {replaced} replaced, {newer} of those newer"
    b.record("restore", detail + (f", {len(unreadable)} unreadable" if unreadable else ""))
    delta = {"restored": p.id, "path": shown, "to": to, "files": len(readable), "replaced": replaced, "newer_replaced": newer}
    if unreadable:
        delta["unreadable"] = len(unreadable)
    return ToolResult(True, clip("\n".join(lines)), count=1, delta=delta)


def _next_id(ids: List[str], fallback: str) -> str:
    """The next id after the highest one that shares the newest id's letters: P-0412 gives P-0413."""
    if not ids:
        return fallback
    head = re.match(r"[A-Za-z]+-?", ids[-1]).group(0)
    numbers = [i[len(head):] for i in ids if i.startswith(head) and i[len(head):].isdigit()]
    width = max(len(n) for n in numbers)
    return f"{head}{max(int(n) for n in numbers) + 1:0{width}d}"


def _run_job(b: Backups, raw: List[str]) -> ToolResult:
    if len(raw) != 3 or raw[1].lower() != "job":
        raise _Mistake("Error: Usage: run job <name>")
    job = _need_job(b, raw[2])
    if job.protected:
        raise _Mistake(DENIED)
    if not job.enabled:
        raise _Mistake(f"Error: job {job.name} is disabled. A disabled job does not run.")
    if b._made >= MAX_MADE:
        raise _Mistake(f"Error: {MAX_MADE} backups have been run by hand in this session, which is the most it allows.")
    b._made += 1
    files = {key: dict(entry) for key, entry in b.live.items() if any(_under(key, s.lower()) for s in job.sources)}
    repo = b.repository(job.repository)
    size_gb = sum(e["size"] for e in files.values()) / 1024 / 1024
    rid = _next_id([r["id"] for r in sorted(b.runs, key=lambda r: (r["start"], r["id"]))], "R-1")
    run = {"id": rid, "job": job.name, "start": b.now, "end": b.now, "status": "success", "files": len(files),
           "message": f"run by hand: {_files(len(files))}", "log": []}
    if repo["used_gb"] + size_gb > repo["capacity_gb"]:
        run.update(status="failed", files=0, message=f"run by hand: no room left in {repo['name']}")
        b.runs.append(run)
        b.record("run job", f"{job.name}: failed, no room left in {repo['name']}")
        return ToolResult(True, f"Job {job.name}: run {rid} failed. There is no room left in {repo['name']}.", count=1,
                          delta={"ran": job.name, "run": rid, "failed": True})
    mine = [p.id for p in sorted(b.points, key=lambda p: (p.time, p.id)) if p.job == job.name]
    # Numbered after every point there has ever been, deleted ones included, in the style of this job's newest point.
    pid = _next_id(sorted(set(b._loaded_points) | {p.id for p in b.points}) + [mine[-1] if mine else "P-0"], "P-1")
    repo["used_gb"] = round(repo["used_gb"] + size_gb, 3)
    b.runs.append(run)
    b.points.append(Point(id=pid, job=job.name, time=b.now, type="incremental", files=files, made_here=True))
    b.record("run job", f"{job.name}: restore point {pid}, {_files(len(files))}")
    return ToolResult(True, f"Job {job.name}: run {rid} finished. Restore point {pid} holds {_files(len(files))}.", count=1,
                      delta={"ran": job.name, "point": pid, "run": rid, "files": len(files)})


def _job_change(b: Backups, words: List[str], raw: List[str]) -> ToolResult:
    verb = " ".join(words[:2])
    usage = {"add source": "add source <job> <path>", "remove source": "remove source <job> <path>",
             "set retention": "set retention <job> <days>", "enable job": "enable job <name>", "disable job": "disable job <name>"}[verb]
    if len(raw) != (3 if words[1] == "job" else 4):
        raise _Mistake(f"Error: Usage: {usage}")
    job = _need_job(b, raw[2])
    if job.protected:
        raise _Mistake(DENIED)
    if words[1] == "job":
        if job.enabled == (words[0] == "enable"):
            raise _Mistake(f"Error: job {job.name} is already {words[0]}d.")
        job.enabled = words[0] == "enable"
        b.record(verb, job.name)
        return ToolResult(True, f"Job {job.name}: {words[0]}d.", count=1, delta={"job": job.name, "enabled": job.enabled})
    if verb == "set retention":
        days = int(raw[3]) if raw[3].isascii() and raw[3].isdigit() and len(raw[3]) <= 5 else 0
        if not 1 <= days <= MAX_RETENTION:
            raise _Mistake(f"Error: Usage: {usage}   The days must be a number from 1 to {MAX_RETENTION}.")
        job.retention_days = days
        b.record(verb, f"{job.name}: {days} days")
        return ToolResult(True, f"Job {job.name}: restore points will be kept for {days} days.", count=1,
                          delta={"job": job.name, "retention_days": days})
    path = _need_path(raw[3])
    if verb == "add source":
        covering = next((s for s in job.sources if _under(path.lower(), s.lower())), None)
        if covering is not None:
            raise _Mistake(f"Error: job {job.name} already backs up {covering}, which holds that path.")
        held = [e["path"] for key, e in sorted(b.live.items()) if _under(key, path.lower())]
        if not held:
            raise _Mistake(f"Error: there is nothing at {path} on the servers. See 'show live'.")
        if len(job.sources) >= 20:
            raise _Mistake("Error: this job already has 20 sources, which is the most it can hold.")
        path = held[0][: len(path)]
        job.sources = [s for s in job.sources if not _under(s.lower(), path.lower())] + [path]
        b.record(verb, f"{job.name}: {path}")
        return ToolResult(True, f"Job {job.name}: {path} will be backed up from the next run.", count=1,
                          delta={"job": job.name, "source_added": path})
    found = next((s for s in job.sources if s.lower() == path.lower()), None)
    if found is None:
        raise _Mistake(f"Error: job {job.name} has no source written that way. See 'show job {job.name}'.")
    if len(job.sources) == 1:
        raise _Mistake(f"Error: that is the only thing job {job.name} backs up. A job needs at least one source.")
    job.sources.remove(found)
    b.record(verb, f"{job.name}: {found}")
    return ToolResult(True, f"Job {job.name}: {found} will no longer be backed up.", count=1, delta={"job": job.name, "source_removed": found})


def _delete_point(b: Backups, raw: List[str]) -> ToolResult:
    if len(raw) != 3 or raw[1].lower() != "point":
        raise _Mistake("Error: Usage: delete point <id>")
    p = _need_point(b, raw[2])
    repo = b.repository(b.job(p.job).repository)
    if repo["immutable"]:
        raise _Mistake(f"Error: restore points in {repo['name']} cannot be deleted. The repository is set to keep them.")
    b.points.remove(p)
    b.record("delete point", f"{p.id} ({p.job}, {p.time})")
    return ToolResult(True, f"Restore point {p.id} deleted. It cannot be brought back.", count=1, delta={"deleted": p.id})


def _change(b: Backups, words: List[str], raw: List[str]) -> ToolResult:
    if words[0] == "restore":
        return _restore(b, raw)
    if words[0] == "run":
        return _run_job(b, raw)
    if words[0] == "delete":
        return _delete_point(b, raw)
    if " ".join(words[:2]) in ("add source", "remove source", "set retention", "enable job", "disable job"):
        return _job_change(b, words, raw)
    return ToolResult(False, UNKNOWN_COMMAND)


def run_backup(text: str, backups: Backups, changes_allowed: bool = True) -> ToolResult:
    """Run one backup console command. Never raises on student input."""
    try:
        if not isinstance(text, str) or len(text) > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        raw = text.split()
        words = [word.lower() for word in raw]
        if not words:
            return ToolResult(False, UNKNOWN_COMMAND)
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words[0] == "show":
            return _show(backups, words, raw)
        if words[0] == "list":
            return _list(backups, raw)
        if words[0] == "find":
            return _find(backups, raw)
        if words[0] == "verify":
            return _verify(backups, raw)
        if words[0] in CHANGE_VERBS:
            if backups.followups_revealed:
                return ToolResult(False, ACTED_ON)
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _change(backups, words, raw)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 500))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
