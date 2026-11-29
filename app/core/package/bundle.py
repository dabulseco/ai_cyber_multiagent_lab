"""The content package: one file an instructor gives to students.

It holds the chosen exercises, their worlds, the tutor's knowledge-base documents
and the class settings, with a manifest of file hashes. Reading a package checks
everything; installing changes nothing until every check has passed, and puts
everything back if a file cannot be replaced part-way through.

The fingerprint tells an instructor which content a session ran under. It is not
a signature: it does not prove who made a package.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile

from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.world import World
from core.package.rubric_edit import HISTORY_DIR
from core.package.settings import SETTINGS_FILE, LabSettings, from_dict, load_settings, to_dict

FORMAT = 1
KB_DIR = "kb_instructor"
PACKAGE_HISTORY_DIR = "_package_history"
BUILT_FILE = "built_packages.json"
MAX_FILES = 500
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_NAME_CHARS = 120
MANIFEST = "manifest.json"
SETTINGS = "settings.json"
KB_SUFFIXES = (".txt", ".md", ".pdf", ".docx", ".csv", ".json", ".log")
WORLD_SUFFIXES = (".json", ".csv")

_NAME_RE = re.compile(
    r"settings\.json|exercises/[A-Za-z0-9_-]+\.json|worlds/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+|kb/[A-Za-z0-9_.-]+"
)
_PLAIN_FILE_RE = re.compile(r"[A-Za-z0-9_.-]+")
_ID_RE = re.compile(r"[A-Za-z0-9_-]+")
_SAFE_TITLE_RE = re.compile(r"[^A-Za-z0-9_-]+")
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"COM{n}" for n in range(1, 10)} | {f"LPT{n}" for n in range(1, 10)}


@dataclass
class PackageInfo:
    title: str
    created: str
    package_hash: str
    exercise_ids: List[str]
    kb_files: List[str]
    settings: LabSettings
    files: Dict[str, bytes] = field(repr=False, default_factory=dict)


@dataclass
class InstallResult:
    title: str
    package_hash: str
    exercise_ids: List[str]
    kb_files: List[str]
    replaced: List[str]


def name_is_allowed(name: str) -> bool:
    """True for a file name that may go in a package and is safe to create on any student computer."""
    if not isinstance(name, str) or len(name) > MAX_NAME_CHARS or not _NAME_RE.fullmatch(name) or ".." in name:
        return False
    for part in name.split("/"):
        # Windows treats these names as devices, and drops a trailing dot.
        if part.startswith(".") or part.endswith(".") or part.split(".")[0].upper() in _RESERVED:
            return False
    lowered = name.lower()
    if name.startswith("kb/"):
        return lowered.endswith(KB_SUFFIXES)
    if name.startswith("worlds/"):
        return lowered.endswith(WORLD_SUFFIXES)
    return True


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def package_hash_of(file_hashes: Dict[str, str]) -> str:
    lines = "\n".join(f"{name}:{file_hashes[name]}" for name in sorted(file_hashes))
    return _sha(lines.encode("utf-8"))


def _offers_something(tracks: List[str], settings: LabSettings) -> bool:
    return settings.track == "both" or any(track == settings.track for track in tracks)


# ---- build --------------------------------------------------------------------------

def build_package(
    project_root: Path,
    exercise_ids: List[str],
    settings: LabSettings,
    out_dir: Path,
    title: str,
    now: Callable[[], datetime] = datetime.now,
) -> Path:
    project_root = Path(project_root)
    exercise_dir = project_root / "data" / "exercises"
    if not exercise_ids:
        raise ValueError("Choose at least one exercise for the package.")
    wanted: List[str] = []
    for exercise_id in exercise_ids:
        path = exercise_dir / f"{exercise_id}.json"
        if not _ID_RE.fullmatch(exercise_id or "") or not path.is_file():
            raise ValueError(f"Exercise '{exercise_id}' is not installed on this computer.")
        exercise = load_exercise(path)
        for needed in (exercise.prerequisite, exercise_id):
            if needed and needed not in wanted:
                if not (exercise_dir / f"{needed}.json").is_file():
                    raise ValueError(f"Exercise '{exercise_id}' needs '{needed}', which is not installed on this computer.")
                wanted.append(needed)

    files: Dict[str, bytes] = {}
    tracks: List[str] = []
    for exercise_id in wanted:
        path = exercise_dir / f"{exercise_id}.json"
        files[f"exercises/{exercise_id}.json"] = path.read_bytes()
        exercise = load_exercise(path)
        tracks.append(exercise.track)
        world_dir = project_root / "data" / "worlds" / exercise.world
        if not world_dir.is_dir():
            raise ValueError(f"The world '{exercise.world}' for exercise '{exercise_id}' is missing.")
        for item in sorted(world_dir.iterdir()):
            if item.is_file():
                files[f"worlds/{exercise.world}/{item.name}"] = item.read_bytes()
    if not _offers_something(tracks, settings):
        raise ValueError(
            f"None of the chosen exercises is on the '{settings.track}' track set in the class settings, "
            "so students would be offered nothing. Change the track or the exercises."
        )
    kb_dir = project_root / KB_DIR
    for item in sorted(kb_dir.iterdir()) if kb_dir.is_dir() else []:
        if item.is_file():
            files[f"kb/{item.name}"] = item.read_bytes()

    title = (title or "").strip()[:80] or "Class package"
    packed = LabSettings(**{**settings.__dict__, "title": title, "exercise_ids": list(wanted), "package_hash": None})
    files[SETTINGS] = json.dumps(to_dict(packed), indent=2, ensure_ascii=False).encode("utf-8")

    for name, data in files.items():
        if not name_is_allowed(name):
            raise ValueError(
                f"The file '{name}' cannot go in a package. Use letters, digits, '.', '-' and '_' in the name, "
                f"and one of these kinds for documents: {', '.join(KB_SUFFIXES)}."
            )
        if len(data) > MAX_FILE_BYTES:
            raise ValueError(f"The file '{name}' is too large for a package.")
    if len(files) > MAX_FILES or sum(len(d) for d in files.values()) > MAX_TOTAL_BYTES:
        raise ValueError("The package would be too large.")

    hashes = {name: _sha(data) for name, data in files.items()}
    created = now()
    manifest = {
        "format": FORMAT, "title": title, "created": created.isoformat(timespec="seconds"),
        "exercise_ids": wanted, "files": hashes, "package_hash": package_hash_of(hashes),
    }
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_title = _SAFE_TITLE_RE.sub("_", title).strip("_")[:40] or "class"
    out = out_dir / f"{safe_title}_{created.strftime('%Y%m%d-%H%M')}.labpkg.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(MANIFEST, json.dumps(manifest, indent=2, ensure_ascii=False))
        for name in sorted(files):
            zf.writestr(name, files[name])
    _remember_built(project_root, manifest)
    return out


def built_packages(project_root: Path) -> List[dict]:
    """Packages built on this computer: {"package_hash", "title", "created"}, oldest first."""
    try:
        data = json.loads((Path(project_root) / "data" / BUILT_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [p for p in data if isinstance(p, dict) and isinstance(p.get("package_hash"), str)] if isinstance(data, list) else []


def _remember_built(project_root: Path, manifest: dict) -> None:
    known = built_packages(project_root)
    if any(p["package_hash"] == manifest["package_hash"] for p in known):
        return
    known.append({"package_hash": manifest["package_hash"], "title": manifest["title"], "created": manifest["created"]})
    path = Path(project_root) / "data" / BUILT_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(known, indent=2, ensure_ascii=False), encoding="utf-8")


# ---- read and check --------------------------------------------------------------------

def _text_field(data: dict, name: str, exercise_id: str, optional: bool = False) -> Optional[str]:
    value = data.get(name)
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"exercise '{exercise_id}' has a '{name}' that is not text")
    return value


def _check_contents(files: Dict[str, bytes], exercise_ids: List[str], settings: LabSettings) -> None:
    """Prove every exercise and world in the package loads, reading nothing from outside the package."""
    available = {name[len("exercises/"):-len(".json")] for name in files if name.startswith("exercises/")}
    if set(exercise_ids) != available:
        raise ValueError("the list of exercises does not match the exercise files in the package")
    used_worlds = set()
    for exercise_id in sorted(available):
        try:
            raw = json.loads(files[f"exercises/{exercise_id}.json"].decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"exercise '{exercise_id}' cannot be read") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"exercise '{exercise_id}' cannot be read")
        for name in ("id", "title", "track", "tool", "world"):
            _text_field(raw, name, exercise_id)
        prerequisite = _text_field(raw, "prerequisite", exercise_id, optional=True)
        if raw["id"] != exercise_id:
            raise ValueError(f"exercise file '{exercise_id}' holds a different exercise id")
        world = raw["world"]
        if not _ID_RE.fullmatch(world) or f"worlds/{world}/world.json" not in files:
            raise ValueError(f"the world for exercise '{exercise_id}' is not in the package")
        try:
            spec = json.loads(files[f"worlds/{world}/world.json"].decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"the world for exercise '{exercise_id}' cannot be loaded") from exc
        events_file = spec.get("events_file") if isinstance(spec, dict) else None
        # The events file is opened by name, so it must be a plain file name that is inside the package.
        if not isinstance(events_file, str) or not _PLAIN_FILE_RE.fullmatch(events_file) \
                or f"worlds/{world}/{events_file}" not in files:
            raise ValueError(f"the world for exercise '{exercise_id}' names an events file that is not in the package")
        if prerequisite and prerequisite not in available:
            raise ValueError(f"exercise '{exercise_id}' needs '{prerequisite}', which is not in the package")
        used_worlds.add(world)
    extra = {name.split("/")[1] for name in files if name.startswith("worlds/")} - used_worlds
    if extra:
        raise ValueError("the package holds data that no exercise in it uses")

    tracks: List[str] = []
    with tempfile.TemporaryDirectory() as scratch:
        scratch_dir = Path(scratch)
        for name, data in files.items():
            target = scratch_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for exercise_id in sorted(available):
            try:
                exercise = load_exercise(scratch_dir / "exercises" / f"{exercise_id}.json")
                world = World.load(scratch_dir / "worlds" / exercise.world)
            except Exception as exc:
                reason = f": {str(exc)[:200]}" if isinstance(exc, ValueError) else ""
                raise ValueError(f"exercise '{exercise_id}' or its data cannot be loaded{reason}") from exc
            misfit = exercise_fits_world(exercise, world)
            if misfit:
                raise ValueError(misfit)
            tracks.append(exercise.track)
    if not _offers_something(tracks, settings):
        raise ValueError("the class settings in the package would offer no exercise at all")


def _read_entries(path: Path) -> Dict[str, bytes]:
    try:
        raw = Path(path).read_bytes()
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError("this is not a class package file") from exc
    with archive as zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES + 1:
            raise ValueError("the package holds too many files")
        if any(info.file_size > MAX_FILE_BYTES for info in infos) or sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
            raise ValueError("the package is too large")
        names = [info.filename for info in infos]
        if len({name.lower() for name in names}) != len(names):
            raise ValueError("the package lists a file twice")
        if MANIFEST not in names:
            raise ValueError("this is not a class package file")
        contents: Dict[str, bytes] = {}
        total = 0
        for info in infos:
            if info.filename != MANIFEST and not name_is_allowed(info.filename):
                raise ValueError(f"the package holds a file that is not allowed ('{info.filename[:60]}')")
            with zf.open(info) as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
            total += len(data)
            if len(data) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise ValueError("the package is too large")
            contents[info.filename] = data
    return contents


def read_package(path: Path) -> PackageInfo:
    """Open and fully check a package. Raises ValueError with a plain reason; never writes outside a scratch folder."""
    try:
        contents = _read_entries(path)
        try:
            manifest = json.loads(contents.pop(MANIFEST).decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValueError("the package's list of contents cannot be read") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise ValueError("this package was made by a different version of the lab")
        if not isinstance(manifest.get("title", ""), str) or not isinstance(manifest.get("created", ""), str):
            raise ValueError("the package's title cannot be read")
        listed = manifest.get("files")
        if not isinstance(listed, dict) or set(listed) != set(contents):
            raise ValueError("the package's files do not match its list of contents")
        for name, data in contents.items():
            if listed[name] != _sha(data):
                raise ValueError(f"the file '{name}' was changed after the package was made")
        if manifest.get("package_hash") != package_hash_of({name: _sha(data) for name, data in contents.items()}):
            raise ValueError("the package's fingerprint does not match its contents")
        if SETTINGS not in contents:
            raise ValueError("the package has no class settings")
        try:
            settings = from_dict(json.loads(contents[SETTINGS].decode("utf-8")))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"the class settings in the package are not valid ({exc})") from exc
        exercise_ids = manifest.get("exercise_ids")
        if not isinstance(exercise_ids, list) or not exercise_ids or not all(isinstance(x, str) for x in exercise_ids):
            raise ValueError("the package lists no exercises")
        if settings.exercise_ids is None or set(settings.exercise_ids) != set(exercise_ids):
            raise ValueError("the class settings and the package disagree about which exercises are included")
        _check_contents(contents, exercise_ids, settings)
        return PackageInfo(
            title=manifest.get("title", "")[:80], created=manifest.get("created", ""),
            package_hash=manifest["package_hash"], exercise_ids=list(exercise_ids),
            kb_files=sorted(name[len("kb/"):] for name in contents if name.startswith("kb/")),
            settings=settings, files=contents,
        )
    except ValueError:
        raise
    except Exception as exc:  # anything unexpected in a file someone handed over is a bad package, not a crash
        raise ValueError("the package is damaged and cannot be read") from exc


# ---- install ---------------------------------------------------------------------------

def _tree(path: Path) -> Dict[str, str]:
    if path.is_file():
        return {"": _sha(path.read_bytes())}
    return {str(p.relative_to(path)): _sha(p.read_bytes()) for p in sorted(path.rglob("*")) if p.is_file()}


def _remove(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def _history_folder(data_dir: Path, now: Callable[[], datetime]) -> Path:
    stem = now().strftime("%Y%m%d-%H%M%S")
    folder, number = data_dir / PACKAGE_HISTORY_DIR / stem, 1
    while folder.exists():
        number += 1
        folder = data_dir / PACKAGE_HISTORY_DIR / f"{stem}_{number}"
    return folder


def install_package(path: Path, project_root: Path, now: Callable[[], datetime] = datetime.now) -> InstallResult:
    """Check a package completely, then put its contents in place.

    Each exercise file, each world folder, the knowledge-base folder and the settings
    file is swapped in whole. If any swap fails, every swap already made is undone and
    OSError is raised, so the computer is never left with half of a package.
    Anything a package replaces is kept: exercises in data/exercises/_history, worlds
    and knowledge-base documents in data/_package_history.
    """
    info = read_package(path)  # nothing below runs unless every check passed
    project_root = Path(project_root)
    data_dir = project_root / "data"
    exercise_dir, world_dir, kb_dir = data_dir / "exercises", data_dir / "worlds", project_root / KB_DIR
    tag = uuid.uuid4().hex[:8]
    staging, backup = data_dir / f".staging_{tag}", data_dir / f".backup_{tag}"
    settings = LabSettings(**{
        **info.settings.__dict__, "title": info.title, "exercise_ids": list(info.exercise_ids),
        "package_hash": info.package_hash,
    })
    done: List[Tuple[Path, Optional[Path], str, str]] = []  # (target, where the old one was moved, kind, name)
    replaced: List[str] = []
    try:
        (staging / "kb").mkdir(parents=True)
        for name, data in info.files.items():
            target = staging / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (staging / SETTINGS_FILE).write_text(json.dumps(to_dict(settings), indent=2, ensure_ascii=False), encoding="utf-8")

        swaps: List[Tuple[Path, Path, str, str]] = [
            (staging / "exercises" / f"{eid}.json", exercise_dir / f"{eid}.json", "exercise", eid) for eid in info.exercise_ids
        ]
        swaps += [(item, world_dir / item.name, "world", item.name) for item in sorted((staging / "worlds").iterdir())]
        swaps += [(staging / "kb", kb_dir, "kb", "kb"), (staging / SETTINGS_FILE, data_dir / SETTINGS_FILE, "settings", "")]

        changed = {str(target): target.exists() and _tree(target) != _tree(staged) for staged, target, _, _ in swaps}
        try:
            for number, (staged, target, kind, name) in enumerate(swaps):
                target.parent.mkdir(parents=True, exist_ok=True)
                kept: Optional[Path] = None
                if target.exists():
                    backup.mkdir(exist_ok=True)
                    kept = backup / str(number)
                    os.replace(target, kept)
                done.append((target, kept, kind, name))
                os.replace(staged, target)
        except Exception as exc:
            for target, kept, _, _ in reversed(done):  # put everything back exactly as it was
                _remove(target)
                if kept is not None and kept.exists():
                    os.replace(kept, target)
            raise OSError(
                "a file in the lab folder could not be replaced, so the package was not loaded and nothing was changed"
            ) from exc

        # Keep whatever this package replaced.
        history: Optional[Path] = None
        for target, kept, kind, name in done:
            if kept is None or not changed[str(target)]:
                continue
            if kind == "exercise":
                folder = exercise_dir / HISTORY_DIR
                folder.mkdir(parents=True, exist_ok=True)
                stem = f"{name}.{now().strftime('%Y%m%d-%H%M%S')}"
                copy, number = folder / f"{stem}.json", 1
                while copy.exists():
                    number += 1
                    copy = folder / f"{stem}.{number}.json"
                shutil.copyfile(kept, copy)
                replaced.append(name)
            elif kind in ("world", "kb"):
                history = history or _history_folder(data_dir, now)
                destination = history / ("kb" if kind == "kb" else f"worlds/{name}")
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(kept), str(destination))
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        shutil.rmtree(backup, ignore_errors=True)
    return InstallResult(info.title, info.package_hash, list(info.exercise_ids), list(info.kb_files), replaced)


def installed_package(project_root: Path) -> Optional[dict]:
    settings, _ = load_settings(Path(project_root) / "data")
    if not settings.package_hash:
        return None
    return {"title": settings.title, "package_hash": settings.package_hash, "exercise_ids": settings.exercise_ids}
