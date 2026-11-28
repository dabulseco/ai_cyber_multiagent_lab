"""The content package: one file an instructor gives to students.

It holds the chosen exercises, their worlds, the tutor's knowledge-base documents
and the class settings, with a manifest of file hashes. Reading a package checks
everything; installing copies nothing until every check has passed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional
import hashlib
import io
import json
import re
import shutil
import tempfile
import uuid
import zipfile

from core.lab.exercise import load_exercise
from core.lab.world import World
from core.package.rubric_edit import HISTORY_DIR, _history_copy
from core.package.settings import LabSettings, from_dict, load_settings, save_settings, to_dict

FORMAT = 1
KB_DIR = "kb_instructor"
MAX_FILES = 500
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MANIFEST = "manifest.json"
SETTINGS = "settings.json"

_NAME_RE = re.compile(
    r"settings\.json|exercises/[A-Za-z0-9_-]+\.json|worlds/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+|kb/[A-Za-z0-9_.-]+"
)
_SAFE_TITLE_RE = re.compile(r"[^A-Za-z0-9_-]+")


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
    return bool(_NAME_RE.fullmatch(name)) and ".." not in name and not name.rsplit("/", 1)[-1].startswith(".")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def package_hash_of(file_hashes: Dict[str, str]) -> str:
    lines = "\n".join(f"{name}:{file_hashes[name]}" for name in sorted(file_hashes))
    return _sha(lines.encode("utf-8"))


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
        if not re.fullmatch(r"[A-Za-z0-9_-]+", exercise_id or "") or not path.is_file():
            raise ValueError(f"Exercise '{exercise_id}' is not installed on this computer.")
        exercise = load_exercise(path)
        for needed in (exercise.prerequisite, exercise_id):
            if needed and needed not in wanted:
                if not (exercise_dir / f"{needed}.json").is_file():
                    raise ValueError(f"Exercise '{exercise_id}' needs '{needed}', which is not installed on this computer.")
                wanted.append(needed)

    files: Dict[str, bytes] = {}
    for exercise_id in wanted:
        path = exercise_dir / f"{exercise_id}.json"
        files[f"exercises/{exercise_id}.json"] = path.read_bytes()
        world = load_exercise(path).world
        world_dir = project_root / "data" / "worlds" / world
        if not world_dir.is_dir():
            raise ValueError(f"The world '{world}' for exercise '{exercise_id}' is missing.")
        for item in sorted(world_dir.iterdir()):
            if item.is_file():
                files[f"worlds/{world}/{item.name}"] = item.read_bytes()
    kb_dir = project_root / KB_DIR
    for item in sorted(kb_dir.iterdir()) if kb_dir.is_dir() else []:
        if item.is_file():
            files[f"kb/{item.name}"] = item.read_bytes()

    title = (title or "").strip()[:80] or "Class package"
    packed = LabSettings(**{**settings.__dict__, "title": title, "exercise_ids": list(wanted), "package_hash": None})
    files[SETTINGS] = json.dumps(to_dict(packed), indent=2, ensure_ascii=False).encode("utf-8")

    for name, data in files.items():
        if not name_is_allowed(name):
            raise ValueError(f"The file '{name}' has a name that cannot go in a package. Use letters, digits, '.', '-' and '_' only.")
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
    return out


# ---- read and check --------------------------------------------------------------------

def _check_contents(files: Dict[str, bytes], exercise_ids: List[str]) -> None:
    """Load every exercise and world from the package, in a scratch folder, to prove they work."""
    with tempfile.TemporaryDirectory() as scratch:
        scratch_dir = Path(scratch)
        for name, data in files.items():
            target = scratch_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        available = {name[len("exercises/"):-len(".json")] for name in files if name.startswith("exercises/")}
        if set(exercise_ids) != available:
            raise ValueError("the list of exercises does not match the exercise files in the package")
        for exercise_id in sorted(available):
            try:
                exercise = load_exercise(scratch_dir / "exercises" / f"{exercise_id}.json")
            except Exception as exc:
                raise ValueError(f"exercise '{exercise_id}' cannot be loaded ({exc})") from exc
            if exercise.id != exercise_id:
                raise ValueError(f"exercise file '{exercise_id}' holds a different exercise id")
            if not re.fullmatch(r"[A-Za-z0-9_-]+", exercise.world or "") or not (scratch_dir / "worlds" / exercise.world).is_dir():
                raise ValueError(f"the world for exercise '{exercise_id}' is not in the package")
            try:
                World.load(scratch_dir / "worlds" / exercise.world)
            except Exception as exc:
                raise ValueError(f"the world for exercise '{exercise_id}' cannot be loaded") from exc
            if exercise.prerequisite and exercise.prerequisite not in available:
                raise ValueError(f"exercise '{exercise_id}' needs '{exercise.prerequisite}', which is not in the package")


def read_package(path: Path) -> PackageInfo:
    """Open and fully check a package. Raises ValueError with a plain reason; never writes anything."""
    try:
        raw = Path(path).read_bytes()
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError("this is not a class package file") from exc
    try:
        with archive as zf:
            infos = zf.infolist()
            if len(infos) > MAX_FILES + 1:
                raise ValueError("the package holds too many files")
            if any(info.file_size > MAX_FILE_BYTES for info in infos) or sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
                raise ValueError("the package is too large")
            names = [info.filename for info in infos]
            if len(set(names)) != len(names):
                raise ValueError("the package lists a file twice")
            if MANIFEST not in names:
                raise ValueError("this is not a class package file")
            contents: Dict[str, bytes] = {}
            total = 0
            for info in infos:
                if info.filename != MANIFEST and not name_is_allowed(info.filename):
                    raise ValueError(f"the package holds a file with a name that is not allowed ('{info.filename[:60]}')")
                with zf.open(info) as handle:
                    data = handle.read(MAX_FILE_BYTES + 1)
                total += len(data)
                if len(data) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                    raise ValueError("the package is too large")
                contents[info.filename] = data
    except ValueError:
        raise
    except Exception as exc:  # damaged or encrypted entries
        raise ValueError("the package is damaged and cannot be read") from exc

    try:
        manifest = json.loads(contents.pop(MANIFEST).decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("the package's list of contents cannot be read") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise ValueError("this package was made by a different version of the lab")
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
    _check_contents(contents, exercise_ids)
    return PackageInfo(
        title=str(manifest.get("title") or "")[:80], created=str(manifest.get("created") or ""),
        package_hash=manifest["package_hash"], exercise_ids=list(exercise_ids),
        kb_files=sorted(name[len("kb/"):] for name in contents if name.startswith("kb/")),
        settings=settings, files=contents,
    )


# ---- install ---------------------------------------------------------------------------

def install_package(path: Path, project_root: Path, now: Callable[[], datetime] = datetime.now) -> InstallResult:
    """Check a package completely, then put its contents in place."""
    info = read_package(path)  # nothing below runs unless every check passed
    project_root = Path(project_root)
    data_dir = project_root / "data"
    exercise_dir, world_dir, kb_dir = data_dir / "exercises", data_dir / "worlds", project_root / KB_DIR
    staging = data_dir / f".staging_{uuid.uuid4().hex[:8]}"
    replaced: List[str] = []
    try:
        for name, data in info.files.items():
            target = staging / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

        exercise_dir.mkdir(parents=True, exist_ok=True)
        for exercise_id in info.exercise_ids:
            target = exercise_dir / f"{exercise_id}.json"
            new = info.files[f"exercises/{exercise_id}.json"]
            if target.exists() and target.read_bytes() != new:
                _history_copy(target, now)
                replaced.append(exercise_id)
            shutil.copyfile(staging / "exercises" / f"{exercise_id}.json", target)

        world_dir.mkdir(parents=True, exist_ok=True)
        staged_worlds = staging / "worlds"
        for staged in sorted(staged_worlds.iterdir()) if staged_worlds.is_dir() else []:
            target = world_dir / staged.name
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(staged, target)

        # The knowledge base folder holds exactly this package's documents.
        kb_dir.mkdir(parents=True, exist_ok=True)
        for old in kb_dir.iterdir():
            if old.is_file():
                old.unlink()
        for name in info.kb_files:
            shutil.copyfile(staging / "kb" / name, kb_dir / name)

        settings = LabSettings(**{
            **info.settings.__dict__, "title": info.title, "exercise_ids": list(info.exercise_ids),
            "package_hash": info.package_hash,
        })
        save_settings(data_dir, settings)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return InstallResult(info.title, info.package_hash, list(info.exercise_ids), list(info.kb_files), replaced)


def installed_package(project_root: Path) -> Optional[dict]:
    settings, _ = load_settings(Path(project_root) / "data")
    if not settings.package_hash:
        return None
    return {"title": settings.title, "package_hash": settings.package_hash, "exercise_ids": settings.exercise_ids}


__all__ = [
    "HISTORY_DIR", "KB_DIR", "InstallResult", "PackageInfo", "build_package", "install_package",
    "installed_package", "name_is_allowed", "read_package",
]
