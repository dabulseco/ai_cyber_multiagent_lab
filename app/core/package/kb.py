"""The tutor's knowledge-base folder (kb_instructor/) and loading a package on a student's computer.

The folder holds the instructor's own documents. They travel in the content
package, and the tutor answers from them first once they are indexed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Tuple
import os
import tempfile

from core.package.bundle import KB_DIR, install_package, name_is_allowed

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
ALLOWED_SUFFIXES = (".txt", ".md", ".pdf", ".docx", ".csv", ".json", ".log")


def kb_files(project_root: Path) -> List[Path]:
    folder = Path(project_root) / KB_DIR
    return sorted(p for p in folder.iterdir() if p.is_file()) if folder.is_dir() else []


def save_kb_upload(project_root: Path, name: str, data: bytes) -> Path:
    """Save an uploaded document under a name that is safe to package. Raises ValueError when it cannot be used."""
    from core.rag import sanitize_upload_filename

    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError(f"{name}: this file is too large for the knowledge base.")
    safe = sanitize_upload_filename(name, set())
    if not safe.lower().endswith(ALLOWED_SUFFIXES) or not name_is_allowed(f"kb/{safe}"):
        raise ValueError(f"{name}: this kind of file cannot be added. Use one of {', '.join(ALLOWED_SUFFIXES)}.")
    folder = Path(project_root) / KB_DIR
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / safe
    if not target.exists() or target.read_bytes() != data:  # the page reruns often; only write what is new
        target.write_bytes(data)
    return target


def remove_kb_file(project_root: Path, name: str) -> None:
    target = Path(project_root) / KB_DIR / Path(name).name
    if target.is_file():
        target.unlink()


def flagged_files(project_root: Path) -> Dict[str, List[str]]:
    """Knowledge-base files holding text that looks like an instruction to the model, with the matching phrases."""
    from core.rag import flag_suspicious_content, load_file_text

    flagged: Dict[str, List[str]] = {}
    for path in kb_files(project_root):
        try:
            hits = flag_suspicious_content(load_file_text(path))
        except Exception:
            hits = ["this file could not be read"]
        if hits:
            flagged[path.name] = hits[:5]
    return flagged


def reindex(project_root: Path, db_dir: str) -> Tuple[bool, str]:
    """Rebuild the tutor's knowledge base from the folder, so it holds exactly these documents."""
    try:
        from core.rag import INSTRUCTOR_COLLECTION, get_client, ingest_paths

        try:
            get_client(db_dir).delete_collection(INSTRUCTOR_COLLECTION)
        except Exception:
            pass  # nothing indexed yet
        paths = kb_files(project_root)
        if not paths:
            return True, "The knowledge base folder is empty. The tutor will answer from the model alone."
        documents, chunks = ingest_paths(paths, db_dir, INSTRUCTOR_COLLECTION)
        return True, f"Indexed {documents} document(s) in {chunks} part(s) for the tutor."
    except Exception as exc:
        return False, (
            "The knowledge base could not be indexed. The tutor will answer from the model alone until it is. "
            f"Check that the model server is running and has the embedding model. ({type(exc).__name__})"
        )


@dataclass
class LoadOutcome:
    ok: bool
    lines: List[str] = field(default_factory=list)


def load_package_bytes(
    data: bytes,
    project_root: Path,
    db_dir: str,
    indexer: Callable[[Path, str], Tuple[bool, str]] = reindex,
) -> LoadOutcome:
    """Install a package a student uploaded, then index its knowledge base."""
    handle, temp_name = tempfile.mkstemp(suffix=".zip")
    try:
        with os.fdopen(handle, "wb") as temp:
            temp.write(data)
        try:
            result = install_package(Path(temp_name), project_root)
        except ValueError as exc:
            return LoadOutcome(False, [f"This package could not be loaded: {exc}. Nothing was changed. Ask your instructor for the file again."])
        except OSError as exc:
            return LoadOutcome(False, [f"This package could not be loaded ({type(exc).__name__}). Close other programs using the lab folder and try again."])
    finally:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
    lines = [
        f"Loaded the class package \"{result.title}\" ({result.package_hash[:12]}).",
        f"Exercises: {len(result.exercise_ids)}. Knowledge-base documents: {len(result.kb_files)}.",
    ]
    if result.kb_files:
        lines.append(indexer(Path(project_root), db_dir)[1])
    return LoadOutcome(True, lines)
