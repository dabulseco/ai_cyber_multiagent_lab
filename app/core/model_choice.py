"""Small rules about choosing models: which ones run off this device, and which
model to suggest as the judge so that it differs from the main model."""
from __future__ import annotations

from typing import List, Optional

CLOUD_SUFFIX = " (cloud: leaves this device)"


def is_cloud_model(name: str) -> bool:
    return "cloud" in (name or "").lower()


def model_label(name: str) -> str:
    return f"{name}{CLOUD_SUFFIX}" if is_cloud_model(name) else name


def _canonical(name: str) -> str:
    name = (name or "").strip().lower()
    return name if ":" in name or not name else f"{name}:latest"


def same_model(a: str, b: str) -> bool:
    return bool(_canonical(a)) and _canonical(a) == _canonical(b)


def default_judge_model(models: List[str], main: str) -> Optional[str]:
    """Suggest a judge that stays on this device, and differs from the main model when it can.

    A cloud model is only suggested when no local model is installed: a default
    must never send students' work off the device.
    """
    local = [m for m in models if not is_cloud_model(m)]
    different = [m for m in local if not same_model(m, main)]
    if different:
        return different[0]
    if local:
        return local[0]
    others = [m for m in models if not same_model(m, main)]
    if others:
        return others[0]
    return main if main in models else None


def allowed_models(models: List[str], allow_cloud: bool) -> List[str]:
    """The models that may be offered. When the class settings forbid cloud models they are not listed at all."""
    return list(models) if allow_cloud else [m for m in models if not is_cloud_model(m)]
