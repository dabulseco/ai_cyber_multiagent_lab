from __future__ import annotations
from pathlib import Path
import json
from datetime import datetime

def export_run_bundle(export_dir: Path, result: dict) -> Path:
    export_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = f"{result['scenario_id']}_{timestamp}"
    out = export_dir / f"{stem}.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return out
