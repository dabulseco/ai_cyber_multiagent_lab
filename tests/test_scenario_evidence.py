"""The tabletop scenarios' evidence files: present in the repository and consistent with what the scenario says."""
import csv
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _scenarios():
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "data" / "incidents").glob("*.json"))]


def test_every_scenario_artifact_is_in_the_repository():
    tracked = set(subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines())
    missing = [(s["id"], a) for s in _scenarios() for a in s.get("artifacts", []) if a not in tracked]
    assert missing == []


def test_the_cloud_bucket_refuses_anonymous_requests_after_the_revert():
    rows = list(csv.DictReader((ROOT / "data" / "logs" / "cloud_audit_log.csv").open(encoding="utf-8")))
    revert = next(r["timestamp"] for r in rows if r["action"] == "PutBucketAcl")
    after = [r for r in rows if r["principal"] == "anonymous" and r["timestamp"] > revert]
    assert after and all(r["result"] == "DENY" for r in after)
    before = [r for r in rows if r["principal"] == "anonymous" and r["timestamp"] < revert]
    assert before and all(r["result"] == "ALLOW" for r in before)
