"""A simulated vulnerability scan report with triage.

The world file lists assets (what each one is, how exposed it is, what is
installed on it) and the findings a scanner raised, each with a CVSS score and
vector. A student reads them and sets a priority on each finding. The report
orders findings by score, as real ones do, and never says which to fix first or
which is a false positive: working that out from exposure, known exploitation
and the evidence is the exercise. Everything here is deterministic, and student
input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import re

from core.lab.network import NAME_RE, ToolResult, _ip, _text, clip

MAX_ASSETS = 100
MAX_FINDINGS = 300
MAX_PACKAGES = 300  # per asset
MAX_EVENTS = 100
MAX_FOLLOWUPS = 20
MAX_COMMAND_CHARS = 400
EXPOSURES = ("internet", "internal", "isolated")
CRITICALITIES = ("high", "medium", "low")
LEVELS = ("p1", "p2", "p3", "p4", "fp")
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,19}")
VECTOR_RE = re.compile(r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]")
CHECKS = ("findings_first", "findings_not_first", "findings_dismissed", "findings_not_dismissed", "findings_soon")
USAGE_TRIAGE = "Usage: triage <id> <p1|p2|p3|p4|fp|clear>"

VECTOR_WORDS = {
    "AV": ("Attack vector", {"N": "Network: it can be attacked from another machine over a network",
                             "A": "Adjacent: the attacker must be on the same local network",
                             "L": "Local: the attacker must already be able to run something on the machine",
                             "P": "Physical: the attacker must touch the machine"}),
    "AC": ("Attack complexity", {"L": "Low: it works every time", "H": "High: it needs conditions the attacker does not control"}),
    "PR": ("Privileges required", {"N": "None: no account is needed", "L": "Low: an ordinary account is needed",
                                   "H": "High: an administrator account is needed"}),
    "UI": ("User interaction", {"N": "None: nobody has to do anything", "R": "Required: a person must be tricked into an action"}),
    "S": ("Scope", {"U": "Unchanged: the damage stays inside the vulnerable component", "C": "Changed: it can reach beyond it"}),
    "C": ("Confidentiality", {"H": "High", "L": "Low", "N": "None"}),
    "I": ("Integrity", {"H": "High", "L": "Low", "N": "None"}),
    "A": ("Availability", {"H": "High", "L": "Low", "N": "None"}),
}

HELP_TEXT = (
    "Vulnerability report commands:\n"
    "  show assets                 every machine scanned: how exposed it is and how much the organisation depends on it\n"
    "  show asset <name>           one machine: notes, installed packages and its findings\n"
    "  show findings [<asset>]     findings, highest CVSS score first\n"
    "  show finding <id>           one finding: the CVSS vector spelled out, known exploitation, evidence and fix\n"
    "  find package <name>         which machines have a package installed, and at which version\n"
    "  triage <id> <p1|p2|p3|p4|fp|clear>\n"
    "                              p1 = fix first ... p4 = fix last; fp = false positive; clear = undo\n"
    "  show triage                 the priorities set so far\n"
    "  show events                 what has happened since the scan\n"
    "  help\n"
    "A CVSS score describes the flaw on its own. It does not know where the machine sits or what depends on it."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: triage is locked until the Defend phase. You can read the report now."
ACTED_ON = "Error: the team has acted on the triage you set. It can no longer be changed. See 'show events'."


class _Mistake(Exception):
    """A student mistake: the message is what the report prints."""


@dataclass
class Asset:
    name: str
    ip: str
    role: str
    exposure: str
    criticality: str
    notes: str = ""
    packages: List[tuple] = field(default_factory=list)  # (name, version)


@dataclass
class Finding:
    id: str
    asset: str
    title: str
    cvss: float
    vector: str
    exploited: bool = False
    exploit_note: str = ""
    first_seen: str = ""
    evidence: str = ""
    fix: str = ""
    priority: str = ""  # "" until triaged

    @property
    def severity(self) -> str:
        return "critical" if self.cvss >= 9 else "high" if self.cvss >= 7 else "medium" if self.cvss >= 4 else "low"

    @property
    def level(self) -> str:
        return self.priority or "none"


class VulnReport:
    def __init__(self, scan_time: str, assets: List[Asset], findings: List[Finding], events: List[dict], followups: List[dict]):
        self.scan_time = scan_time
        self.assets = assets
        self.findings = findings
        self.events = events
        self.followups_revealed = False
        self._followups = followups

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "VulnReport":
        if not isinstance(spec, dict):
            raise ValueError("the vulns section must be a set of named parts")
        raw_assets = spec.get("assets")
        if not isinstance(raw_assets, list) or not raw_assets:
            raise ValueError("the vulns section needs at least one asset")
        if len(raw_assets) > MAX_ASSETS:
            raise ValueError(f"the vulns section has too many assets (at most {MAX_ASSETS})")
        assets: List[Asset] = []
        for raw in raw_assets:
            if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
                raise ValueError("every vulns asset needs a name made of letters, digits, dots and dashes")
            name = raw["name"]
            if any(a.name.lower() == name.lower() for a in assets):
                raise ValueError(f"the vulns asset name '{name}' is used more than once")
            if _ip(raw.get("ip")) is None:
                raise ValueError(f"vulns asset '{name}' needs a valid address")
            if raw.get("exposure") not in EXPOSURES:
                raise ValueError(f"vulns asset '{name}': exposure must be one of {', '.join(EXPOSURES)}")
            if raw.get("criticality") not in CRITICALITIES:
                raise ValueError(f"vulns asset '{name}': criticality must be one of {', '.join(CRITICALITIES)}")
            packages = raw.get("packages", [])
            if not isinstance(packages, list) or len(packages) > MAX_PACKAGES or not all(isinstance(p, dict) for p in packages):
                raise ValueError(f"vulns asset '{name}': packages must be a list of at most {MAX_PACKAGES} name and version pairs")
            assets.append(Asset(
                name=name, ip=raw["ip"], role=_text(raw.get("role"), 100), exposure=raw["exposure"], criticality=raw["criticality"],
                notes=_text(raw.get("notes"), 400),
                packages=[(_text(p.get("name"), 60).replace(" ", "-") or "(unnamed)", _text(p.get("version"), 30).replace(" ", "") or "-")
                          for p in packages],
            ))
        self = cls(_text(spec.get("scan_time"), 30), assets, [], [], [])
        raw_findings = spec.get("findings")
        if not isinstance(raw_findings, list) or not raw_findings:
            raise ValueError("the vulns section needs at least one finding")
        if len(raw_findings) > MAX_FINDINGS:
            raise ValueError(f"the vulns section has too many findings (at most {MAX_FINDINGS})")
        for raw in raw_findings:
            if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
                raise ValueError("every vulns finding needs an id made of letters, digits and dashes")
            fid = raw["id"].upper()
            if self.finding(fid) is not None:
                raise ValueError(f"the vulns finding id '{fid}' is used more than once")
            asset = self.asset(raw.get("asset"))
            if asset is None:
                raise ValueError(f"vulns finding '{fid}' names an asset that is not in the section")
            cvss = raw.get("cvss")
            if type(cvss) not in (int, float) or not 0 < cvss <= 10:
                raise ValueError(f"vulns finding '{fid}': cvss must be a number above 0 and at most 10")
            if not isinstance(raw.get("vector"), str) or not VECTOR_RE.fullmatch(raw["vector"]):
                raise ValueError(f"vulns finding '{fid}': the vector must be a CVSS 3.1 base vector such as AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            self.findings.append(Finding(
                id=fid, asset=asset.name, title=_text(raw.get("title"), 120), cvss=round(float(cvss), 1), vector=raw["vector"],
                exploited=raw.get("exploited") is True, exploit_note=_text(raw.get("exploit_note"), 300),
                first_seen=_text(raw.get("first_seen"), 30), evidence=_text(raw.get("evidence"), 600), fix=_text(raw.get("fix"), 300),
            ))
        raw_events = spec.get("events", [])
        if not isinstance(raw_events, list) or len(raw_events) > MAX_EVENTS or not all(isinstance(e, dict) for e in raw_events):
            raise ValueError(f"the vulns events must be a list of at most {MAX_EVENTS}")
        self.events = [self._event(e) for e in raw_events]
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"the vulns follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        for raw in raw_followups:
            when = raw.get("when") if isinstance(raw, dict) else None
            conditions = [when] if isinstance(when, dict) else when
            if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6 or not all(self._condition_ok(c) for c in conditions) \
                    or not isinstance(raw.get("event"), dict):
                raise ValueError("a vulns follow-up needs conditions this section can check, and an event")
            self._followups.append({"when": [next(iter(c.items())) for c in conditions], "event": self._event(raw["event"])})
        return self

    @staticmethod
    def _event(raw: dict) -> dict:
        return {"time": _text(raw.get("time"), 30), "text": _text(raw.get("text"), 400)}

    def _condition_ok(self, condition) -> bool:
        if not isinstance(condition, dict) or len(condition) != 1:
            return False
        kind, value = next(iter(condition.items()))
        return (kind in ("priority_in", "priority_not_in") and isinstance(value, list) and len(value) == 2
                and self.finding(value[0]) is not None and isinstance(value[1], list) and bool(value[1])
                and all(level in LEVELS + ("none",) for level in value[1]))

    # ---- lookups ----------------------------------------------------------------------

    def asset(self, name) -> Optional[Asset]:
        if not isinstance(name, str):
            return None
        return next((a for a in self.assets if a.name.lower() == name.lower()), None)

    def finding(self, fid) -> Optional[Finding]:
        if not isinstance(fid, str):
            return None
        return next((f for f in self.findings if f.id == fid.upper()), None)

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        return name in CHECKS and isinstance(value, list) and bool(value) and all(self.finding(entry) is not None for entry in value)

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a triage check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        levels = [self.finding(entry).priority for entry in value]
        if name == "findings_first":
            return all(level == "p1" for level in levels)
        if name == "findings_soon":  # first or second: dealt with in days, not left to the end
            return all(level in ("p1", "p2") for level in levels)
        if name == "findings_not_first":
            return not any(level == "p1" for level in levels)
        if name == "findings_dismissed":
            return all(level == "fp" for level in levels)
        return not any(level == "fp" for level in levels)

    def reveal_followups(self) -> int:
        """Add what happened next, given the priorities the student set. Happens once."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        added = 0
        for item in self._followups:
            if all((self.finding(fid).level in levels) == (kind == "priority_in") for kind, (fid, levels) in item["when"]):
                self.events.append(item["event"])
                added += 1
        self.events.sort(key=lambda e: e["time"])
        return added

    def snapshot(self) -> List[dict]:
        return [{"finding": f.id, "asset": f.asset, "cvss": f"{f.cvss:.1f}", "exploited": f.exploited, "priority": f.priority}
                for f in self.findings if f.priority]


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _asset(report: VulnReport, name: str) -> Asset:
    asset = report.asset(name)
    if asset is None:
        raise _Mistake(f"Error: no asset named '{name[:40]}'. Use a name from 'show assets'.")
    return asset


def _finding(report: VulnReport, text: str) -> Finding:
    finding = report.finding(text)
    if finding is None:
        raise _Mistake(f"Error: no finding with id {text[:20]}. Use an ID from 'show findings'.")
    return finding


def _show_assets(report: VulnReport) -> ToolResult:
    rows = [(a.name, a.ip, a.exposure, a.criticality, str(sum(1 for f in report.findings if f.asset == a.name)), a.role)
            for a in report.assets]
    return ToolResult(True, clip(_table(("ASSET", "ADDRESS", "EXPOSURE", "CRITICALITY", "FINDINGS", "ROLE"), rows)), count=len(rows))


def _show_asset(report: VulnReport, asset: Asset) -> ToolResult:
    found = [f.id for f in _ranked(report.findings) if f.asset == asset.name]
    lines = [f"Asset {asset.name} ({asset.ip})", f"  Role:         {asset.role or '-'}",
             f"  Exposure:     {asset.exposure}", f"  Criticality:  {asset.criticality}",
             f"  Notes:        {asset.notes or '(none)'}", f"  Findings:     {', '.join(found) or '(none)'}",
             f"  Packages ({len(asset.packages)}):"]
    lines.extend(f"    {name} {version}" for name, version in asset.packages)
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _ranked(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-f.cvss, f.id))


def _rows(findings: List[Finding]) -> str:
    rows = [(f.id, f"{f.cvss:.1f}", f.severity, "yes" if f.exploited else "no", f.asset, f.priority or "-", f.title) for f in findings]
    return _table(("ID", "CVSS", "SEVERITY", "EXPLOITED", "ASSET", "TRIAGE", "TITLE"), rows)


def _show_findings(report: VulnReport, asset: Optional[Asset]) -> ToolResult:
    found = _ranked([f for f in report.findings if asset is None or f.asset == asset.name])
    if not found:
        return ToolResult(True, f"No findings on {asset.name}.")
    return ToolResult(True, clip(_rows(found)), count=len(found))


def _show_finding(report: VulnReport, f: Finding) -> ToolResult:
    asset = report.asset(f.asset)
    lines = [f"Finding {f.id} ({f.severity}, CVSS {f.cvss:.1f}) on {f.asset}", f"  Title:        {f.title}", f"  Vector:       {f.vector}"]
    for part in f.vector.split("/"):
        code, value = part.split(":")
        label, words = VECTOR_WORDS[code]
        lines.append(f"    {label + ':':<21}{words[value]}")
    known = ("Yes. " + f.exploit_note).strip() if f.exploited else "No exploitation has been reported."
    lines += [f"  Exploited:    {known}", f"  First seen:   {f.first_seen or '-'}", f"  Evidence:     {f.evidence or '(none)'}",
              f"  Fix:          {f.fix or '(none listed)'}",
              f"  Asset:        {asset.name}, exposure {asset.exposure}, criticality {asset.criticality}. {asset.role}",
              f"  Triage:       {f.priority or 'not set'}"]
    return ToolResult(True, "\n".join(lines), count=1)


def _find_package(report: VulnReport, needle: str) -> ToolResult:
    needle = needle.lower()
    rows = [(a.name, name, version) for a in report.assets for name, version in a.packages if needle in name.lower()]
    if not rows:
        return ToolResult(True, f"No asset has a package whose name holds '{_text(needle, 40)}'.")
    return ToolResult(True, clip(_table(("ASSET", "PACKAGE", "VERSION"), rows)), count=len(rows))


def _show_triage(report: VulnReport) -> ToolResult:
    order = {level: i for i, level in enumerate(LEVELS + ("",))}
    found = sorted(report.findings, key=lambda f: (order[f.priority], -f.cvss, f.id))
    done = sum(1 for f in report.findings if f.priority)
    return ToolResult(True, clip(_rows(found) + f"\n{done} of {len(found)} findings have a priority."), count=len(found))


def _show_events(report: VulnReport) -> ToolResult:
    if not report.events:
        return ToolResult(True, "No events since the scan.")
    return ToolResult(True, clip("\n".join(f"{e['time']}  {e['text']}" for e in report.events)), count=len(report.events))


def run_vuln(text: str, report: VulnReport, changes_allowed: bool) -> ToolResult:
    """Run one vulnerability report command. Never raises on student input."""
    try:
        if len(text or "") > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        parts = (text or "").split()
        words = [p.lower() for p in parts]
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        head = tuple(words[:2])
        if words == ["show", "assets"]:
            return _show_assets(report)
        if words == ["show", "triage"]:
            return _show_triage(report)
        if words == ["show", "events"]:
            return _show_events(report)
        if head == ("show", "asset"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show asset <name>")
            return _show_asset(report, _asset(report, parts[2]))
        if head == ("show", "findings") and len(words) in (2, 3):
            return _show_findings(report, _asset(report, parts[2]) if len(words) == 3 else None)
        if head == ("show", "finding"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show finding <id>")
            return _show_finding(report, _finding(report, parts[2]))
        if head == ("find", "package"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: find package <name>")
            return _find_package(report, parts[2])
        if words[:1] == ["triage"]:
            if len(words) != 3 or words[2] not in LEVELS + ("clear",):
                raise _Mistake(f"Error: {USAGE_TRIAGE}")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if report.followups_revealed:
                return ToolResult(False, ACTED_ON)
            finding = _finding(report, parts[1])
            finding.priority = "" if words[2] == "clear" else words[2]
            said = "cleared" if not finding.priority else "marked as a false positive" if finding.priority == "fp" else f"set to {finding.priority}"
            return ToolResult(True, f"{finding.id} on {finding.asset}: triage {said}.", count=1,
                              delta={"triage": f"{finding.id}={finding.level}"})
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
