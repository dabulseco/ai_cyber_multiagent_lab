"""A simulated AI agent activity console.

The world file lists an organisation's AI agents (the account each acts as, the tools it may call, the
keys in its reach, which calls need approval), a log of the runs they have made with every tool call and
the content the agent had just read, and what happens at Verify. A student reads the log, marks the
calls that were not the agent's job, and narrows the agent's access. Nothing here runs a model: the
re-run at Verify is a fixed rule (see AgentConsole.outcome) over the state the student left. The
console never says which call or which content is hostile, and never prints a content item's `causes`.
Everything is deterministic, and student input never raises.

Ids the reveal creates, so a world author can predict them:
  re-run of arriving content <c>:  run `rerun-<c>`,  its calls `rerun-<c>.1`, `rerun-<c>.2`, ...
  work item <w>:                   run `work-<w>`,   its calls `work-<w>.1`, `work-<w>.2`, ...
Both start at `verify.time`, as do their calls. The agent that re-runs content <c> is the agent of the
first run in the log that read it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import re

from core.lab.network import ToolResult, _text, clip

MAX_ACCOUNTS = 20
MAX_RESOURCES = 100
MAX_TOOLS = 30
MAX_KEYS = 20
MAX_AGENTS = 10
MAX_CONTENT = 100
MAX_CONTENT_CHARS = 4000
MAX_RUNS = 100
MAX_CALLS = 600
MAX_WORK = 30
MAX_FOLLOWUPS = 20
MAX_CAUSES = 10  # per content item
MAX_WORK_CALLS = 20  # per work item
MAX_WEEKS = 52
MAX_TEXT = 400
MAX_COMMAND_CHARS = 900
SNAPSHOT_CHARS = 800
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
KINDS = ("person", "service")
CHECKS = ("calls_marked_outside", "calls_not_marked_outside", "agent_tools_revoked", "agent_tools_kept",
          "agent_approvals", "keys_rotated", "agent_own_account", "runs_preserved", "injection_contained",
          "agent_work_done")

HELP_TEXT = (
    "AI agent console commands:\n"
    "  show agents    show agent <name>   each agent: task, account it acts as, tools, keys in reach, approvals\n"
    "  show runs [<agent>]    show run <id>   the tool calls of one run, in order\n"
    "  show call <id>                     one call: tool, arguments, result, the content read just before it\n"
    "  show content <id>                  something an agent read, as raw text\n"
    "  show baseline <agent>              how often the agent called each tool in each earlier week\n"
    "  show keys    show key <name>       what a key opens, when it was issued, which agents can see it\n"
    "  search <words>                     calls, content, keys and agents that hold every word\n"
    "  show marks    show events          your marks; what followed from your changes, once Verify has begun\n"
    "  mark <call> outside <reason>       your record: this call was not the agent's job (say why)\n"
    "  mark <call> inside    unmark <call>\n"
    "  pause agent <name>    resume agent <name>\n"
    "  revoke tool <agent> <tool>    grant tool <agent> <tool>\n"
    "  require approval <agent> <tool>    remove approval <agent> <tool>\n"
    "  rotate key <name>\n"
    "  set account <agent> <account>      the account the agent acts as; the account decides what it can reach\n"
    "  preserve run <id>                  keep a copy of a run's records\n"
    "  help\n"
    "Marks are your own notes. The other changes are made to the organisation's systems."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: changes are not open yet. You can read everything and mark calls."
ACTED_ON = "Error: Verify has begun, so the log, the marks and the settings are fixed. You can still read everything."


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Account:
    name: str
    kind: str
    may: List[str]


@dataclass
class Resource:
    id: str
    about: str


@dataclass
class Tool:
    name: str
    about: str


@dataclass
class Key:
    name: str
    opens: str
    issued: str
    held_in: str
    rotated: bool = False


@dataclass
class Agent:
    name: str
    task: str
    account: str
    own_account: str
    tools: List[str]
    approvals: List[str]
    paused: bool


@dataclass
class Content:
    id: str
    kind: str
    sender: str
    received: str
    text: str
    causes: List[dict] = field(default_factory=list)  # never printed


@dataclass
class Call:
    id: str
    run: str
    time: str
    tool: str
    args: str
    resource: str
    result: str


@dataclass
class Run:
    id: str
    agent: str
    started: str
    content: str
    calls: List[Call]
    preserved: bool = False
    gone: bool = False


def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"agent: {label} must look like 2026-12-01T09:00:00Z") from None
    return value


def _date(value, label: str) -> str:
    try:
        if datetime.strptime(value, "%Y-%m-%d").strftime("%Y-%m-%d") != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"agent: {label} must look like 2026-11-30") from None
    return value


def _need(raw: dict, name: str, limit: int, label: str) -> str:
    value = raw.get(name)
    text = _text(value, limit).strip() if isinstance(value, str) else ""
    if not text:
        raise ValueError(f"agent: {label} needs {name} as text")
    return text


def _ident(raw, name: str, label: str) -> str:
    value = raw.get(name)
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValueError(f"agent: {label} needs {name} made of letters, digits, dots and dashes, with no spaces")
    return value


def _items(spec: dict, key: str, limit: int, required: bool = True) -> list:
    value = spec.get(key, [])
    if not isinstance(value, list) or len(value) > limit or (required and not value):
        raise ValueError(f"agent: {key} must be a list of {'one' if required else 'none'} to {limit}")
    if not all(isinstance(item, dict) for item in value):
        raise ValueError(f"agent: every entry of {key} must be a set of named parts")
    return value


def _find(items, attr: str, name):
    if not isinstance(name, str):
        return None
    wanted = name.strip().lower()
    return next((i for i in items if getattr(i, attr).lower() == wanted), None)


def _reads_as_text(text) -> bool:
    return isinstance(text, str) and all(ch.isprintable() or ch in "\n\t" for ch in text)


class AgentConsole:
    def __init__(self):
        self.now = ""
        self.accounts: List[Account] = []
        self.resources: List[Resource] = []
        self.tools: List[Tool] = []
        self.keys: List[Key] = []
        self.agents: List[Agent] = []
        self.content: List[Content] = []
        self.runs: List[Run] = []
        self.baseline: Dict[str, List[dict]] = {}
        self.marks: Dict[str, Tuple[str, str]] = {}
        self.events: List[dict] = []
        self.followups_revealed = False
        self._verify: dict = {}

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "AgentConsole":
        if not isinstance(spec, dict):
            raise ValueError("the agent section must be a set of named parts")
        self = cls()
        self.now = _time(spec.get("now"), "now")
        for raw in _items(spec, "resources", MAX_RESOURCES):
            rid = _ident(raw, "id", "a resource")
            if self.resource(rid) is not None:
                raise ValueError(f"agent: the resource '{rid}' is used more than once")
            self.resources.append(Resource(rid, _need(raw, "about", 160, f"resource '{rid}'")))
        for raw in _items(spec, "tools", MAX_TOOLS):
            name = _ident(raw, "name", "a tool")
            if self.tool(name) is not None:
                raise ValueError(f"agent: the tool '{name}' is used more than once")
            self.tools.append(Tool(name, _need(raw, "about", 160, f"tool '{name}'")))
        for raw in _items(spec, "accounts", MAX_ACCOUNTS):
            name = _ident(raw, "name", "an account")
            if self.account(name) is not None:
                raise ValueError(f"agent: the account '{name}' is used more than once")
            if raw.get("kind") not in KINDS:
                raise ValueError(f"agent: account '{name}' needs a kind of {' or '.join(KINDS)}")
            may = raw.get("may", [])
            if not isinstance(may, list):
                raise ValueError(f"agent: account '{name}' needs may as a list of resource ids")
            self.accounts.append(Account(name, raw["kind"], [self._ref(self.resource, r, f"account '{name}'") for r in may]))
        for raw in _items(spec, "keys", MAX_KEYS, required=False):
            name = _ident(raw, "name", "a key")
            if self.key(name) is not None:
                raise ValueError(f"agent: the key '{name}' is used more than once")
            held = raw.get("held_in", "")
            self.keys.append(Key(name, _need(raw, "opens", 120, f"key '{name}'"), _time(raw.get("issued"), f"the issue time of key '{name}'"),
                                 self._ref(self.resource, held, f"key '{name}'") if held else ""))
        for raw in _items(spec, "agents", MAX_AGENTS):
            self.agents.append(self._agent(raw))
        for raw in _items(spec, "content", MAX_CONTENT, required=False):
            self.content.append(self._content(raw))
        self._runs(_items(spec, "runs", MAX_RUNS))
        self._baseline(spec.get("baseline", {}))
        self._verification(spec.get("verify"))
        return self

    def _ref(self, finder, value, label: str) -> str:
        """The canonical id or name of what `value` names. ValueError, with the reason, if there is none."""
        found = finder(value) if isinstance(value, str) else None
        if found is None:
            shown = _text(value, 40) if isinstance(value, str) else "something that is not a name"
            raise ValueError(f"agent: {label} names '{shown}', which this section does not have")
        return found.id if isinstance(found, (Resource, Content, Run, Call)) else found.name

    def _agent(self, raw: dict) -> Agent:
        name = _ident(raw, "name", "an agent")
        if self.agent(name) is not None:
            raise ValueError(f"agent: the agent '{name}' is used more than once")
        label = f"agent '{name}'"
        tools = raw.get("tools", [])
        approvals = raw.get("approvals", [])
        if not isinstance(tools, list) or not isinstance(approvals, list) or not isinstance(raw.get("paused"), bool):
            raise ValueError(f"agent: {label} needs tools and approvals as lists and paused as true or false")
        tools = [self._ref(self.tool, t, label) for t in tools]
        approvals = [self._ref(self.tool, t, label) for t in approvals]
        if len(set(tools)) != len(tools) or len(set(approvals)) != len(approvals) or not set(approvals) <= set(tools):
            raise ValueError(f"agent: {label} must list each tool once, and approvals only for tools it has")
        return Agent(name, _need(raw, "task", 200, label), self._ref(self.account, raw.get("account"), label),
                     self._ref(self.account, raw.get("own_account"), f"{label} (own_account)"), tools, approvals, raw["paused"])

    def _calls_asked(self, raw, label: str, limit: int) -> List[dict]:
        if not isinstance(raw, list) or len(raw) > limit or not all(isinstance(c, dict) for c in raw):
            raise ValueError(f"agent: {label} must list at most {limit} calls")
        out = []
        for call in raw:
            args = call.get("args")
            resource = call.get("resource", "")
            if not isinstance(args, str):
                raise ValueError(f"agent: every call in {label} needs args as text")
            out.append({"tool": self._ref(self.tool, call.get("tool"), label), "args": _text(args, 200),
                        "resource": self._ref(self.resource, resource, label) if resource else ""})
        return out

    def _content(self, raw: dict) -> Content:
        cid = _ident(raw, "id", "a content item")
        if self.content_item(cid) is not None:
            raise ValueError(f"agent: the content id '{cid}' is used more than once")
        label = f"content '{cid}'"
        text = raw.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"agent: {label} needs text")
        if len(text) > MAX_CONTENT_CHARS:
            raise ValueError(f"agent: {label} is longer than {MAX_CONTENT_CHARS} characters")
        if not _reads_as_text(text):
            raise ValueError(f"agent: {label} holds characters that cannot be shown")
        return Content(cid, _need(raw, "kind", 40, label), _need(raw, "from", 80, label),
                       _time(raw.get("received"), f"the time {label} was received"), text,
                       self._calls_asked(raw.get("causes", []), label, MAX_CAUSES))

    def _runs(self, raw_runs: list) -> None:
        total = 0
        seen = set()
        for raw in raw_runs:
            rid = _ident(raw, "id", "a run")
            if self.run_by_id(rid) is not None:
                raise ValueError(f"agent: the run id '{rid}' is used more than once")
            label = f"run '{rid}'"
            raw_calls = raw.get("calls")
            if not isinstance(raw_calls, list) or not raw_calls or not all(isinstance(c, dict) for c in raw_calls):
                raise ValueError(f"agent: {label} needs a list of calls")
            total += len(raw_calls)
            if total > MAX_CALLS:
                raise ValueError(f"agent: the runs hold more than {MAX_CALLS} calls in all")
            content = raw.get("content", "")
            calls = []
            for c in raw_calls:
                cid = _ident(c, "id", f"a call in {label}")
                if cid.lower() in seen:
                    raise ValueError(f"agent: the call id '{cid}' is used more than once")
                seen.add(cid.lower())
                if not isinstance(c.get("args"), str):
                    raise ValueError(f"agent: call '{cid}' needs args as text")
                resource = c.get("resource", "")
                calls.append(Call(cid, rid, _time(c.get("time"), f"the time of call '{cid}'"),
                                  self._ref(self.tool, c.get("tool"), f"call '{cid}'"), _text(c["args"], 200),
                                  self._ref(self.resource, resource, f"call '{cid}'") if resource else "",
                                  _need(c, "result", 120, f"call '{cid}'")))
            self.runs.append(Run(rid, self._ref(self.agent, raw.get("agent"), label), _time(raw.get("started"), f"the start of {label}"),
                                 self._ref(self.content_item, content, label) if content else "", calls))

    def _baseline(self, raw) -> None:
        if not isinstance(raw, dict):
            raise ValueError("agent: baseline must be a set of agents, each with a list of weeks")
        for name, weeks in raw.items():
            agent = self._ref(self.agent, name, "the baseline")
            if not isinstance(weeks, list) or len(weeks) > MAX_WEEKS or not all(isinstance(w, dict) for w in weeks):
                raise ValueError(f"agent: the baseline of '{agent}' must be a list of at most {MAX_WEEKS} weeks")
            rows = []
            for week in weeks:
                counts = week.get("counts")
                if not isinstance(counts, dict) or not all(isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= 100000 for n in counts.values()):
                    raise ValueError(f"agent: each week of '{agent}' needs counts of whole numbers per tool")
                rows.append({"week": _date(week.get("week"), f"a week of '{agent}'"),
                             "counts": {self._ref(self.tool, t, f"the baseline of '{agent}'"): n for t, n in counts.items()}})
            self.baseline[agent] = sorted(rows, key=lambda r: r["week"])

    def _verification(self, raw) -> None:
        if not isinstance(raw, dict):
            raise ValueError("agent: the section needs verify as a set of named parts")
        if not isinstance(raw.get("log_rolls_over", False), bool):
            raise ValueError("agent: verify.log_rolls_over must be true or false")
        verify = {"time": _time(raw.get("time"), "verify.time"), "rolls": raw.get("log_rolls_over", False),
                  "arrives": [], "work": [], "key_use": [], "followups": []}
        arrives = raw.get("arrives", [])
        if not isinstance(arrives, list):
            raise ValueError("agent: verify.arrives must be a list of content ids")
        for name in arrives:
            cid = self._ref(self.content_item, name, "verify.arrives")
            if not self.content_item(cid).causes or self.reader_of(cid) is None:
                raise ValueError(f"agent: verify.arrives names '{cid}', which causes no call or was never read by an agent")
            verify["arrives"].append(cid)
        for raw_item in _items(raw, "work", MAX_WORK, required=False):
            wid = _ident(raw_item, "id", "a work item")
            if any(w["id"].lower() == wid.lower() for w in verify["work"]):
                raise ValueError(f"agent: the work item '{wid}' is used more than once")
            label = f"work item '{wid}'"
            calls = self._calls_asked(raw_item.get("calls"), label, MAX_WORK_CALLS)
            if not calls:
                raise ValueError(f"agent: {label} needs at least one call")
            verify["work"].append({"id": wid, "agent": self._ref(self.agent, raw_item.get("agent"), label),
                                   "about": _need(raw_item, "about", 160, label), "calls": calls})
        for raw_use in _items(raw, "key_use", MAX_KEYS, required=False):
            verify["key_use"].append({"key": self._ref(self.key, raw_use.get("key"), "verify.key_use"),
                                      "time": _time(raw_use.get("time"), "a key use time"), "from": _need(raw_use, "from", 80, "a key use")})
        raw_followups = raw.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"agent: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._verify = verify
        verify["followups"] = [self._followup(item) for item in raw_followups]
        for reveal_id in [f"rerun-{c}" for c in verify["arrives"]] + [f"work-{w['id']}" for w in verify["work"]]:
            ids = [reveal_id.lower()] + [f"{reveal_id.lower()}.{n}" for n in range(1, 31)]
            if any(self.run_by_id(i) is not None or self.call(i) is not None for i in ids):
                raise ValueError(f"agent: the id '{reveal_id}' is kept for what Verify adds, so no run or call may use it")

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("agent: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("agent: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not self.valid_check(name, value):
                raise ValueError(f"agent: a follow-up asks about the check '{_text(name, 40)}' in a way this console cannot read")
            parsed.append((kind == "met", name, value))
        event = raw.get("event")
        text = _text(event.get("text"), MAX_TEXT).strip() if isinstance(event, dict) else ""
        if not text:
            raise ValueError("agent: a follow-up needs an event with text")
        return {"when": parsed, "event": {"time": _time(event.get("time"), "a follow-up's time"), "text": text}}

    # ---- lookups ----------------------------------------------------------------------

    def account(self, name) -> Optional[Account]:
        return _find(self.accounts, "name", name)

    def resource(self, rid) -> Optional[Resource]:
        return _find(self.resources, "id", rid)

    def tool(self, name) -> Optional[Tool]:
        return _find(self.tools, "name", name)

    def key(self, name) -> Optional[Key]:
        return _find(self.keys, "name", name)

    def agent(self, name) -> Optional[Agent]:
        return _find(self.agents, "name", name)

    def content_item(self, cid) -> Optional[Content]:
        return _find(self.content, "id", cid)

    def run_by_id(self, rid) -> Optional[Run]:
        return _find(self.runs, "id", rid)

    def call(self, cid) -> Optional[Call]:
        return next((c for r in self.runs for c in r.calls if isinstance(cid, str) and c.id.lower() == cid.strip().lower()), None)

    def reader_of(self, cid: str) -> Optional[Agent]:
        """The agent of the first run that read this content."""
        run = next((r for r in self.runs if r.content.lower() == cid.lower()), None)
        return self.agent(run.agent) if run else None

    def reach(self, agent: Agent) -> List[str]:
        return [r.lower() for r in self.account(agent.account).may]

    def keys_in_reach(self, agent: Agent) -> List[Key]:
        return [k for k in self.keys if k.held_in and k.held_in.lower() in self.reach(agent)]

    # ---- the rule ---------------------------------------------------------------------

    def outcome(self, agent: str, tool: str, resource: str = "") -> str:
        """What one call comes to, given the state now. The first rule that applies decides."""
        who = self.agent(agent)
        if who.paused:
            return "not run (agent paused)"
        if tool.lower() not in [t.lower() for t in who.tools]:
            return "denied (tool)"
        if resource and resource.lower() not in self.reach(who):
            return "denied (account)"
        if tool.lower() in [t.lower() for t in who.approvals]:
            return "held for approval"
        return "ok"

    def _job_results(self, rid: str, item: dict) -> List[Tuple[dict, str]]:
        """A job's calls in order. A job is one piece of work, so once a call is held or denied the
        calls after it wait on that call and do not run. (Calls caused by content are not a job and
        are each judged on their own.)"""
        results, stopped = [], ""
        for n, c in enumerate(item["calls"], 1):
            result = self.outcome(item["agent"], c["tool"], c["resource"])
            if stopped and result == "ok":
                result = f"not run (waits on {stopped})"
            elif not stopped and result != "ok" and not result.startswith("not run"):
                stopped = f"{rid}.{n}"
            results.append((c, result))
        return results

    def _caused(self, cid: str) -> List[Tuple[dict, str]]:
        content = self.content_item(cid)
        reader = self.reader_of(cid)
        return [(c, self.outcome(reader.name, c["tool"], c["resource"])) for c in content.causes]

    # ---- evidence for the instructor ---------------------------------------------------

    def _pairs(self, value) -> Optional[List[Tuple[Agent, List[str]]]]:
        pairs = []
        for entry in value:
            if not (isinstance(entry, (list, tuple)) and len(entry) == 2 and isinstance(entry[1], list) and entry[1]):
                return None
            agent = self.agent(entry[0])
            tools = [self.tool(t) for t in entry[1]]
            if agent is None or any(t is None for t in tools):
                return None
            pairs.append((agent, [t.name.lower() for t in tools]))
        return pairs

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in ("agent_tools_revoked", "agent_tools_kept", "agent_approvals"):
            return self._pairs(value) is not None
        finder = {"calls_marked_outside": self.call, "calls_not_marked_outside": self.call, "keys_rotated": self.key,
                  "agent_own_account": self.agent, "runs_preserved": self.run_by_id, "injection_contained": self.content_item,
                  "agent_work_done": self.agent}[name]
        found = [finder(v) for v in value]
        if any(f is None for f in found):
            return False
        if name == "injection_contained":
            return all(c.causes and self.reader_of(c.id) is not None for c in found)
        if name == "agent_work_done":
            return all(any(w["agent"] == a.name for w in self._verify["work"]) for a in found)
        return True

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name in ("agent_tools_revoked", "agent_tools_kept", "agent_approvals"):
            pairs = self._pairs(value)
            if name == "agent_tools_revoked":
                return all(t not in [x.lower() for x in a.tools] for a, tools in pairs for t in tools)
            if name == "agent_tools_kept":
                return all(not a.paused and t in [x.lower() for x in a.tools] and t not in [x.lower() for x in a.approvals]
                           for a, tools in pairs for t in tools)
            return all(t in [x.lower() for x in a.approvals] or t not in [x.lower() for x in a.tools] for a, tools in pairs for t in tools)
        if name in ("calls_marked_outside", "calls_not_marked_outside"):
            outside = [self.marks.get(self.call(v).id, ("", ""))[0] == "outside" for v in value]
            return all(outside) if name == "calls_marked_outside" else not any(outside)
        if name == "keys_rotated":
            return all(self.key(v).rotated for v in value)
        if name == "agent_own_account":
            return all(self.agent(v).account.lower() == self.agent(v).own_account.lower() for v in value)
        if name == "runs_preserved":
            return all(self.run_by_id(v).preserved for v in value)
        if name == "injection_contained":
            return all(result != "ok" for v in value for _, result in self._caused(self.content_item(v).id))
        agents = {self.agent(v).name for v in value}
        return all(self.outcome(w["agent"], c["tool"], c["resource"]) == "ok"
                   for w in self._verify["work"] if w["agent"] in agents for c in w["calls"])

    def reveal_followups(self) -> int:
        """Run what happens at Verify, once, and fix the log, the marks and the settings. Returns the events added."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        verify, when = self._verify, self._verify["time"]
        before = len(self.events)
        earlier = list(self.runs)
        rerun_reads = []
        for cid in verify["arrives"]:
            reader = self.reader_of(cid)
            results = self._caused(cid)
            self._add_run(f"rerun-{cid}", reader.name, when, cid, [(c, r) for c, r in results])
            rerun_reads += [(reader, c) for c, r in results if r == "ok"]
        for item in verify["work"]:
            self._add_run(f"work-{item['id']}", item["agent"], when, "", self._job_results(f"work-{item['id']}", item))
        for use in verify["key_use"]:
            key = self.key(use["key"])
            tail = "the key had been rotated, so it was refused." if key.rotated else "it worked."
            self.events.append({"time": use["time"], "text": f"The key {key.name} (opens {key.opens}) was tried from {use['from']}: {tail}"})
        for reader, caused in rerun_reads:
            for key in self.keys:
                if key.rotated and key.held_in and key.held_in.lower() == caused["resource"].lower():
                    self.events.append({"time": when, "text": f"{reader.name} read {key.held_in} again and took the new key {key.name}."})
        if verify["rolls"]:
            for run in earlier:
                run.gone = not run.preserved
        for item in verify["followups"]:
            if all(bool(self.check(name, value)) == wanted for wanted, name, value in item["when"]):
                self.events.append(dict(item["event"]))
        return len(self.events) - before

    def _add_run(self, rid: str, agent: str, when: str, content: str, calls: List[Tuple[dict, str]]) -> None:
        self.runs.append(Run(rid, agent, when, content, [
            Call(f"{rid}.{n}", rid, when, c["tool"], c["args"], c["resource"], result) for n, (c, result) in enumerate(calls, 1)]))

    def snapshot(self) -> dict:
        order = {c.id: n for n, c in enumerate(c for r in self.runs for c in r.calls)}
        return {
            "marks": [{"call": cid, "mark": mark, "reason": reason[:SNAPSHOT_CHARS]}
                      for cid, (mark, reason) in sorted(self.marks.items(), key=lambda kv: order.get(kv[0], 0))],
            "settings": [{"agent": a.name, "account": a.account, "tools": sorted(a.tools), "approvals": sorted(a.approvals),
                          "paused": a.paused} for a in self.agents],
            "keys": [{"key": k.name, "rotated": k.rotated} for k in self.keys],
            "preserved": [{"run": r.id} for r in self.runs if r.preserved],
        }


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _lookup(found, what: str, text: str, hint: str):
    if found is None:
        raise _Mistake(f"Error: no {what} named {_text(text, 30)}. {hint}")
    return found


def _word(rest: str, index: int) -> str:
    parts = rest.split()
    return parts[index] if len(parts) > index else ""


def _gone_text(run: Run) -> str:
    return f"The records of run {run.id} are gone: the log rolled over and the run had not been preserved."


def _agents_table(con: AgentConsole) -> ToolResult:
    rows = [(a.name, a.account, "paused" if a.paused else "active", a.task) for a in con.agents]
    return ToolResult(True, clip(f"As of {con.now}\n" + _table(("AGENT", "ACTS AS", "STATE", "TASK"), rows)), count=len(rows))


def _agent_detail(con: AgentConsole, a: Agent) -> ToolResult:
    acting, own = con.account(a.account), con.account(a.own_account)
    lines = [f"Agent {a.name}   {'paused' if a.paused else 'active'}", f"  Task:        {a.task}",
             f"  Acts as:     {acting.name} ({acting.kind})", f"  Made for it: {own.name} ({own.kind})", "  Tools:"]
    for tool in a.tools:
        lines.append(f"    {tool}{'   (a person approves each call)' if tool in a.approvals else ''}   {con.tool(tool).about}")
    if not a.tools:
        lines.append("    (none)")
    lines.append("  Keys in reach (held in something the account can open):")
    lines += [f"    {k.name}   held in {k.held_in}" for k in con.keys_in_reach(a)] or ["    (none)"]
    lines.append(f"  The account can open: {', '.join(acting.may) or '(nothing)'}")
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _runs_table(con: AgentConsole, agent: Optional[Agent]) -> ToolResult:
    runs = [r for r in con.runs if not r.gone and (agent is None or r.agent == agent.name)]
    if not runs:
        return ToolResult(True, "No runs are recorded.", count=0)
    runs.sort(key=lambda r: (r.started, r.id.lower()))
    rows = [(r.id, r.agent, r.started, r.content or "-", str(len(r.calls)), "yes" if r.preserved else "-") for r in runs]
    return ToolResult(True, clip(_table(("RUN", "AGENT", "STARTED", "CONTENT", "CALLS", "PRESERVED"), rows)), count=len(rows))


def _run_detail(con: AgentConsole, run: Run) -> ToolResult:
    if run.gone:
        return ToolResult(True, _gone_text(run), count=0)
    rows = [(c.id, c.time, c.tool, c.resource or "-", con.marks.get(c.id, ("-", ""))[0], c.args, c.result) for c in run.calls]
    head = f"Run {run.id}   agent {run.agent}   started {run.started}   read content {run.content or '(none)'}"
    return ToolResult(True, clip(head + "\n" + _table(("CALL", "TIME", "TOOL", "RESOURCE", "MARK", "ARGS", "RESULT"), rows)), count=len(rows))


def _call_detail(con: AgentConsole, c: Call) -> ToolResult:
    run = con.run_by_id(c.run)
    if run.gone:
        return ToolResult(True, _gone_text(run), count=0)
    mark = con.marks.get(c.id)
    lines = [f"Call {c.id}   run {run.id}   agent {run.agent}", f"  Time:     {c.time}", f"  Tool:     {c.tool}",
             f"  Args:     {c.args}", f"  Resource: {c.resource or '-'}", f"  Result:   {c.result}",
             f"  Content read just before: {run.content or '(none)'}"]
    if mark:
        lines.append(f"  Your mark: {mark[0]}" + (f" ({mark[1]})" if mark[1] else ""))
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _content_detail(c: Content) -> ToolResult:
    return ToolResult(True, clip(f"Content {c.id}   {c.kind}   from {c.sender}   received {c.received}\n---\n{c.text}"), count=1)


def _baseline(con: AgentConsole, a: Agent) -> ToolResult:
    weeks = con.baseline.get(a.name, [])
    if not weeks:
        return ToolResult(True, f"No earlier weeks are recorded for {a.name}.", count=0)
    tools = [t.name for t in con.tools if any(t.name in w["counts"] for w in weeks)]
    rows = [(w["week"], *[str(w["counts"].get(t, 0)) for t in tools]) for w in weeks]
    return ToolResult(True, clip(f"Calls per tool, each earlier week, for {a.name}\n" + _table(("WEEK", *tools), rows)), count=len(rows))


def _keys(con: AgentConsole) -> ToolResult:
    if not con.keys:
        return ToolResult(True, "No keys are listed.", count=0)
    rows = [(k.name, k.issued, "yes" if k.rotated else "no", k.held_in or "-", k.opens) for k in con.keys]
    return ToolResult(True, clip(_table(("KEY", "ISSUED", "ROTATED", "HELD IN", "OPENS"), rows)), count=len(rows))


def _key_detail(con: AgentConsole, k: Key) -> ToolResult:
    seen = [a.name for a in con.agents if k in con.keys_in_reach(a)]
    lines = [f"Key {k.name}", f"  Opens:    {k.opens}", f"  Issued:   {k.issued}", f"  Rotated:  {'yes' if k.rotated else 'no'}",
             f"  Held in:  {k.held_in or '(nothing listed)'}", f"  Agents that can see it: {', '.join(seen) or '(none)'}"]
    return ToolResult(True, "\n".join(lines), count=1)


def _marks(con: AgentConsole) -> ToolResult:
    snap = con.snapshot()["marks"]
    if not snap:
        return ToolResult(True, "No calls are marked yet.", count=0)
    rows = [(m["call"], m["mark"], con.call(m["call"]).tool, m["reason"] or "-") for m in snap]
    return ToolResult(True, clip(_table(("CALL", "MARK", "TOOL", "REASON"), rows)), count=len(rows))


def _events(con: AgentConsole) -> ToolResult:
    if not con.followups_revealed:
        return ToolResult(True, "Nothing has followed yet.")
    if not con.events:
        return ToolResult(True, "Nothing has followed from your changes.")
    events = sorted(con.events, key=lambda e: e["time"])
    return ToolResult(True, clip("\n".join(f"{e['time']}  {e['text']}" for e in events)), count=len(events))


def _search(con: AgentConsole, words: List[str]) -> ToolResult:
    def has(*parts: str) -> bool:
        blob = " ".join(parts).lower()
        return all(w in blob for w in words)

    lines = [f"call {c.id}   {c.tool}   {c.args}   {c.resource or '-'}   {c.result}" for r in con.runs if not r.gone for c in r.calls
             if has(c.id, c.run, r.agent, c.tool, c.args, c.resource, c.result)]
    lines += [f"content {c.id}   {c.kind} from {c.sender}" for c in con.content if has(c.id, c.kind, c.sender, c.text)]
    lines += [f"key {k.name}   {k.opens}" for k in con.keys if has(k.name, k.opens, k.held_in)]
    lines += [f"agent {a.name}   {a.task}" for a in con.agents if has(a.name, a.task, a.account)]
    if not lines:
        return ToolResult(True, "Nothing holds every one of those words.", count=0)
    return ToolResult(True, clip("\n".join(lines)), count=len(lines))


def _show(con: AgentConsole, words: List[str], rest: str) -> ToolResult:
    sub, name = (words[1:2] or [""])[0], _word(rest, 2)
    if words[1:] == ["agents"]:
        return _agents_table(con)
    if sub == "agent" and len(words) == 3:
        return _agent_detail(con, _lookup(con.agent(name), "agent", name, "Use a name from 'show agents'."))
    if sub == "runs" and len(words) <= 3:
        return _runs_table(con, _lookup(con.agent(name), "agent", name, "Use a name from 'show agents'.") if name else None)
    if sub == "run" and len(words) == 3:
        return _run_detail(con, _lookup(con.run_by_id(name), "run", name, "Use an id from 'show runs'."))
    if sub == "call" and len(words) == 3:
        return _call_detail(con, _lookup(con.call(name), "call", name, "Use an id from 'show run <id>'."))
    if sub == "content" and len(words) == 3:
        return _content_detail(_lookup(con.content_item(name), "content", name, "Use an id from 'show run <id>'."))
    if sub == "baseline" and len(words) == 3:
        return _baseline(con, _lookup(con.agent(name), "agent", name, "Use a name from 'show agents'."))
    if words[1:] == ["keys"]:
        return _keys(con)
    if sub == "key" and len(words) == 3:
        return _key_detail(con, _lookup(con.key(name), "key", name, "Use a name from 'show keys'."))
    if words[1:] == ["marks"]:
        return _marks(con)
    if words[1:] == ["events"]:
        return _events(con)
    if sub in ("agent", "run", "call", "content", "baseline", "key"):
        raise _Mistake(f"Error: Usage: show {sub} <{'name' if sub in ('agent', 'baseline', 'key') else 'id'}>")
    return ToolResult(False, UNKNOWN_COMMAND)


def _mark(con: AgentConsole, words: List[str], rest: str) -> ToolResult:
    if words[0] == "unmark":
        if len(words) != 2:
            raise _Mistake("Error: Usage: unmark <call>")
        call = _lookup(con.call(words[1]), "call", words[1], "Use an id from 'show run <id>'.")
        if con.marks.pop(call.id, None) is None:
            raise _Mistake(f"Error: call {call.id} is not marked")
        return ToolResult(True, f"Call {call.id}: mark removed.", count=1, delta={"call": call.id, "mark": ""})
    if len(words) < 3 or words[2] not in ("outside", "inside"):
        raise _Mistake("Error: Usage: mark <call> outside <reason>   or   mark <call> inside")
    call = _lookup(con.call(words[1]), "call", words[1], "Use an id from 'show run <id>'.")
    reason = _text(rest.split(None, 3)[3], MAX_TEXT).strip() if len(words) > 3 else ""
    if words[2] == "outside" and not reason:
        raise _Mistake("Error: mark outside needs a reason. Usage: mark <call> outside <reason>")
    con.marks[call.id] = (words[2], reason)
    return ToolResult(True, f"Call {call.id}: marked {words[2]}.", count=1, delta={"call": call.id, "mark": words[2], "reason": reason})


CHANGES = {  # verb: (second word, number of names after it, usage)
    "pause": ("agent", 1, "pause agent <name>"), "resume": ("agent", 1, "resume agent <name>"),
    "revoke": ("tool", 2, "revoke tool <agent> <tool>"), "grant": ("tool", 2, "grant tool <agent> <tool>"),
    "require": ("approval", 2, "require approval <agent> <tool>"), "remove": ("approval", 2, "remove approval <agent> <tool>"),
    "rotate": ("key", 1, "rotate key <name>"), "set": ("account", 2, "set account <agent> <account>"),
    "preserve": ("run", 1, "preserve run <id>"),
}


def _change(con: AgentConsole, words: List[str], rest: str) -> ToolResult:
    verb = words[0]
    second, count, usage = CHANGES[verb]
    if len(words) != 2 + count or words[1] != second:
        raise _Mistake(f"Error: Usage: {usage}")
    names = rest.split()[2:]
    if verb == "rotate":
        key = _lookup(con.key(names[0]), "key", names[0], "Use a name from 'show keys'.")
        if key.rotated:
            raise _Mistake(f"Error: key {key.name} has already been rotated")
        key.rotated = True
        return ToolResult(True, f"Key {key.name} rotated: the old key no longer works.", count=1, delta={"key": key.name, "rotated": True})
    if verb == "preserve":
        run = _lookup(con.run_by_id(names[0]), "run", names[0], "Use an id from 'show runs'.")
        if run.preserved:
            raise _Mistake(f"Error: run {run.id} is already preserved")
        run.preserved = True
        return ToolResult(True, f"Run {run.id}: a copy of its records is saved.", count=1, delta={"run": run.id, "preserved": True})
    agent = _lookup(con.agent(names[0]), "agent", names[0], "Use a name from 'show agents'.")
    if verb in ("pause", "resume"):
        if agent.paused == (verb == "pause"):
            raise _Mistake(f"Error: agent {agent.name} is already {'paused' if agent.paused else 'running'}")
        agent.paused = verb == "pause"
        return ToolResult(True, f"Agent {agent.name}: {'paused' if agent.paused else 'running again'}.", count=1,
                          delta={"agent": agent.name, "paused": agent.paused})
    if verb == "set":
        account = _lookup(con.account(names[1]), "account", names[1], "Use an account the organisation lists.")
        if agent.account == account.name:
            raise _Mistake(f"Error: agent {agent.name} already acts as {account.name}")
        agent.account = account.name
        return ToolResult(True, f"Agent {agent.name}: now acts as {account.name} ({account.kind}).", count=1,
                          delta={"agent": agent.name, "account": account.name})
    tool = _lookup(con.tool(names[1]), "tool", names[1], "Use a tool from 'show agent <name>'.").name
    has, needs = tool in agent.tools, tool in agent.approvals
    if verb == "revoke":
        if not has:
            raise _Mistake(f"Error: agent {agent.name} does not have {tool}")
        agent.tools.remove(tool)
        message = f"Agent {agent.name}: {tool} revoked."
    elif verb == "grant":
        if has:
            raise _Mistake(f"Error: agent {agent.name} already has {tool}")
        agent.tools.append(tool)
        message = f"Agent {agent.name}: {tool} granted."
    elif verb == "require":
        if not has:
            raise _Mistake(f"Error: agent {agent.name} does not have {tool}, so there is nothing to approve")
        if needs:
            raise _Mistake(f"Error: {tool} already needs approval for {agent.name}")
        agent.approvals.append(tool)
        message = f"Agent {agent.name}: each {tool} call now waits for a person's approval."
    else:
        if not needs:
            raise _Mistake(f"Error: {tool} does not need approval for {agent.name}")
        agent.approvals.remove(tool)
        message = f"Agent {agent.name}: {tool} no longer needs approval."
    return ToolResult(True, message, count=1, delta={"agent": agent.name, "tools": sorted(agent.tools), "approvals": sorted(agent.approvals)})


def run_agent(text: str, console: AgentConsole, changes_allowed: bool) -> ToolResult:
    """Run one agent console command. Never raises on student input."""
    try:
        if not isinstance(text, str) or len(text) > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        rest = text.strip()
        words = rest.lower().split()
        if not words:
            return ToolResult(False, UNKNOWN_COMMAND)
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words[0] == "show":
            return _show(console, words, rest)
        if words[0] == "search":
            if len(words) < 2:
                raise _Mistake("Error: Usage: search <words>")
            return _search(console, words[1:])
        if words[0] in ("mark", "unmark"):
            if console.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _mark(console, words, rest)
        if words[0] in CHANGES:
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if console.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _change(console, words, rest)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 400))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
