"""Simulated SIEM query console.

A small, documented query language in the style of real SIEM search languages:

    search index=vpn user=jlee status!=success | stats count by src_ip | sort -count | head 5

Commands: search, where, stats, table, sort, head. Output is produced by this
code only (never by a language model), so every student gets the same result
for the same query. Student input never raises: mistakes come back as an error line.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
import re
import shlex

from core.lab.world import EVENT_COLUMNS

Rows = List[dict]


@dataclass
class QueryResult:
    columns: List[str] = field(default_factory=list)
    rows: Rows = field(default_factory=list)
    total: int = 0
    truncated: bool = False
    error: Optional[str] = None


class QueryError(Exception):
    """A mistake in the student's query. The message is shown as-is."""


def _cmd_error(cmd: str, detail: str) -> QueryError:
    return QueryError(f"Error in '{cmd}' command: {detail}")


def _resolve_field(cmd: str, name: str, columns: List[str]) -> str:
    for col in columns:
        if col.lower() == name.lower():
            return col
    raise _cmd_error(cmd, f"unknown field '{name}'. Available fields: {', '.join(columns)}")


def _split_pipeline(query: str) -> List[str]:
    """Split on '|' except inside double quotes."""
    segments, current, in_quote = [], [], False
    for ch in query:
        if ch == '"':
            in_quote = not in_quote
        if ch == "|" and not in_quote:
            segments.append("".join(current))
            current = []
        else:
            current.append(ch)
    segments.append("".join(current))
    return segments


def _tokens(cmd: str, text: str) -> List[str]:
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        raise _cmd_error(cmd, "unbalanced quote")


def _as_number(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _wildcard_match(pattern: str, value: str) -> bool:
    regex = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.fullmatch(regex, value, flags=re.IGNORECASE | re.DOTALL) is not None


_TERM_RE = re.compile(r"^([A-Za-z_]\w*)(!=|=)(.*)$", re.DOTALL)


def _search(rows: Rows, columns: List[str], arg_text: str) -> Tuple[Rows, List[str]]:
    for token in _tokens("search", arg_text):
        match = _TERM_RE.match(token)
        if match:
            col = _resolve_field("search", match.group(1), columns)
            negate, pattern = match.group(2) == "!=", match.group(3)
            rows = [r for r in rows if _wildcard_match(pattern, str(r.get(col, ""))) != negate]
        elif token == "*":
            continue
        elif "*" in token:
            rows = [r for r in rows if any(_wildcard_match(token, str(v)) for v in r.values())]
        else:
            needle = token.lower()
            rows = [r for r in rows if any(needle in str(v).lower() for v in r.values())]
    return rows, columns


_WHERE_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*(!=|>=|<=|=|>|<)\s*(.+?)\s*$", re.DOTALL)
_OPS: Dict[str, Callable] = {
    "=": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
}


def _where(rows: Rows, columns: List[str], arg_text: str) -> Tuple[Rows, List[str]]:
    match = _WHERE_RE.match(arg_text)
    if not match:
        raise _cmd_error("where", "expected: where <field> <operator> <value>, with an operator from = != > < >= <=")
    col = _resolve_field("where", match.group(1), columns)
    op = _OPS[match.group(2)]
    target = match.group(3).strip().strip('"').strip("'")
    target_num = _as_number(target)

    def keep(row: dict) -> bool:
        value = row.get(col, "")
        value_num = _as_number(value)
        if target_num is not None and value_num is not None:
            return op(value_num, target_num)
        return op(str(value).lower(), target.lower())

    return [r for r in rows if keep(r)], columns


def _field_list(cmd: str, text: str, columns: List[str]) -> List[str]:
    names = [n for n in re.split(r"[,\s]+", text.strip()) if n]
    return [_resolve_field(cmd, n, columns) for n in names]


_STATS_RE = re.compile(r"^\s*(count|dc\(\s*([A-Za-z_]\w*)\s*\))(?:\s+by\s+(.+))?\s*$", re.IGNORECASE | re.DOTALL)


def _stats(rows: Rows, columns: List[str], arg_text: str) -> Tuple[Rows, List[str]]:
    match = _STATS_RE.match(arg_text)
    if not match:
        raise _cmd_error("stats", "expected: stats count [by <field>] or stats dc(<field>) [by <field>]")
    dc_field = _resolve_field("stats", match.group(2), columns) if match.group(2) else None
    by = _field_list("stats", match.group(3), columns) if match.group(3) else []
    out_name = f"dc({dc_field})" if dc_field else "count"

    groups: Dict[tuple, list] = {}
    for row in rows:
        groups.setdefault(tuple(row.get(f, "") for f in by), []).append(row)
    if not by and not groups:
        groups[()] = []

    out_rows = []
    for key, members in groups.items():
        value = len({m.get(dc_field, "") for m in members}) if dc_field else len(members)
        out_rows.append({**dict(zip(by, key)), out_name: value})
    return out_rows, by + [out_name]


def _table(rows: Rows, columns: List[str], arg_text: str) -> Tuple[Rows, List[str]]:
    fields = _field_list("table", arg_text, columns)
    if not fields:
        raise _cmd_error("table", "no fields given. Example: table timestamp,user,src_ip")
    return [{f: r.get(f, "") for f in fields} for r in rows], fields


def _sort(rows: Rows, columns: List[str], arg_text: str) -> Tuple[Rows, List[str]]:
    arg = arg_text.strip()
    if not arg or len(arg.split()) != 1:
        raise _cmd_error("sort", "expected: sort <field> or sort -<field>")
    descending = arg.startswith("-")
    col = _resolve_field("sort", arg.lstrip("+-"), columns)
    numeric = bool(rows) and all(_as_number(r.get(col)) is not None for r in rows)
    key = (lambda r: _as_number(r.get(col))) if numeric else (lambda r: str(r.get(col, "")).lower())
    return sorted(rows, key=key, reverse=descending), columns


def _head(rows: Rows, columns: List[str], arg_text: str) -> Tuple[Rows, List[str]]:
    arg = arg_text.strip()
    if not arg:
        return rows[:10], columns
    if not arg.isdigit():
        raise _cmd_error("head", f"'{arg}' is not a number")
    return rows[: int(arg)], columns


_COMMANDS = {"where": _where, "stats": _stats, "table": _table, "sort": _sort, "head": _head}


def run_query(query: str, events: List[dict], max_rows: int = 100) -> QueryResult:
    """Run a student's query against the world's events. Never raises on student input."""
    try:
        if not (query or "").strip():
            raise QueryError("Error: empty search. Try: search index=vpn")
        segments = [s.strip() for s in _split_pipeline(query)]
        if any(not s for s in segments):
            raise QueryError("Error: empty command after '|'")

        rows: Rows = events
        columns = list(EVENT_COLUMNS)
        for position, segment in enumerate(segments):
            name, _, arg_text = segment.partition(" ")
            name = name.lower()
            if position == 0:
                if name != "search":
                    raise QueryError("Error: a query must start with the 'search' command")
                rows, columns = _search(rows, columns, arg_text)
            elif name == "search":
                rows, columns = _search(rows, columns, arg_text)
            elif name in _COMMANDS:
                rows, columns = _COMMANDS[name](rows, columns, arg_text)
            else:
                raise QueryError(f"Error: unknown command '{name}'")

        out = [{c: r.get(c, "") for c in columns} for r in rows]
        return QueryResult(columns=columns, rows=out[:max_rows], total=len(out), truncated=len(out) > max_rows)
    except QueryError as exc:
        return QueryResult(error=str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return QueryResult(error="Error: the search could not be run. Check the query and try again.")
