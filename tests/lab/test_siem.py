from pathlib import Path
import pytest
from core.lab.world import World
from core.lab.siem import run_query

EVENTS = World.load(Path(__file__).resolve().parents[2] / "data" / "worlds" / "credential_theft_vpn").events


def test_field_search_and_wildcards():
    r = run_query("search index=vpn src_ip=185.199.*", EVENTS)
    assert r.error is None and r.total == 4 and r.truncated is False
    assert run_query('search USER="jlee" status!=success index=vpn src_ip=185.199.111.42', EVENTS).total == 3


def test_bare_keyword_matches_any_field():
    assert run_query("search export_q1", EVENTS).total == 1


def test_stats_count_by_and_sort_head():
    r = run_query("search index=vpn status=failure | stats count by src_ip | sort -count | head 1", EVENTS)
    assert r.columns == ["src_ip", "count"] and len(r.rows) == 1 and int(r.rows[0]["count"]) >= 3


def test_distinct_count_table_and_where():
    assert run_query("search index=vpn user=jlee | stats dc(src_ip)", EVENTS).rows[0]["dc(src_ip)"] == 2
    r = run_query("search index=fileshare | where bytes > 40000000 | table timestamp,user,uri", EVENTS)
    assert r.columns == ["timestamp", "user", "uri"] and r.rows[0]["uri"] == "/finance/export_q1.csv"


def test_large_results_are_truncated_not_dropped():
    r = run_query("search *", EVENTS)
    assert r.total == 248 and len(r.rows) == 100 and r.truncated is True


@pytest.mark.parametrize("q,err", [
    ("", "Error: empty search. Try: search index=vpn"),
    ("   ", "Error: empty search. Try: search index=vpn"),
    ("stats count", "Error: a query must start with the 'search' command"),
    ("search index=vpn |", "Error: empty command after '|'"),
    ("search index=vpn | frobnicate", "Error: unknown command 'frobnicate'"),
    ("search index=vpn | head abc", "Error in 'head' command: 'abc' is not a number"),
    ('search user="jlee', "Error in 'search' command: unbalanced quote"),
])
def test_malformed_queries_return_error_lines(q, err):
    r = run_query(q, EVENTS)
    assert r.error == err and r.rows == []


def test_unknown_field_lists_available_fields():
    r = run_query("search ip=1.2.3.4", EVENTS)
    assert r.error.startswith("Error in 'search' command: unknown field 'ip'. Available fields: timestamp, index")


def test_fields_available_after_stats_are_the_stats_columns():
    r = run_query("search index=vpn | stats count by user | sort -bytes", EVENTS)
    assert r.error == "Error in 'sort' command: unknown field 'bytes'. Available fields: user, count"


def test_where_compares_timestamps_and_the_input_events_are_not_modified():
    before = [dict(e) for e in EVENTS]
    r = run_query('search src_ip=185.199.111.42 | where timestamp >= "2026-03-04T08:12:30Z" | sort -timestamp', EVENTS)
    assert r.total == 3 and [row["status"] for row in r.rows] == ["success", "success", "failure"]
    assert r.rows[0]["index"] == "fileshare"
    assert EVENTS == before
