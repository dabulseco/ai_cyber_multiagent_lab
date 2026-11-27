from __future__ import annotations
from typing import Dict, List, Optional
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

TIMESTAMP_COL = "timestamp"

SOURCE_COLORS: Dict[str, str] = {"Crew Run": "#636EFA", "Guided Walkthrough": "#EF553B"}


# ---- Scenario Lab: generic CSV artifact charting ----------------------------------

def numeric_value_columns(df: pd.DataFrame, min_ratio: float = 0.5, min_unique: int = 3) -> List[str]:
    """Numeric (non-timestamp) columns that look like a measured quantity (e.g. bytes_out,
    cost_usd) rather than a low-cardinality code column that happens to be an int (e.g.
    an HTTP status column of 200/404). Ratio-based because these evidence CSVs are only
    a handful of rows each, so an absolute unique-count cutoff would never fire."""
    if len(df) == 0:
        return []
    out = []
    for col in df.columns:
        if col == TIMESTAMP_COL or not pd.api.types.is_numeric_dtype(df[col]):
            continue
        nunique = df[col].nunique()
        if nunique >= min_unique and (nunique / len(df)) >= min_ratio:
            out.append(col)
    return out


def categorical_candidate_columns(df: pd.DataFrame, numeric_cols: List[str]) -> List[str]:
    """Non-timestamp, non-numeric-value columns, highest-cardinality first."""
    cols = [c for c in df.columns if c != TIMESTAMP_COL and c not in numeric_cols]
    return sorted(cols, key=lambda c: df[c].nunique(), reverse=True)


def build_artifact_value_chart(df: pd.DataFrame, value_col: str) -> go.Figure:
    d = df.copy()
    d[TIMESTAMP_COL] = pd.to_datetime(d[TIMESTAMP_COL], utc=True)
    d = d.sort_values(TIMESTAMP_COL)
    fig = px.line(d, x=TIMESTAMP_COL, y=value_col, markers=True, title=f"{value_col} over time")
    fig.update_layout(xaxis_title="Time", yaxis_title=value_col, showlegend=False)
    return fig


def build_artifact_bar_chart(df: pd.DataFrame, category_col: str) -> go.Figure:
    counts = df[category_col].value_counts().reset_index()
    counts.columns = [category_col, "count"]
    fig = px.bar(counts, x=category_col, y="count", title=f"Event count by {category_col}")
    fig.update_layout(xaxis_title=category_col, yaxis_title="Count", showlegend=False)
    return fig


def build_artifact_timeline_chart(df: pd.DataFrame, category_col: str) -> go.Figure:
    d = df.copy()
    d[TIMESTAMP_COL] = pd.to_datetime(d[TIMESTAMP_COL], utc=True)
    fig = px.scatter(d, x=TIMESTAMP_COL, y=category_col, color=category_col,
                      title=f"Timeline by {category_col}")
    fig.update_layout(xaxis_title="Time", yaxis_title=category_col)
    return fig


# ---- Instructor Dashboard: duration_s from interaction_log events -----------------

def build_duration_bar_chart(df: pd.DataFrame, group_col: str) -> go.Figure:
    agg = df.groupby(group_col, as_index=False)["duration_s"].mean().sort_values(
        "duration_s", ascending=False
    )
    fig = px.bar(agg, x=group_col, y="duration_s", title=f"Average duration by {group_col}")
    fig.update_layout(xaxis_title=group_col, yaxis_title="Duration (s)", showlegend=False)
    fig.update_xaxes(tickangle=-30)
    return fig


def build_duration_timeline_chart(df: pd.DataFrame, color_col: Optional[str] = None) -> go.Figure:
    d = df.copy()
    d[TIMESTAMP_COL] = pd.to_datetime(d[TIMESTAMP_COL])
    d = d.sort_values(TIMESTAMP_COL)
    fig = px.scatter(
        d, x=TIMESTAMP_COL, y="duration_s", color=color_col,
        color_discrete_map=SOURCE_COLORS if color_col == "source" else None,
        title="Duration over time (all sessions)",
    )
    fig.update_layout(xaxis_title="Time", yaxis_title="Duration (s)")
    return fig


# ---- Crew Run / Guided Walkthrough: per-run step_results / completed list ---------

def build_step_metric_chart(
    step_results: List[Dict], metric: str = "duration_s", title: Optional[str] = None
) -> Optional[go.Figure]:
    """Bar chart of `metric` from each step's technical_detail, keyed by step title.
    Shared by Crew Run's step_results and Guided Walkthrough's completed list -- both
    are lists of {..., "title", "technical_detail"} dicts of identical shape. Returns
    None if no step in the list carries this metric."""
    rows = [
        {"step": r.get("title", r.get("step_id", "?")), metric: r["technical_detail"].get(metric)}
        for r in step_results
        if r.get("technical_detail", {}).get(metric) is not None
    ]
    if not rows:
        return None
    df = pd.DataFrame(rows)
    fig = px.bar(df, x="step", y=metric, title=title or f"{metric} by step")
    fig.update_layout(xaxis_title="Step", yaxis_title=metric, showlegend=False)
    fig.update_xaxes(tickangle=-30)
    return fig
