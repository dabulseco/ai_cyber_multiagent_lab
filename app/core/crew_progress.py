"""Run a long multi-agent investigation off the page's thread and report what it is doing.

A stage can take minutes on a local model. Run in the page's own thread, the page could show nothing but
"Running..." until each stage finished. Here the run goes in a worker thread; its stage callbacks are
queued and handed back on the calling thread (Streamlit elements may only be drawn there), and between
them `on_tick` is given a label naming the stage that is running and how long it has taken.
"""
from __future__ import annotations

import queue
import threading
import time
from typing import Any, Callable, Dict, Optional


def format_seconds(seconds: float) -> str:
    seconds = int(seconds)
    return f"{seconds // 60}m {seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


def progress_label(stage: str, number: int, total: int, stage_seconds: float, run_seconds: float) -> str:
    return (f"Running {stage} (stage {number} of {total}): {format_seconds(stage_seconds)} on this stage, "
            f"{format_seconds(run_seconds)} in all")


def run_with_progress(
    job: Callable[[Callable, Callable], Any],
    on_stage: Callable[[str, str, Dict[str, Any]], None],
    on_tick: Callable[[str], None],
    tick_seconds: float = 1.0,
    clock: Callable[[], float] = time.monotonic,
) -> Any:
    """Run `job(on_stage, on_start)` in a worker thread and return its result, or raise its exception.

    `on_stage` and `on_tick` are only ever called on the calling thread."""
    events: "queue.Queue[tuple]" = queue.Queue()
    outcome: Dict[str, Any] = {}

    def work() -> None:
        try:
            outcome["result"] = job(lambda *a: events.put(("stage",) + a), lambda *a: events.put(("start",) + a))
        except BaseException as exc:  # handed back to the caller below
            outcome["error"] = exc
        finally:
            events.put(("end",))

    started = clock()
    running: Optional[tuple] = None  # (stage, number, total, when it started)
    worker = threading.Thread(target=work, name="crew-run", daemon=True)
    worker.start()
    while True:
        try:
            event = events.get(timeout=tick_seconds)
        except queue.Empty:
            event = None
        if event is not None:
            kind = event[0]
            if kind == "end":
                break
            if kind == "start":
                running = (event[1], event[2], event[3], clock())
            else:
                running = None
                on_stage(*event[1:])
        if running is not None:
            stage, number, total, stage_started = running
            now = clock()
            on_tick(progress_label(stage, number, total, now - stage_started, now - started))
    worker.join()
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("result")
