"""Crew Run: progress while a stage runs, and counts made by code for the model to use."""
import threading
import time

import pytest

from core.crew_progress import format_seconds, progress_label, run_with_progress


def test_labels_name_the_stage_and_both_times():
    assert format_seconds(7.9) == "7s" and format_seconds(130) == "2m 10s"
    assert progress_label("SOC Analyst", 1, 5, 75, 80) == (
        "Running SOC Analyst (stage 1 of 5): 1m 15s on this stage, 1m 20s in all")


def test_ticks_arrive_while_a_stage_runs_and_callbacks_stay_on_the_calling_thread():
    caller = threading.current_thread()
    stages, ticks, threads = [], [], set()

    def job(on_stage, on_start):
        on_start("SOC Analyst", 1, 2)
        time.sleep(0.25)
        on_stage("SOC Analyst", "found it", {"duration_s": 0.25})
        on_start("Final Synthesis", 2, 2)
        time.sleep(0.15)
        on_stage("Final Synthesis", "report", {})
        return {"final_report": "report"}

    def on_stage(name, text, detail):
        threads.add(threading.current_thread())
        stages.append((name, text))

    def on_tick(label):
        threads.add(threading.current_thread())
        ticks.append(label)

    result = run_with_progress(job, on_stage, on_tick, tick_seconds=0.05)
    assert result == {"final_report": "report"}
    assert stages == [("SOC Analyst", "found it"), ("Final Synthesis", "report")]
    assert any("SOC Analyst (stage 1 of 2)" in t for t in ticks)
    assert any("Final Synthesis (stage 2 of 2)" in t for t in ticks)
    assert threads == {caller}


def test_an_error_in_the_run_is_raised_to_the_caller():
    def job(on_stage, on_start):
        on_start("SOC Analyst", 1, 5)
        raise RuntimeError("model gone")

    with pytest.raises(RuntimeError, match="model gone"):
        run_with_progress(job, lambda *a: None, lambda label: None, tick_seconds=0.01)


def test_the_orchestrator_announces_every_stage_in_order(monkeypatch):
    from core import crew_orchestrator as orch

    monkeypatch.setattr(orch, "generate", lambda **kw: "output")
    monkeypatch.setattr(orch, "build_casefile", lambda scenario, root: "casefile")
    monkeypatch.setattr(orch, "_artifact_text", lambda root, scenario: "")
    started = []
    orch.run_multiagent_lab(model="m", scenario={"id": "s", "title": "T"}, project_root=None, objective="o",
                            prefer_crewai=False, on_start=lambda name, n, total: started.append((name, n, total)))
    assert started == [(name, n, len(orch.STAGE_NAMES)) for n, name in enumerate(orch.STAGE_NAMES, 1)]


def test_csv_counts_are_made_by_code_and_add_up(tmp_path):
    from core.crew_orchestrator import csv_counts

    path = tmp_path / "web.csv"
    path.write_text("time,uri,status,bytes\n1,/a,200,10\n2,/a,200,20\n3,/b,503,30\n", encoding="utf-8")
    text = csv_counts(path)
    assert "Rows: 3" in text
    assert "uri: /a = 2, /b = 1 (total 3)" in text
    assert "status: 200 = 2, 503 = 1 (total 3)" in text
    assert "bytes: total 60, smallest 10, largest 30" in text
    assert "time:" not in text  # every value differs: nothing to count


def test_the_traffic_spike_counts_reach_the_final_synthesis():
    from pathlib import Path
    import json
    from core.crew_orchestrator import build_synthesis_prompt, counted_facts

    root = Path(__file__).resolve().parents[1]
    scenario = json.loads((root / "data" / "incidents" / "availability_incident_ddos.json").read_text(encoding="utf-8"))
    facts = counted_facts(root, scenario)
    assert "uri: /admissions = 6, /financial-aid = 3, /apply = 2 (total 11)" in facts
    prompt = build_synthesis_prompt(scenario, "objective", "", {"SOC Analyst": "notes"}, facts)
    assert "must agree with them" in prompt and "/admissions = 6" in prompt
    assert "Counts taken" not in build_synthesis_prompt(scenario, "objective", "", {})


def test_the_crewai_agents_get_a_window_that_fits_their_prompt(monkeypatch):
    import sys
    import types
    from core import crew_orchestrator as orch
    from core.ollama_client import context_window

    made = {}

    class LLM:
        def __init__(self, **kw):
            made.update(kw)

    class Crew:
        def __init__(self, agents, tasks, **kw):
            self.task = tasks[0]

        def kickoff(self):
            return types.SimpleNamespace(tasks_output=[types.SimpleNamespace(raw="finding")])

    fake = types.SimpleNamespace(LLM=LLM, Crew=Crew, Agent=lambda **kw: kw, Task=lambda **kw: kw,
                                 Process=types.SimpleNamespace(sequential="sequential"))
    monkeypatch.setitem(sys.modules, "crewai", fake)
    monkeypatch.setattr(orch, "generate", lambda **kw: "report")
    monkeypatch.setattr(orch, "build_casefile", lambda scenario, root: "casefile " * 4000)  # a long casefile
    monkeypatch.setattr(orch, "_artifact_text", lambda root, scenario: "")
    run = orch.run_multiagent_lab(model="m", scenario={"id": "s", "title": "T"}, project_root=None, objective="o")
    assert run["execution_mode"] == "CrewAI"
    assert made["num_ctx"] >= context_window("casefile " * 4000) and made["num_ctx"] > 8192
