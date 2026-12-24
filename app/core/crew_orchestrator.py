from __future__ import annotations
from pathlib import Path
from typing import Any, Callable, Dict, Optional
import json
import logging
import time
import traceback

from core.ollama_client import context_window, generate, OLLAMA_URL
from core.simulation import build_casefile, scenario_artifact_paths

logger = logging.getLogger(__name__)

# Called as on_stage(stage_name, output_text, detail) immediately after each
# agent (and the final synthesis) completes, so the UI can reveal results live
# instead of waiting for the whole run to finish. `detail` carries the same kind
# of technical facts (model, temperature, prompt/response char counts, duration_s)
# that guided_workflow.py's execute_step() captures, so Crew Run's live panel can
# show the same granularity as Guided Walkthrough. Optional / no-op if None.
StageCallback = Optional[Callable[[str, str, Dict[str, Any]], None]]

def _emit(on_stage: StageCallback, stage_name: str, output_text: str, detail: Optional[Dict[str, Any]] = None) -> None:
    if on_stage is not None:
        on_stage(stage_name, output_text, detail or {})

# Called as on_start(stage_name, number, total) just before each agent (and the final synthesis)
# asks the model, so the UI can say what is running while a stage that takes minutes is under way.
StartCallback = Optional[Callable[[str, int, int], None]]


def _announce(on_start: StartCallback, stage_name: str) -> None:
    if on_start is not None:
        on_start(stage_name, STAGE_NAMES.index(stage_name) + 1, len(STAGE_NAMES))

AGENT_SPECS = {
    "SOC Analyst": "Focus on evidence triage, timeline reconstruction, and separating observed facts from inference.",
    "Threat Hunter": "Focus on attacker behavior, plausible techniques, lateral movement, detection gaps, and alternative hypotheses.",
    "Incident Responder": "Focus on containment, eradication, recovery, and operational prioritization.",
    "Security Reviewer": "Focus on uncertainty, overclaiming, teaching clarity, and whether conclusions are justified by evidence.",
}

# What CrewAI adds around a task's prompt (role, goal, backstory, the expected output), with room to spare.
CREWAI_WRAPPING_CHARS = 3000

# Every stage a run goes through, in order.
STAGE_NAMES = list(AGENT_SPECS) + ["Final Synthesis"]

FINAL_SYNTHESIS_SYSTEM = (
    "You are the lead instructor synthesizing a cybersecurity incident lab. "
    "Produce a clear markdown report with sections: Confirmed Facts, Likely Inferences, Remaining Unknowns, "
    "Recommended Immediate Actions, Recommended Longer-Term Controls, and Notes for Students."
)

AGENT_ANALYST_SYSTEM = "You are a careful cybersecurity analyst in an educational simulation. Be precise and do not overclaim."
AGENT_TEMPERATURE = 0.2
SYNTHESIS_TEMPERATURE = 0.15

def build_agent_prompt(casefile: str, artifacts: str, rag_context: str, student_notes: str, objective: str, agent_name: str, role: str) -> str:
    return f"""
    Scenario casefile:
    {casefile}

    Evidence artifacts:
    {artifacts}

    Retrieved knowledge context:
    {rag_context}

    Student notes:
    {student_notes}

    Objective:
    {objective}

    Your role:
    {agent_name} — {role}

    Instructions:
    - Use markdown headings
    - Distinguish facts from inference
    - Do not invent artifacts or indicators not in evidence
    - If evidence is weak, say so explicitly
    - Include 3-5 most important findings
    """

def build_synthesis_prompt(scenario: dict, objective: str, rag_context: str, agent_outputs: Dict[str, str],
                           counted: str = "") -> str:
    joined = "\n\n".join([f"## {k}\n{v}" for k, v in agent_outputs.items()])
    counts = f"""
    Counts taken from the evidence files by the lab's code. Use them as given: every count, total and
    breakdown in your report must agree with them, and the parts of a breakdown must add up to its total.
    {counted}
    """ if counted else ""
    return f"""
    Scenario title: {scenario['title']}
    Objective: {objective}
{counts}
    Retrieved knowledge context:
    {rag_context}

    Agent outputs:
    {joined}
    """


# A column with at most this many different values is counted value by value.
COUNTED_MAX_VALUES = 12


def csv_counts(path: Path) -> str:
    """Counts of a CSV evidence file, made by code so that no model has to count rows: the number of
    rows, how often each value occurs in columns with few different values, and totals of byte columns."""
    import csv
    from collections import Counter

    with Path(path).open(encoding="utf-8", errors="ignore", newline="") as fh:
        rows = list(csv.DictReader(fh))
    lines = [f"[Counted by the lab: {Path(path).name}]", f"Rows: {len(rows)}"]
    for column in (rows[0].keys() if rows else []):
        values = [(r.get(column) or "").strip() for r in rows]
        if "byte" in column.lower():
            try:
                numbers = [float(v) for v in values if v]
            except ValueError:
                numbers = []
            if numbers:
                lines.append(f"{column}: total {sum(numbers):,.0f}, smallest {min(numbers):,.0f}, largest {max(numbers):,.0f}")
                continue
        counts = Counter(values)
        if 1 < len(counts) <= COUNTED_MAX_VALUES and len(counts) < len(rows):
            parts = ", ".join(f"{value or '(blank)'} = {n}" for value, n in counts.most_common())
            lines.append(f"{column}: {parts} (total {len(rows)})")
    return "\n".join(lines)


def counted_facts(project_root: Optional[Path], scenario: dict) -> str:
    """The counts of every CSV evidence file in a scenario, or an empty string when there are none."""
    if project_root is None:
        return ""
    sheets = []
    for path in scenario_artifact_paths(Path(project_root), scenario):
        if path.suffix.lower() == ".csv":
            try:
                sheets.append(csv_counts(path))
            except (OSError, UnicodeError):
                continue
    return "\n\n".join(sheets)

def _artifact_text(project_root: Path, scenario: dict, max_per_file: int = 2500) -> str:
    chunks = []
    for path in scenario_artifact_paths(project_root, scenario):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            chunk = f"[Artifact: {path.name}]\n{text[:max_per_file]}"
            if path.suffix.lower() == ".csv":
                # Counted by code and placed after the file, so the model does not have to count rows itself.
                chunk += "\n\n" + csv_counts(path)
            chunks.append(chunk)
        except Exception:
            continue
    return "\n\n".join(chunks)

def _sequential_agent_run(
    model: str,
    scenario: dict,
    project_root: Path,
    objective: str,
    student_notes: str,
    rag_context: str,
    on_stage: StageCallback = None,
    on_start: StartCallback = None,
) -> Dict[str, str]:
    casefile = build_casefile(scenario, project_root)
    artifacts = _artifact_text(project_root, scenario)
    outputs = {}
    for agent_name, role in AGENT_SPECS.items():
        prompt = build_agent_prompt(casefile, artifacts, rag_context, student_notes, objective, agent_name, role)
        _announce(on_start, agent_name)
        t0 = time.time()
        output = generate(model=model, prompt=prompt, system=AGENT_ANALYST_SYSTEM, temperature=AGENT_TEMPERATURE)
        detail = {
            "agent_name": agent_name,
            "agent_role": role,
            "model": model,
            "temperature": AGENT_TEMPERATURE,
            "prompt_chars": len(prompt),
            "response_chars": len(output),
            "duration_s": round(time.time() - t0, 2),
        }
        outputs[agent_name] = output
        _emit(on_stage, agent_name, output, detail)
    return outputs

def _final_synthesis(
    model: str,
    scenario: dict,
    objective: str,
    rag_context: str,
    agent_outputs: Dict[str, str],
    on_stage: StageCallback = None,
    on_start: StartCallback = None,
    project_root: Optional[Path] = None,
) -> str:
    prompt = build_synthesis_prompt(scenario, objective, rag_context, agent_outputs, counted_facts(project_root, scenario))
    _announce(on_start, "Final Synthesis")
    t0 = time.time()
    report = generate(model=model, prompt=prompt, system=FINAL_SYNTHESIS_SYSTEM, temperature=SYNTHESIS_TEMPERATURE)
    detail = {
        "model": model,
        "temperature": SYNTHESIS_TEMPERATURE,
        "num_agents": len(agent_outputs),
        "prompt_chars": len(prompt),
        "response_chars": len(report),
        "duration_s": round(time.time() - t0, 2),
    }
    _emit(on_stage, "Final Synthesis", report, detail)
    return report

def _try_crewai(
    model: str,
    scenario: dict,
    project_root: Path,
    objective: str,
    student_notes: str,
    rag_context: str,
    on_stage: StageCallback = None,
    on_start: StartCallback = None,
):
    try:
        from crewai import Agent, Task, Crew, Process, LLM
    except Exception as exc:
        raise RuntimeError(f"CrewAI import failed: {exc}")

    casefile = build_casefile(scenario, project_root)
    artifacts = _artifact_text(project_root, scenario)

    # CrewAI defaults to an OpenAI-backed LLM via LiteLLM unless one is passed
    # explicitly, which fails with AuthenticationError since this app never
    # configures an OpenAI key — it's meant to run entirely against Ollama.
    # temperature is set explicitly to match AGENT_TEMPERATURE used by the
    # Sequential path and Guided Walkthrough — otherwise CrewAI/LiteLLM falls
    # back to its own default, silently diverging in sampling behavior.
    # num_ctx: room for the longest agent prompt, CrewAI's own wrapping and the answer, as generate() asks for
    # (see context_window). One size for every agent, so Ollama does not reload the model between them.
    prompts = {name: build_agent_prompt(casefile, artifacts, rag_context, student_notes, objective, name, role)
               for name, role in AGENT_SPECS.items()}
    window = max(context_window(p + " " * CREWAI_WRAPPING_CHARS) for p in prompts.values())
    ollama_llm = LLM(model=f"ollama/{model}", base_url=OLLAMA_URL, temperature=AGENT_TEMPERATURE, num_ctx=window)

    # Each agent runs as its own single-task Crew, one at a time, rather than one
    # multi-task Crew. This is functionally equivalent here (tasks never actually
    # shared CrewAI-managed context between roles) and gives a real per-stage result
    # the instant each agent finishes, instead of only after the whole crew completes —
    # required for the live stage-by-stage reveal in the UI.
    agent_outputs: Dict[str, str] = {}
    raw_parts = []
    for name, role in AGENT_SPECS.items():
        agent = Agent(
            role=name,
            goal=role,
            backstory=(
                "You are part of a local classroom cybersecurity simulation using evidence review and "
                "grounded reasoning. Be precise and do not overclaim."
            ),
            llm=ollama_llm,
            verbose=False,
            allow_delegation=False,
        )
        # Uses the same build_agent_prompt() as the Sequential path and Guided
        # Walkthrough, so all three execution modes ask the model the same thing —
        # previously this built its own separate, shorter prompt here, which was
        # the likely cause of CrewAI-mode reports reading noticeably thinner.
        prompt = prompts[name]
        task = Task(
            description=prompt,
            expected_output=(
                f"A markdown analysis from the {name} with 3-5 of the most important findings, clearly "
                "distinguishing observed facts from inference, plus uncertainties and recommendations."
            ),
            agent=agent,
        )
        crew = Crew(agents=[agent], tasks=[task], process=Process.sequential, verbose=False)
        _announce(on_start, name)
        t0 = time.time()
        crew_result = crew.kickoff()

        tasks_output = crew_result.tasks_output
        if len(tasks_output) != 1:
            raise RuntimeError(f"CrewAI returned {len(tasks_output)} task outputs for '{name}', expected 1")
        output = tasks_output[0].raw
        detail = {
            "agent_name": name,
            "agent_role": role,
            "model": model,
            "temperature": AGENT_TEMPERATURE,
            "prompt_chars": len(prompt),
            "response_chars": len(output),
            "duration_s": round(time.time() - t0, 2),
        }
        agent_outputs[name] = output
        raw_parts.append(f"## {name}\n{output}")
        _emit(on_stage, name, output, detail)

    raw = "\n\n".join(raw_parts)
    final_report = _final_synthesis(model, scenario, objective, rag_context, agent_outputs, on_stage=on_stage, on_start=on_start,
                                    project_root=project_root)
    return {
        "execution_mode": "CrewAI",
        "raw_crewai_output": raw,
        "agent_outputs": agent_outputs,
        "final_report": final_report,
    }

def run_multiagent_lab(
    model: str,
    scenario: dict,
    project_root: Path,
    objective: str,
    student_notes: str = "",
    rag_context: str = "",
    prefer_crewai: bool = True,
    on_stage: StageCallback = None,
    on_start: StartCallback = None,
):
    try:
        if prefer_crewai:
            run = _try_crewai(model, scenario, project_root, objective, student_notes, rag_context,
                              on_stage=on_stage, on_start=on_start)
        else:
            raise RuntimeError("CrewAI bypassed by user selection.")
    except Exception as exc:
        if prefer_crewai:
            logger.exception("CrewAI path failed, falling back to sequential agent run")
            # A partial CrewAI run may already have emitted some stages before
            # failing; tell the UI to clear them so only the (complete) fallback
            # run's stages end up displayed.
            _emit(on_stage, "__reset__", "")
        agent_outputs = _sequential_agent_run(model, scenario, project_root, objective, student_notes, rag_context,
                                              on_stage=on_stage, on_start=on_start)
        final_report = _final_synthesis(model, scenario, objective, rag_context, agent_outputs,
                                        on_stage=on_stage, on_start=on_start, project_root=project_root)
        run = {
            "execution_mode": f"Sequential fallback ({type(exc).__name__})",
            "raw_crewai_output": traceback.format_exc(limit=2),
            "agent_outputs": agent_outputs,
            "final_report": final_report,
        }

    run["model"] = model
    run["scenario_title"] = scenario["title"]
    run["scenario_id"] = scenario["id"]
    run["objective"] = objective
    run["student_notes"] = student_notes
    run["rag_context_used"] = rag_context
    return run

QA_SYSTEM = (
    "You are a patient instructor helping a student understand this cybersecurity incident lab. "
    "You have two kinds of material to draw on, and must keep them clearly separated:\n"
    "1. SCENARIO EVIDENCE — the casefile, artifacts, retrieved context, and agent findings provided below. "
    "This is the only source for claims about what happened in THIS incident. Never invent facts, artifacts, "
    "or indicators about this specific case that are not in that material — if the evidence doesn't cover "
    "something the student asks about this incident, say so explicitly.\n"
    "2. GENERAL KNOWLEDGE — your own security knowledge of concepts, terminology, attacker techniques, "
    "defensive controls, and industry context. You should freely use this to explain background concepts, "
    "define terms, or discuss techniques in general, even when the scenario evidence doesn't mention them.\n"
    "When you answer, make it clear which parts of your answer are grounded in the scenario evidence and "
    "which parts are general background knowledge (e.g. label them, or phrase clearly — 'In this incident, "
    "the evidence shows...' vs 'In general, this kind of technique...'). Keep answers concise."
)

def answer_student_question(
    model: str,
    scenario: dict,
    project_root: Path,
    objective: str,
    rag_context: str,
    agent_outputs_so_far: Dict[str, str],
    question: str,
) -> str:
    casefile = build_casefile(scenario, project_root)
    artifacts = _artifact_text(project_root, scenario)
    findings = "\n\n".join(f"## {k}\n{v}" for k, v in agent_outputs_so_far.items()) or "(No agent findings yet.)"
    prompt = f"""
    Scenario casefile:
    {casefile}

    Evidence artifacts:
    {artifacts}

    Retrieved knowledge context:
    {rag_context}

    Objective:
    {objective}

    Agent findings so far:
    {findings}

    Student question:
    {question}
    """
    return generate(model=model, prompt=prompt, system=QA_SYSTEM, temperature=0.2)
