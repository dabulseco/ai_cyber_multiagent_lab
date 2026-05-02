from __future__ import annotations
from pathlib import Path
from typing import Dict
import json
import traceback

from core.ollama_client import generate
from core.simulation import build_casefile, scenario_artifact_paths

AGENT_SPECS = {
    "SOC Analyst": "Focus on evidence triage, timeline reconstruction, and separating observed facts from inference.",
    "Threat Hunter": "Focus on attacker behavior, plausible techniques, lateral movement, detection gaps, and alternative hypotheses.",
    "Incident Responder": "Focus on containment, eradication, recovery, and operational prioritization.",
    "Security Reviewer": "Focus on uncertainty, overclaiming, teaching clarity, and whether conclusions are justified by evidence.",
}

FINAL_SYNTHESIS_SYSTEM = (
    "You are the lead instructor synthesizing a cybersecurity incident lab. "
    "Produce a clear markdown report with sections: Confirmed Facts, Likely Inferences, Remaining Unknowns, "
    "Recommended Immediate Actions, Recommended Longer-Term Controls, and Notes for Students."
)

def _artifact_text(project_root: Path, scenario: dict, max_per_file: int = 2500) -> str:
    chunks = []
    for path in scenario_artifact_paths(project_root, scenario):
        try:
            if path.suffix.lower() in {".csv"}:
                text = path.read_text(encoding="utf-8", errors="ignore")
            else:
                text = path.read_text(encoding="utf-8", errors="ignore")
            chunks.append(f"[Artifact: {path.name}]\n{text[:max_per_file]}")
        except Exception:
            continue
    return "\n\n".join(chunks)

def _sequential_agent_run(model: str, scenario: dict, project_root: Path, objective: str, student_notes: str, rag_context: str) -> Dict[str, str]:
    casefile = build_casefile(scenario, project_root)
    artifacts = _artifact_text(project_root, scenario)
    outputs = {}
    for agent_name, role in AGENT_SPECS.items():
        prompt = f"""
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
        outputs[agent_name] = generate(
            model=model,
            prompt=prompt,
            system="You are a careful cybersecurity analyst in an educational simulation. Be precise and do not overclaim.",
            temperature=0.2,
        )
    return outputs

def _final_synthesis(model: str, scenario: dict, objective: str, rag_context: str, agent_outputs: Dict[str, str]) -> str:
    joined = "\n\n".join([f"## {k}\n{v}" for k, v in agent_outputs.items()])
    prompt = f"""
    Scenario title: {scenario['title']}
    Objective: {objective}

    Retrieved knowledge context:
    {rag_context}

    Agent outputs:
    {joined}
    """
    return generate(model=model, prompt=prompt, system=FINAL_SYNTHESIS_SYSTEM, temperature=0.15)

def _try_crewai(model: str, scenario: dict, project_root: Path, objective: str, student_notes: str, rag_context: str):
    try:
        from crewai import Agent, Task, Crew, Process
    except Exception as exc:
        raise RuntimeError(f"CrewAI import failed: {exc}")

    casefile = build_casefile(scenario, project_root)
    artifacts = _artifact_text(project_root, scenario)

    agents = {}
    for name, role in AGENT_SPECS.items():
        agents[name] = Agent(
            role=name,
            goal=role,
            backstory="You are part of a local classroom cybersecurity simulation using evidence review and grounded reasoning.",
            verbose=False,
            allow_delegation=False,
        )

    common_payload = f"""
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

    Constraints:
    - Ground claims in the evidence
    - Separate observation from inference
    - Explicitly note uncertainty
    - Write in concise markdown
    """

    tasks = []
    for name, agent in agents.items():
        tasks.append(
            Task(
                description=f"{common_payload}\n\nYour specific analytical role is: {name} — {AGENT_SPECS[name]}",
                expected_output=f"A markdown analysis from the {name} with findings, uncertainties, and recommendations.",
                agent=agent,
            )
        )

    crew = Crew(
        agents=list(agents.values()),
        tasks=tasks,
        process=Process.sequential,
        verbose=False,
    )
    crew_result = crew.kickoff()
    raw = str(crew_result)

    # CrewAI does not guarantee segmented outputs in a simple string result, so follow with
    # a deterministic local synthesis pass per role for consistent classroom rendering.
    agent_outputs = _sequential_agent_run(model, scenario, project_root, objective, student_notes, rag_context)
    final_report = _final_synthesis(model, scenario, objective, rag_context + "\n\nCrewAI raw output:\n" + raw, agent_outputs)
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
):
    try:
        if prefer_crewai:
            run = _try_crewai(model, scenario, project_root, objective, student_notes, rag_context)
        else:
            raise RuntimeError("CrewAI bypassed by user selection.")
    except Exception as exc:
        agent_outputs = _sequential_agent_run(model, scenario, project_root, objective, student_notes, rag_context)
        final_report = _final_synthesis(model, scenario, objective, rag_context, agent_outputs)
        run = {
            "execution_mode": f"Sequential fallback ({type(exc).__name__})",
            "raw_crewai_output": traceback.format_exc(limit=2),
            "agent_outputs": agent_outputs,
            "final_report": final_report,
        }

    run["scenario_title"] = scenario["title"]
    run["scenario_id"] = scenario["id"]
    run["objective"] = objective
    run["student_notes"] = student_notes
    run["rag_context_used"] = rag_context
    return run
