from __future__ import annotations

from pathlib import Path
import json
import pandas as pd
import streamlit as st

from core.ollama_client import list_models, healthcheck
from core.rag import ingest_paths, build_context, retrieve
from core.simulation import (
    list_scenarios,
    load_scenario,
    scenario_artifact_paths,
    preview_artifact,
    scenario_brief_markdown,
    available_artifact_tables,
)
from core.crew_orchestrator import run_multiagent_lab
from core.reporting import export_run_bundle

APP_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = APP_DIR.parent
KB_DIR = PROJECT_ROOT / "kb"
LABS_DIR = PROJECT_ROOT / "labs"
DATA_DIR = PROJECT_ROOT / "data"
EXPORT_DIR = PROJECT_ROOT / "exports"
DB_DIR = str(PROJECT_ROOT / ".chromadb")

st.set_page_config(page_title="Multi-Agent Cybersecurity Lab", layout="wide")

if "history" not in st.session_state:
    st.session_state.history = []
if "run_result" not in st.session_state:
    st.session_state.run_result = None
if "indexed_once" not in st.session_state:
    st.session_state.indexed_once = False

st.title("Multi-Agent Cybersecurity Lab Environment")
st.caption("Local Streamlit + Ollama + CrewAI + RAG + simulation engine")

models = list_models()

with st.sidebar:
    st.header("Environment")
    st.write(f"Ollama reachable: {'Yes' if healthcheck() else 'No'}")
    st.selectbox("Local model", models if models else ["No model found"], key="selected_model")
    st.checkbox("Use RAG grounding", value=True, key="use_rag")
    st.slider("Top-k retrieved chunks", 2, 8, 4, key="top_k")
    st.selectbox("Run mode", ["CrewAI (preferred)", "Sequential fallback"], key="run_mode")
    st.markdown("---")
    st.header("Tips")
    st.markdown(
        """
        - Index the KB before running scenarios
        - Review artifacts before trusting the crew
        - Compare agent claims to evidence
        - Export the report for grading
        """
    )

pages = st.navigation([
    st.Page(page=lambda: home_page(DB_DIR), title="Home", icon="🏠", url_path="home"),
    st.Page(page=lambda: scenario_page(DB_DIR), title="Scenario Lab", icon="🧪", url_path="scenario"),
    st.Page(page=lambda: crew_page(DB_DIR), title="Crew Run", icon="🤖", url_path="crew"),
    st.Page(page=lambda: rag_page(DB_DIR), title="RAG Control", icon="📚", url_path="rag"),
    st.Page(page=lambda: instructor_page(), title="Instructor Dashboard", icon="🧑‍🏫", url_path="instructor"),
])

def home_page(db_dir: str):
    st.subheader("Overview")
    st.markdown(
        """
        This environment is designed for **scenario-based AI + cybersecurity instruction**.
        Students should not only use the agents — they should challenge them.

        ### Suggested classroom pattern
        1. Read the scenario and evidence
        2. Retrieve background context with RAG
        3. Run the multi-agent crew
        4. Compare agent claims to the evidence
        5. Write a corrected human incident summary
        """
    )

    st.markdown("### Available scenarios")
    for scenario_id in list_scenarios(DATA_DIR / "incidents"):
        scenario = load_scenario(DATA_DIR / "incidents", scenario_id)
        with st.expander(scenario["title"]):
            st.markdown(scenario_brief_markdown(scenario))

def scenario_page(db_dir: str):
    st.subheader("Scenario Lab")
    scenario_ids = list_scenarios(DATA_DIR / "incidents")
    selected = st.selectbox("Choose a scenario", scenario_ids, key="selected_scenario")
    scenario = load_scenario(DATA_DIR / "incidents", selected)

    left, right = st.columns([1.2, 1])

    with left:
        st.markdown(scenario_brief_markdown(scenario))
        st.markdown("### Simulation injects")
        for inject in scenario.get("injects", []):
            st.markdown(f"- **{inject['time']}** — {inject['message']}")

    with right:
        st.markdown("### Evidence artifacts")
        artifacts = scenario_artifact_paths(PROJECT_ROOT, scenario)
        if not artifacts:
            st.info("No artifacts linked to this scenario.")
        else:
            artifact_name = st.selectbox("Artifact", [a.name for a in artifacts], key="artifact_pick")
            artifact_path = next(a for a in artifacts if a.name == artifact_name)
            st.markdown(preview_artifact(artifact_path))

    st.markdown("### Structured evidence preview")
    artifact_tables = available_artifact_tables(PROJECT_ROOT, scenario)
    if artifact_tables:
        table_name = st.selectbox("Tabular artifact", [p.name for p in artifact_tables], key="table_pick")
        st.dataframe(pd.read_csv(next(p for p in artifact_tables if p.name == table_name)), use_container_width=True)
    else:
        st.info("No CSV artifacts available for this scenario.")

def crew_page(db_dir: str):
    st.subheader("Crew Run")
    scenario_ids = list_scenarios(DATA_DIR / "incidents")
    selected = st.selectbox("Scenario for crew analysis", scenario_ids, key="crew_scenario")
    scenario = load_scenario(DATA_DIR / "incidents", selected)

    objective = st.text_area(
        "Mission / student objective",
        value=scenario.get("default_objective", "Investigate the incident, identify likely causes, estimate impact, and propose containment steps."),
        height=140,
    )
    student_notes = st.text_area(
        "Student notes or hypotheses (optional)",
        placeholder="Example: The suspicious email may have led to credential theft and external login attempts.",
        height=120,
    )

    if st.button("Run multi-agent lab", type="primary"):
        if not models:
            st.error("No local Ollama model found.")
            return

        rag_context = ""
        if st.session_state.use_rag:
            try:
                rag_context = build_context(
                    query=f"{scenario['title']}\n{objective}\n{student_notes}",
                    db_dir=db_dir,
                    top_k=st.session_state.top_k,
                )
            except Exception as exc:
                st.warning(f"RAG unavailable: {exc}")

        with st.spinner("Running agents..."):
            result = run_multiagent_lab(
                model=st.session_state.selected_model,
                scenario=scenario,
                project_root=PROJECT_ROOT,
                objective=objective,
                student_notes=student_notes,
                rag_context=rag_context,
                prefer_crewai=(st.session_state.run_mode == "CrewAI (preferred)"),
            )
            st.session_state.run_result = result
            st.session_state.history.append(result)

    result = st.session_state.run_result
    if result:
        st.markdown("### Run summary")
        st.write(f"Execution mode: **{result['execution_mode']}**")
        st.write(f"Scenario: **{result['scenario_title']}**")

        if result.get("rag_context_used"):
            with st.expander("RAG context used"):
                st.text(result["rag_context_used"])

        st.markdown("### Agent outputs")
        for agent_name, output in result["agent_outputs"].items():
            with st.expander(agent_name, expanded=False):
                st.markdown(output)

        st.markdown("### Final synthesis")
        st.markdown(result["final_report"])

        col1, col2 = st.columns([1, 1])
        with col1:
            if st.button("Export current run"):
                export_path = export_run_bundle(EXPORT_DIR, result)
                st.success(f"Exported to {export_path}")
        with col2:
            st.download_button(
                "Download final report as markdown",
                data=result["final_report"].encode("utf-8"),
                file_name=f"{selected}_final_report.md",
                mime="text/markdown",
            )

def rag_page(db_dir: str):
    st.subheader("RAG Control")
    st.markdown("Index local knowledge-base files, labs, or uploaded documents into local Chroma storage.")

    include_builtin = st.checkbox("Include built-in KB and labs", value=True)
    uploaded = st.file_uploader(
        "Upload extra files",
        type=["txt", "md", "pdf", "docx", "csv", "json", "py", "log"],
        accept_multiple_files=True,
    )

    if st.button("Build / refresh index", type="primary"):
        paths = []
        tmp_dir = PROJECT_ROOT / ".tmp_uploads"
        tmp_dir.mkdir(exist_ok=True)

        if uploaded:
            for item in uploaded:
                path = tmp_dir / item.name
                path.write_bytes(item.read())
                paths.append(path)

        if include_builtin:
            paths.extend(KB_DIR.glob("*"))
            paths.extend(LABS_DIR.glob("*.md"))

        if not paths:
            st.warning("No files selected.")
        else:
            doc_count, chunk_count = ingest_paths(paths, db_dir)
            st.session_state.indexed_once = True
            st.success(f"Indexed {doc_count} documents and {chunk_count} chunks.")

    st.markdown("### Retrieval test")
    q = st.text_input("Test retrieval query", placeholder="Prompt injection defense in AI systems")
    if st.button("Retrieve evidence"):
        hits = retrieve(q, db_dir=db_dir, top_k=st.session_state.top_k)
        if not hits:
            st.info("No retrieval results found.")
        for i, (doc, meta) in enumerate(hits, start=1):
            with st.expander(f"Hit {i} — {meta.get('source', 'unknown')}"):
                st.text(doc)

def instructor_page():
    st.subheader("Instructor Dashboard")
    st.markdown(
        """
        ### Suggested grading prompts
        - Which agent overclaimed the most?
        - Which conclusion depended on weak evidence?
        - What artifact should have been weighted more heavily?
        - Did the final synthesis separate facts from inference?

        ### Reflection structure
        1. What did the crew do well?
        2. What did the crew miss?
        3. What would a human analyst still need to verify?
        4. Which cybersecurity control should be prioritized next?
        """
    )

    if st.session_state.history:
        st.markdown("### Prior runs in this session")
        for idx, item in enumerate(reversed(st.session_state.history), start=1):
            with st.expander(f"Run {idx}: {item['scenario_title']}"):
                st.write(f"Mode: {item['execution_mode']}")
                st.markdown(item["final_report"])

pages.run()
