# Multi-Agent Cybersecurity Lab Environment

This package upgrades the original local Streamlit teaching kit into a **multi-agent cybersecurity lab environment** built around:

- **Streamlit** for the local teaching interface
- **Ollama** for local model inference
- **CrewAI** for multi-agent orchestration
- **ChromaDB + sentence-transformers** for local RAG
- A lightweight **simulation engine** for scenario-driven labs

## What this package does

It lets students and instructors run a local, scenario-based cybersecurity exercise where multiple AI agents collaborate on an incident:

- SOC Analyst
- Threat Hunter
- Incident Responder
- Security Reviewer / Explainer

The app can:
1. Load a simulated cybersecurity scenario
2. Present supporting artifacts (logs, emails, configs, notes)
3. Retrieve grounding context from a local knowledge base using RAG
4. Run a CrewAI workflow over the scenario
5. Produce a final incident report and teaching notes
6. Export run artifacts for grading or reflection

## Core design choices

This project is intentionally **local-first**. It is designed for instructional use and prototype experimentation, not for production SOC operations.

- If `crewai` is available, the app will use a real CrewAI-based orchestration path.
- If CrewAI is not installed or fails, the app will fall back to a built-in sequential orchestrator so the classroom experience still works.
- Ollama must be installed and running locally.

## Recommended setup

1. Install Ollama
2. Pull at least one local model, for example:
   - `ollama pull llama3.1:8b`
   - `ollama pull qwen2.5:7b`
3. Create a Python environment and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Run the app:
   ```bash
   streamlit run app/main.py
   ```

## Suggested teaching workflow

1. Instructor selects a scenario
2. Students review evidence and scenario injects
3. Students build or update the RAG index
4. Students run the multi-agent crew
5. Students critique:
   - what the agents concluded
   - what they missed
   - what evidence was weak
   - where hallucinations or overclaiming appeared
6. Students export and submit the incident report

## Project layout

- `app/main.py` — Streamlit interface
- `app/core/crew_orchestrator.py` — CrewAI + fallback orchestration
- `app/core/rag.py` — local retrieval pipeline
- `app/core/simulation.py` — scenario and artifact loading
- `data/incidents/` — scenario definitions
- `data/logs/`, `data/phishing/`, `data/configs/` — supporting datasets
- `kb/` — knowledge-base documents for local RAG
- `labs/` — lab handouts aligned to the simulation environment

## Notes on current libraries

CrewAI documents its current core abstractions around **agents**, **tasks**, **crews**, and recommends **flows** for production structuring. Streamlit currently recommends `st.navigation` and `st.Page` for multipage apps, and Streamlit session state persists across pages. Chroma’s current local-development pattern uses `PersistentClient(path=...)`. Ollama supports local tool use and structured outputs through its Python tooling and API. citeturn703623search4turn703623search5turn703623search8turn703623search17turn703623search18turn930592search7turn930592search3turn930592search2turn930592search14turn703623search2turn703623search12turn703623search19

## Important limitation

This is a teaching and experimentation platform. It does not:
- isolate malware
- connect to production SIEMs
- guarantee safe handling of live malicious content
- replace formal security tooling or review
