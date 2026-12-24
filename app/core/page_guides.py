"""The box at the top of each page in the menu: what the page is for, and the next step to get it working.

Keep each guide short and true to the page. Student pages are read by high school students, so their
guides use plain words.
"""
from __future__ import annotations

from typing import Dict, Tuple

# page name (as in the menu) -> (what the page is for, the next step)
GUIDES: Dict[str, Tuple[str, str]] = {
    "Home": (
        "The start page. It says what this lab is and where to begin.",
        "Open **Hands-On Lab** in the menu on the left. If your exercise has a practice walk-through, do that first.",
    ),
    "Home (older pages)": (
        "The start page. It lists the tabletop scenarios that the older pages (Scenario Lab, Crew Run, Guided "
        "Walkthrough) use, and a suggested way to teach with them.",
        "For hands-on practice, open **Hands-On Lab**. To work with the AI crew, check that the sidebar says "
        "**Ollama reachable: Yes**, build the index once on **RAG Control**, then read a scenario on **Scenario Lab**.",
    ),
    "Hands-On Lab": (
        "You work an incident or a support problem yourself, with simulated tools: you run the commands, decide what "
        "to do and answer questions about what you found. A tutor coaches you with questions, but it will not give "
        "you the answers. Everything you do is saved in a file that you turn in.",
        "Type the student ID your instructor gave you (not your name), choose an exercise (start with its practice "
        "walk-through if one is listed) and click **Start session**. The tutor needs the model shown in the sidebar.",
    ),
    "Judge Review": (
        "An AI judge reads students' turn-in files and scores them against each exercise's rubric. Its scores are "
        "advice: you make the grade on **Instructor Review**.",
        "Choose the judge model in the sidebar (a different model from the tutor gives an independent check). Add "
        "the students' turn-in .zip files below, or copy them into the `submissions` folder, choose the files and "
        "click **Run judge review**.",
    ),
    "Instructor Review": (
        "Read what each student did: the cohort at a glance, then one student's session step by step, with the "
        "commands, answers, tutor questions and any judge scores. You record the grade here.",
        "Turn-in files must be in the `submissions` folder first: add them on **Judge Review**, or copy them there. "
        "Then open the **Cohort** tab.",
    ),
    "Authoring": (
        "Set up your class: class settings, rubrics, the tutor's knowledge base, a review of every text students "
        "will see, and the class package that you hand out.",
        "Start on **Class settings** (or click **Set up for a high school class**). Sign each exercise on "
        "**Content review**, then build the package on the **Package** tab.",
    ),
    "Scenario Lab": (
        "Read a tabletop scenario without any AI: its summary, learning goals, timed injects and evidence files, "
        "with charts of the CSV evidence. Students should know this evidence before they judge the AI crew.",
        "Choose a scenario and open each evidence file. Then run the same scenario on **Crew Run** or "
        "**Guided Walkthrough** and compare what the agents say with what you read here.",
    ),
    "Crew Run": (
        "Four AI agents (SOC Analyst, Threat Hunter, Incident Responder, Security Reviewer) investigate a scenario "
        "one after another, and a final step writes an incident report. The crew is there to be checked: compare "
        "its claims with the evidence and find where it overclaims or gets something wrong.",
        "Check that the sidebar says **Ollama reachable: Yes** and choose a model. If **Use RAG grounding** is on, "
        "build the index on **RAG Control** first. Then choose a scenario and click **Run multi-agent lab**. A run "
        "takes several minutes on a local model; the status box says which stage is running.",
    ),
    "Guided Walkthrough": (
        "The same pipeline as Crew Run, one step at a time: the search of the knowledge base, each agent's prompt "
        "and answer, and the final report, with a card after every step saying what happened and why.",
        "Check that the sidebar says **Ollama reachable: Yes** and choose a model. If **Use RAG grounding** is on, "
        "build the index on **RAG Control** first. Then choose a scenario and click **Start Guided Walkthrough**.",
    ),
    "RAG Control": (
        "Builds the local search index of the knowledge base, so that the crew and the tutor can look up course "
        "material while they work. **Course knowledge base** is used by Crew Run and Guided Walkthrough; **Tutor "
        "knowledge base** is what the Hands-On Lab tutor reads first.",
        "The embedding model must be installed once: run `ollama pull mxbai-embed-large`. Then choose where the "
        "documents go, add any files of your own and click **Build / refresh index**. Build it again after you "
        "change the files.",
    ),
    "Instructor Dashboard": (
        "Prompts for grading and reflection on the AI crew, the crew runs from this browser session, and a log of "
        "every stage and student question across sessions, which shows where students get stuck.",
        "The page fills as people use **Crew Run** and **Guided Walkthrough**. Run one first; the log is kept in "
        "`logs/interactions.jsonl`.",
    ),
}


def page_guide(st, page: str) -> None:
    """Draw the guide box for a page."""
    purpose, next_step = GUIDES[page]
    with st.container(border=True):
        st.markdown(f"**What this page is for:** {purpose}")
        st.markdown(f"**Next step:** {next_step}")
