"""requirements.txt installs what CrewAI mode needs to reach Ollama.

CrewAI talks to Ollama through LiteLLM. Newer CrewAI releases install LiteLLM only with the
"litellm" extra, so a plain "crewai" line gives a fresh install where CrewAI mode fails and
every Crew Run falls back to Sequential.
"""
import re
from pathlib import Path

REQUIREMENTS = Path(__file__).resolve().parents[1] / "requirements.txt"


def _lines():
    return [line.split("#")[0].strip() for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines()]


def test_crewai_is_installed_with_its_litellm_extra():
    crewai = [line for line in _lines() if re.match(r"crewai\b", line, re.IGNORECASE)]
    assert len(crewai) == 1, f"expected one crewai line in requirements.txt, found {crewai}"
    extras = re.match(r"crewai\s*\[([^\]]*)\]", crewai[0], re.IGNORECASE)
    assert extras and "litellm" in [e.strip().lower() for e in extras.group(1).split(",")], (
        f"{crewai[0]!r} does not install LiteLLM: use crewai[litellm]")
