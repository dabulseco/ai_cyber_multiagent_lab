from __future__ import annotations
from typing import Iterable, Dict, List
import requests

OLLAMA_URL = "http://localhost:11434"

def healthcheck() -> bool:
    try:
        resp = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        return resp.ok
    except Exception:
        return False

def list_models() -> List[str]:
    try:
        resp = requests.get(f"{OLLAMA_URL}/api/tags", timeout=20)
        resp.raise_for_status()
        data = resp.json()
        return [m["name"] for m in data.get("models", [])]
    except Exception:
        return []

def generate(model: str, prompt: str, system: str = "", temperature: float = 0.2) -> str:
    payload = {
        "model": model,
        "prompt": prompt if not system else f"System:\n{system}\n\nUser:\n{prompt}",
        "options": {"temperature": temperature},
        "stream": False,
    }
    resp = requests.post(f"{OLLAMA_URL}/api/generate", json=payload, timeout=300)
    resp.raise_for_status()
    return resp.json().get("response", "").strip()

def chat(model: str, messages: Iterable[Dict[str, str]], temperature: float = 0.2, format_schema=None) -> str:
    payload = {
        "model": model,
        "messages": list(messages),
        "options": {"temperature": temperature},
        "stream": False,
    }
    if format_schema is not None:
        payload["format"] = format_schema
    resp = requests.post(f"{OLLAMA_URL}/api/chat", json=payload, timeout=300)
    resp.raise_for_status()
    data = resp.json()
    return data.get("message", {}).get("content", "").strip()
