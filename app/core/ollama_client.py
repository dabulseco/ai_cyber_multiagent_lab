from __future__ import annotations
from typing import Iterable, Dict, List
import os
import requests
from dotenv import load_dotenv

load_dotenv()

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_TIMEOUT_S = float(os.environ.get("OLLAMA_TIMEOUT_S", "300"))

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
        models = data.get("models", [])
        # Embedding-only models (capabilities == ["embedding"]) can't be used for
        # /api/generate chat completion, so exclude them from the picker.
        models = [m for m in models if "completion" in m.get("capabilities", [])]
        # /api/tags already returns models most-recently-modified first, matching
        # `ollama list`'s ordering exactly -- preserve that order as-is rather than
        # regrouping local-before-cloud, since a stable "local first" sort meant the
        # default (index 0) selection barely ever changed (the most-recent local model
        # only changes when a new one is pulled). If the default selection happens to
        # land on a subscription-gated cloud model, generate()/chat() now surface a
        # clear error via _raise_for_status_with_detail() instead of crashing.
        return [m["name"] for m in models]
    except Exception:
        return []

def _raise_for_status_with_detail(resp: requests.Response, model: str) -> None:
    try:
        resp.raise_for_status()
    except requests.HTTPError as exc:
        try:
            detail = resp.json().get("error", resp.text)
        except Exception:
            detail = resp.text
        raise requests.HTTPError(
            f"Ollama returned {resp.status_code} for model '{model}': {detail}", response=resp
        ) from exc

# The context window must hold the prompt and the answer. Left to Ollama, a model gets its default window
# (8192 tokens for inkling-2-mini here): a Crew Run synthesis prompt used 6553 of them, and the report was
# cut off mid-list when the window filled. So each call asks for a window that fits the prompt plus room
# for the answer. Windows come in a few fixed sizes, because a change of size makes Ollama reload the model.
MIN_CONTEXT_TOKENS = 8192
MAX_CONTEXT_TOKENS = int(os.environ.get("OLLAMA_MAX_CTX", "32768"))
ANSWER_ROOM_TOKENS = 4096
CHARS_PER_TOKEN = 3  # cautious: English text runs nearer 4 to 5 characters a token

CUT_OFF_NOTE = ("> **Cut off:** the model ran out of room (its context window) before it finished this answer, "
                "so the answer above is incomplete. A shorter prompt, or a model with a larger window, can finish it.")


def context_window(prompt: str) -> int:
    """The window to ask for: the smallest of 8192, 16384, 32768, ... that fits the prompt and an answer."""
    needed = len(prompt) // CHARS_PER_TOKEN + ANSWER_ROOM_TOKENS
    window = MIN_CONTEXT_TOKENS
    while window < needed and window < MAX_CONTEXT_TOKENS:
        window *= 2
    return min(window, MAX_CONTEXT_TOKENS)


def generate(model: str, prompt: str, system: str = "", temperature: float = 0.2) -> str:
    """The model's answer. When the model stopped because its window was full, the answer ends with CUT_OFF_NOTE."""
    full_prompt = prompt if not system else f"System:\n{system}\n\nUser:\n{prompt}"
    payload = {
        "model": model,
        "prompt": full_prompt,
        "options": {"temperature": temperature, "num_ctx": context_window(full_prompt)},
        "stream": False,
    }
    resp = requests.post(f"{OLLAMA_URL}/api/generate", json=payload, timeout=OLLAMA_TIMEOUT_S)
    _raise_for_status_with_detail(resp, model)
    body = resp.json()
    text = body.get("response", "").strip()
    if body.get("done_reason") == "length":
        text = f"{text}\n\n{CUT_OFF_NOTE}"
    return text

def chat(model: str, messages: Iterable[Dict[str, str]], temperature: float = 0.2, format_schema=None, num_ctx=None) -> str:
    payload = {
        "model": model,
        "messages": list(messages),
        "options": {"temperature": temperature},
        "stream": False,
    }
    if format_schema is not None:
        payload["format"] = format_schema
    if num_ctx is not None:
        payload["options"]["num_ctx"] = int(num_ctx)
    resp = requests.post(f"{OLLAMA_URL}/api/chat", json=payload, timeout=OLLAMA_TIMEOUT_S)
    _raise_for_status_with_detail(resp, model)
    data = resp.json()
    return data.get("message", {}).get("content", "").strip()

def embed(model: str, texts: Iterable[str]) -> List[List[float]]:
    payload = {"model": model, "input": list(texts)}
    resp = requests.post(f"{OLLAMA_URL}/api/embed", json=payload, timeout=OLLAMA_TIMEOUT_S)
    _raise_for_status_with_detail(resp, model)
    return resp.json().get("embeddings", [])
