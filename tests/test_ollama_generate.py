"""generate(): the model is given room for the whole prompt and its answer, and a cut-off answer is marked."""
import pytest

from core import ollama_client as oc


class _Resp:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self._body


@pytest.fixture
def sent(monkeypatch):
    calls = []

    def post(url, json, timeout):
        calls.append(json)
        return _Resp(calls_reply[0])

    calls_reply = [{"response": "ok", "done_reason": "stop"}]
    monkeypatch.setattr(oc.requests, "post", post)
    return calls, calls_reply


def test_the_window_holds_the_prompt_and_room_for_the_answer():
    assert oc.context_window("x" * 100) == 8192                      # never below the smallest window
    assert oc.context_window("x" * 31_191) == 16384                   # the cut-off synthesis: needed more than 8192
    assert oc.context_window("x" * 31_191) >= 31_191 // 3 + oc.ANSWER_ROOM_TOKENS
    assert oc.context_window("x" * 10_000_000) == oc.MAX_CONTEXT_TOKENS  # capped


def test_generate_sends_the_window(sent):
    calls, _ = sent
    assert oc.generate("m", "x" * 31_191, system="s") == "ok"
    assert calls[0]["options"]["num_ctx"] == 16384


def test_a_cut_off_answer_is_marked_as_incomplete(sent):
    calls, reply = sent
    reply[0] = {"response": "## Findings\n- one\n-", "done_reason": "length"}
    text = oc.generate("m", "prompt")
    assert text.startswith("## Findings") and oc.CUT_OFF_NOTE in text


def test_a_finished_answer_is_not_marked(sent):
    assert oc.CUT_OFF_NOTE not in oc.generate("m", "prompt")
