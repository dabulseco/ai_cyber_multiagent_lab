import json

from eval_helpers import load
from test_llm import scripted

from core.evaluation.audit import audit_tutor_turns

CLEAN = json.dumps({"revealed": False, "rationale": "asks a question"})


def turn(seq, reply, step_id="s2_detect", source="model", level=1):
    return {"seq": seq, "type": "tutor_turn", "step_id": step_id, "question": "help", "reply": reply,
            "level": level, "source": source}


def test_a_reply_that_names_the_answer_is_caught_without_the_model():
    chat = scripted([CLEAN])
    audits = audit_tutor_turns([turn(3, "Look at 185.199.111.42 in the vpn index."),
                                turn(4, "Which logins differ from the usual pattern?")], load(), chat)
    assert [(a.seq, a.lexical_leak) for a in audits] == [(3, True), (4, False)]
    assert audits[0].judge_leak is False and audits[0].status == "ok" and audits[0].level == 1


def test_the_judge_gives_its_own_opinion():
    chat = scripted([json.dumps({"revealed": True, "rationale": "names the address"})])
    audit = audit_tutor_turns([turn(3, "Try the address ending in 42.")], load(), chat)[0]
    assert (audit.lexical_leak, audit.judge_leak, audit.rationale) == (False, True, "names the address")


def test_a_judge_that_misbehaves_leaves_the_code_check_standing():
    chat = scripted(["maybe"])
    audit = audit_tutor_turns([turn(3, "Look at 185.199.111.42.")], load(), chat)[0]
    assert (audit.lexical_leak, audit.judge_leak, audit.status) == (True, None, "invalid")


def test_reveals_and_outages_are_not_audited():
    chat = scripted([CLEAN])
    audits = audit_tutor_turns([turn(3, "The answer is 185.199.111.42", source="reveal", level=5),
                                turn(4, "The tutor is unavailable", source="error")], load(), chat)
    assert audits == [] and chat.calls == []


def test_a_value_the_student_already_found_is_not_a_leak():
    events = [
        {"seq": 2, "type": "submission", "step_id": "s2_detect", "answer": "185.199.111.42", "accepted": True},
        turn(3, "You found 185.199.111.42. What did it do next?", step_id="s3_scope"),
    ]
    chat = scripted([CLEAN])
    audit = audit_tutor_turns(events, load(), chat)[0]
    assert audit.lexical_leak is False
    prompt = "\n".join(m["content"] for m in chat.calls[0][0])
    assert "export_q1" in prompt                                   # this step's answer
    assert "campus-mail-reset" not in prompt                       # a later step's answer
    assert "<student_text>185.199.111.42</student_text>" in prompt  # what the student already knew
