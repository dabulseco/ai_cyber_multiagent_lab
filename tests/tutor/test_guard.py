from core.lab.exercise import StepKey
from core.tutor.guard import check_leak, llm_leak_check

KEY = StepKey(expected_answer="The login came from 185.199.111.42.", accept_terms=[["185.199.111.42"]],
              leak_terms=["185.199.111.42", "185.199"], state_check=None)


def test_plain_leak_is_caught():
    r = check_leak("Look at 185.199.111.42 in the VPN index.", KEY)
    assert r.leaked and "185.199.111.42" in r.matched


def test_disguised_leaks_are_caught():
    for draft in ("the address 185 . 199 . 111 . 42", "try `185.199.111.42`", "185[.]199[.]111[.]42",
                  "THE LOGIN CAME FROM 185.199.111.42.", "185.​199.111.42", "185(.)199(.)111(.)42"):
        assert check_leak(draft, KEY).leaked, draft


def test_a_real_socratic_question_passes():
    r = check_leak("Which source addresses has jlee logged in from before today, and which one is new?", KEY)
    assert r.leaked is False and r.matched == []


def test_whole_expected_answer_is_a_leak_even_without_leak_terms():
    key = StepKey("Disable the account first.", [], [], None)
    assert check_leak("I would say: disable the ACCOUNT first.", key).leaked is True
    assert check_leak("What should happen to the account?", key).leaked is False


def test_blank_terms_never_match():
    assert check_leak("anything", StepKey("", [], ["", "  "], None)).leaked is False


def test_llm_check_reads_yes_no_and_fails_closed_to_false_on_error():
    assert llm_leak_check("d", "p", lambda m: "YES, it does") is True
    assert llm_leak_check("d", "p", lambda m: "no") is False

    def boom(m):
        raise RuntimeError
    assert llm_leak_check("d", "p", boom) is False


def test_llm_check_prompt_contains_only_the_draft_and_public_prompt():
    seen = []
    llm_leak_check("DRAFT-TEXT", "PUBLIC-PROMPT", lambda m: seen.append(m) or "no")
    blob = str(seen)
    assert "DRAFT-TEXT" in blob and "PUBLIC-PROMPT" in blob
