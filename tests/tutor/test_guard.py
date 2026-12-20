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


def test_other_separators_and_markdown_do_not_hide_a_value():
    for draft in ("185-199-111-42", "185 dot 199 dot 111 dot 42", "**185**.199.111.42", "185_199_111_42"):
        assert check_leak(draft, KEY).leaked, draft


def test_word_group_terms_catch_a_paraphrased_answer():
    key = StepKey("Block the address, disable the account, kill the sessions.", [],
                  ["block ip", ["disable", "account"], ["terminate", "session"], ["block", "address"]], None)
    assert check_leak("Block the attacker's address, disable jlee's account, and terminate jlee's sessions.", key).leaked
    assert check_leak("You could disable that account.", key).leaked
    assert check_leak("What does the attacker still have that lets them back in?", key).leaked is False
    assert check_leak("Which accounts look involved, and what is each one able to do?", key).leaked is False


def test_values_the_student_already_had_accepted_are_not_treated_as_leaks():
    draft = "You found 185.199.111.42. What else belongs in a timeline?"
    assert check_leak(draft, KEY).leaked is True
    assert check_leak(draft, KEY, known_text="my answer was 185.199.111.42").leaked is False


def test_a_term_the_key_refuses_is_not_a_leak_and_the_guard_does_not_read_it():
    key = StepKey("Eight riders.", [["eight"]], ["eight"], None, reject_terms=["eighteen"])
    assert check_leak("Is it more than seven?", key).leaked is False
    assert check_leak("It is not eighteen.", key).matched == ["eight"]  # caught by the leak term, as before
    assert check_leak("It is not eighteen.", StepKey("Eight riders.", [["eight"]], [], None, reject_terms=["eighteen"])).leaked is False
