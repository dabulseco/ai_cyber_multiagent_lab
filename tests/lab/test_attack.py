import copy

import pytest

from core.lab.attack import MAX_OBSERVATIONS, AttackBoard, run_attack

SPEC = {
    "version": "Test catalogue",
    "tactics": [
        {"id": "TA0001", "short": "initial-access", "name": "Initial Access", "about": "Getting in."},
        {"id": "TA0003", "short": "persistence", "name": "Persistence", "about": "Staying in."},
        {"id": "TA0005", "short": "stealth", "name": "Stealth", "about": "Not being noticed."},
        {"id": "TA0007", "short": "discovery", "name": "Discovery", "about": "Looking around."},
        {"id": "TA0040", "short": "impact", "name": "Impact", "about": "Doing damage."},
    ],
    "techniques": [
        {"id": "T1078", "name": "Valid Accounts", "tactics": ["initial-access", "persistence", "stealth"],
         "about": "Using a real account or key that the attacker obtained."},
        {"id": "T1078.004", "name": "Cloud Accounts", "tactics": ["initial-access", "persistence", "stealth"],
         "about": "Using a real cloud account or access key."},
        {"id": "T1580", "name": "Cloud Infrastructure Discovery", "tactics": ["discovery"], "about": "Listing machines and storage in a cloud account."},
        {"id": "T1496", "name": "Resource Hijacking", "tactics": ["impact"], "about": "Using the victim's computers for the attacker's own work."},
        {"id": "T1136", "name": "Create Account", "tactics": ["persistence"], "about": "Making a new account to come back with."},
    ],
    "observations": [
        {"id": "O-1", "time": "09:41", "source": "repository", "text": "An intern pushed a commit that holds a live key."},
        {"id": "O-2", "time": "09:52", "source": "cloud audit", "text": "The key signed in from 203.0.113.61, an address never seen before."},
        {"id": "O-3", "time": "09:53", "source": "cloud audit", "text": "The key listed every machine and bucket in every region."},
        {"id": "O-4", "time": "10:05", "source": "billing", "text": "Forty-eight machines at full load, talking to a mining pool."},
    ],
    "events": [{"time": "11:10", "text": "The key was revoked."}],
    "followups": [
        {"when": {"met": {"observations_mapped": [["O-4", ["T1496"]]]}}, "event": {"time": "11:30", "text": "A spending alarm was set."}},
        {"when": {"not_met": {"observations_mapped": [["O-4", ["T1496"]]]}}, "event": {"time": "12:00", "text": "A second wave ran unnoticed."}},
        {"when": [{"met": {"observations_not_attack": ["O-1"]}}, {"met": {"tactics_mapped": [["O-2", ["initial-access"]]]}}],
         "event": {"time": "11:45", "text": "The intern was not treated as a suspect."}},
    ],
}


@pytest.fixture
def board():
    return AttackBoard.from_spec(copy.deepcopy(SPEC))


def attack(board, text, allowed=True):
    return run_attack(text, board, changes_allowed=allowed)


def first_words(result):
    return [line.split()[0] for line in result.text.splitlines()[1:] if line.strip()]


def test_show_observations_lists_them_in_order_with_no_mapping(board):
    r = attack(board, "show observations")
    assert r.ok and r.count == 4 and first_words(r)[:4] == ["O-1", "O-2", "O-3", "O-4"]
    assert r.text.splitlines()[0].split()[:4] == ["ID", "TIME", "SOURCE", "MAPPED"]
    detail = attack(board, "show observation o-2").text
    assert "203.0.113.61" in detail and "cloud audit" in detail and "not mapped" in detail


def test_show_tactics_and_techniques(board):
    r = attack(board, "show tactics")
    assert r.count == 5 and first_words(r)[:5] == ["TA0001", "TA0003", "TA0005", "TA0007", "TA0040"] and "Getting in." in r.text
    assert r.text.splitlines()[-1] == "Test catalogue"
    assert first_words(attack(board, "show techniques")) == ["T1078", "T1078.004", "T1136", "T1496", "T1580"]
    for name in ("persistence", "Persistence", "TA0003", "PERSISTENCE"):
        assert first_words(attack(board, f"show techniques {name}")) == ["T1078", "T1078.004", "T1136"], name
    assert first_words(attack(board, "show techniques initial access")) == ["T1078", "T1078.004"]
    detail = attack(board, "show technique t1078").text
    assert "Valid Accounts" in detail and "Initial Access, Persistence, Stealth" in detail and "T1078.004" in detail
    assert "T1078 Valid Accounts" in attack(board, "show technique T1078.004").text   # a sub-technique names its parent


def test_search_needs_every_word(board):
    assert first_words(attack(board, "search cloud")) == ["T1078.004", "T1580"]
    assert first_words(attack(board, "search cloud listing")) == ["T1580"]
    assert first_words(attack(board, "search T1496")) == ["T1496"]
    r = attack(board, "search ransomware")
    assert r.ok and r.count == 0 and "No technique" in r.text


def test_mapping_a_technique_with_one_tactic_needs_no_tactic(board):
    r = attack(board, "map O-3 t1580")
    assert r.ok and "O-3" in r.text and "T1580 Cloud Infrastructure Discovery" in r.text and "Discovery" in r.text
    assert r.delta == {"mapped": "O-3=T1580/discovery"}
    assert "T1580" in attack(board, "show observation O-3").text
    assert attack(board, "map O-3 T1580 discovery").ok and not attack(board, "map O-3 T1580 impact").ok


def test_a_technique_under_several_tactics_must_be_given_one_it_is_listed_under(board):
    r = attack(board, "map O-2 T1078.004")
    assert not r.ok and "more than one tactic" in r.text and "Initial Access, Persistence, Stealth" in r.text
    assert board.observation("O-2").technique == ""
    wrong = attack(board, "map O-2 T1078.004 discovery")
    assert not wrong.ok and "not listed under Discovery" in wrong.text
    for tactic in ("initial-access", "Initial Access", "TA0001", "initialaccess"):
        assert attack(board, f"map O-2 T1078.004 {tactic}").ok, tactic
        assert board.observation("O-2").tactic == "initial-access"


def test_none_marks_something_that_is_not_attacker_behaviour_and_unmap_clears(board):
    r = attack(board, "map O-1 none")
    assert r.ok and "not attacker behaviour" in r.text and r.delta == {"mapped": "O-1=none"}
    assert not attack(board, "map O-1 none impact").ok
    assert attack(board, "unmap O-1").ok and board.observation("O-1").technique == ""
    assert not attack(board, "unmap O-1").ok


def test_the_board_shows_the_map_by_tactic_in_matrix_order_and_gives_no_verdict(board):
    for command in ("map O-4 T1496", "map O-2 T1078 stealth", "map O-1 none"):
        assert attack(board, command).ok
    text = attack(board, "show board").text
    assert text.index("Stealth") < text.index("Impact") and "Initial Access" not in text
    assert text.index("O-2") < text.index("O-4") and "Not attacker behaviour" in text and "Not mapped yet" in text
    assert "3 of 4 observations" in text
    for word in ("correct", "wrong", "right", "should", "incorrect"):
        assert word not in text.lower()
    assert attack(board, "map O-4 T1136").ok and "correct" not in attack(board, "map O-4 T1136").text.lower()


@pytest.mark.parametrize("text, needle", [
    ("map O-9 T1496", "no observation"), ("map O-1 T9999", "no technique"), ("map O-1", "Usage"), ("map", "Usage"),
    ("show technique", "Usage"), ("show observation", "Usage"), ("show techniques flying", "no tactic"), ("search", "Usage"),
    ("unmap", "Usage"), ("dance", "unknown command"), ("", "unknown command"), ("map O-1 T1496 " + "x" * 500, "unknown command"),
    ("show technique T1", "no technique"), ("map O-1 T1078 \x00", "not listed"),
])
def test_mistakes_get_an_error_line(board, text, needle):
    r = attack(board, text)
    assert not r.ok and needle in r.text and r.delta == {}


def test_help_lists_the_commands_and_says_where_the_names_come_from(board):
    text = attack(board, "help").text
    for word in ("show observations", "show tactics", "show techniques", "search", "map", "unmap", "show board", "none", "MITRE"):
        assert word in text, word


def test_the_map_can_be_locked_by_the_caller(board):
    r = attack(board, "map O-3 T1580", allowed=False)
    assert not r.ok and "locked" in r.text and attack(board, "show board", allowed=False).ok


def test_checks(board):
    mapped = [["O-2", ["T1078.004", "T1078"]], ["O-3", ["T1580"]]]
    tactics = [["O-2", ["initial-access"]]]
    assert board.valid_check("observations_mapped", mapped) and board.check("observations_mapped", mapped) is False
    attack(board, "map O-2 T1078 persistence"), attack(board, "map O-3 T1580")
    assert board.check("observations_mapped", mapped) is True and board.check("tactics_mapped", tactics) is False
    attack(board, "map O-2 T1078.004 TA0001")
    assert board.check("tactics_mapped", tactics) is True and board.check("tactics_mapped", [["O-2", ["TA0001"]]]) is True
    assert board.check("observations_not_attack", ["O-1"]) is False and board.check("observations_not_dismissed", ["O-1", "O-4"]) is True
    attack(board, "map O-1 none"), attack(board, "map O-4 none")
    assert board.check("observations_not_attack", ["O-1"]) is True and board.check("observations_not_dismissed", ["O-4"]) is False
    assert board.check("observations_mapped", [["O-4", ["T1496"]]]) is False


@pytest.mark.parametrize("name, value", [
    ("observations_mapped", [["O-9", ["T1496"]]]), ("observations_mapped", [["O-1", ["T9999"]]]), ("observations_mapped", [["O-1", []]]),
    ("observations_mapped", ["O-1"]), ("observations_mapped", []), ("tactics_mapped", [["O-1", ["flying"]]]),
    ("observations_not_attack", ["O-9"]), ("observations_not_attack", "O-1"), ("observations_not_dismissed", [5]), ("nonsense", ["O-1"]),
])
def test_a_check_that_cannot_be_read_is_not_valid(board, name, value):
    assert not board.valid_check(name, value) and board.check(name, value) is None


def test_what_follows_depends_on_the_map_and_then_the_map_is_fixed(board):
    attack(board, "map O-1 none"), attack(board, "map O-2 T1078.004 initial-access")
    assert board.reveal_followups() == 2 and board.reveal_followups() == 0
    text = attack(board, "show events").text
    assert "second wave" in text and "not treated as a suspect" in text and "spending alarm" not in text
    assert text.index("revoked") < text.index("not treated") < text.index("second wave")
    late = attack(board, "map O-4 T1496")
    assert not late.ok and "can no longer be changed" in late.text and not attack(board, "unmap O-1").ok
    assert attack(board, "show board").ok


def test_snapshot_has_one_row_for_each_mapped_observation(board):
    assert board.snapshot() == []
    attack(board, "map O-1 none"), attack(board, "map O-3 T1580")
    assert board.snapshot() == [
        {"observation": "O-1", "technique": "none", "name": "not attacker behaviour", "tactic": ""},
        {"observation": "O-3", "technique": "T1580", "name": "Cloud Infrastructure Discovery", "tactic": "Discovery"},
    ]


@pytest.mark.parametrize("change", [
    lambda s: s.update(tactics=[]), lambda s: s.update(techniques=[]), lambda s: s.update(observations=[]),
    lambda s: s["tactics"][0].update(id="X1"), lambda s: s["tactics"].append(dict(s["tactics"][0])),
    lambda s: s["techniques"][0].update(id="1078"), lambda s: s["techniques"][0].update(tactics=[]),
    lambda s: s["techniques"][0].update(tactics=["flying"]), lambda s: s["techniques"].append(dict(s["techniques"][0])),
    lambda s: s["observations"][0].update(id="has space"), lambda s: s["observations"].append(dict(s["observations"][0])),
    lambda s: s["observations"][0].update(id="none"),
    lambda s: s.update(observations=[dict(s["observations"][0], id=f"O-{n}") for n in range(MAX_OBSERVATIONS + 1)]),
    lambda s: s["followups"][0].update(when={"met": {"observations_mapped": [["O-9", ["T1496"]]]}}),
    lambda s: s["followups"][0].update(when={"sometimes": {}}), lambda s: s["followups"][0].pop("event"),
    lambda s: s.update(events="x"),
])
def test_a_malformed_section_is_refused(change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    with pytest.raises(ValueError):
        AttackBoard.from_spec(spec)


def test_a_section_that_is_not_a_set_of_parts_is_refused():
    with pytest.raises(ValueError):
        AttackBoard.from_spec([])


def test_text_from_the_world_file_cannot_carry_control_characters():
    spec = copy.deepcopy(SPEC)
    spec["observations"][0]["text"] = "bad\x1b[2Jtext‮"
    board = AttackBoard.from_spec(spec)
    assert "\x1b" not in attack(board, "show observation O-1").text and "‮" not in attack(board, "show observations").text
