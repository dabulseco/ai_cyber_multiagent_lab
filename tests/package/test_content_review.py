"""Content review: every text a student can be shown, what in it an instructor should look at, and the sign-off."""
import json
from pathlib import Path

import pytest

from core.package.content_review import (
    REVIEW_FILE, content_hash, fingerprint, load_terms, review, review_status, sign_off, student_texts, unreviewed,
)

ROOT = Path(__file__).resolve().parents[2]
TERMS = {"profanity": ["damn"], "violence": ["bomb", "shoot"], "substances": ["beer", "casino night"]}


def _project(tmp_path, exercise=None, world=None, events="timestamp,user\n2026-01-01,ana\n"):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    ex = exercise or {
        "id": "ex", "title": "Lost Laptop", "track": "it", "mode": "practice", "world": "w",
        "briefing": "A laptop is missing. Find out who had it.",
        "steps": [{"id": "s1", "phase": "setup", "prompt": "Who had it?", "objective": "Read the log.", "teach": "Logs record who did what.",
                   "example_command": "show log", "response_type": "fact"}],
        "answer_key": {"s1": {"expected_answer": "Ana had it.", "feedback": "Look at the last line.", "leak_terms": ["ana"],
                              "accept_terms": [["ana"]], "reject_terms": ["zq-refused"]}},
        "rubric": {"criteria": [{"id": "c", "description": "Reads the log"}]},
    }
    (root / "data" / "exercises" / "ex.json").write_text(json.dumps(ex), encoding="utf-8")
    (root / "data" / "worlds" / "w" / "world.json").write_text(json.dumps(world or {
        "id": "w", "events_file": "events.csv", "tickets": {"tickets": [{"id": "T-1", "description": "My laptop is gone."}]}}), encoding="utf-8")
    (root / "data" / "worlds" / "w" / "events.csv").write_text(events, encoding="utf-8")
    return root


def _texts(root):
    return student_texts(root / "data" / "exercises" / "ex.json", root / "data" / "worlds" / "w")


def test_every_text_a_student_can_be_shown_is_listed_with_where_it_is(tmp_path):
    texts = dict(_texts(_project(tmp_path)))
    assert texts["title"] == "Lost Laptop" and texts["briefing"].startswith("A laptop is missing")
    assert texts["step s1: prompt"] == "Who had it?" and texts["step s1: teaching text"] == "Logs record who did what."
    assert texts["step s1: example command"] == "show log" and texts["step s1: model answer"] == "Ana had it."
    assert texts["step s1: feedback"] == "Look at the last line."
    assert texts["world: tickets.tickets[0].description"] == "My laptop is gone."
    assert "2026-01-01,ana" in texts["world: events.csv"]


def test_what_only_the_instructor_sees_is_left_out(tmp_path):
    joined = json.dumps(_texts(_project(tmp_path)))
    assert "Reads the log" not in joined and "leak_terms" not in joined and "accept_terms" not in joined
    assert "reject_terms" not in joined and "zq-refused" not in joined


def test_the_hash_changes_when_any_student_text_changes_in_the_exercise_or_the_world(tmp_path):
    root = _project(tmp_path)
    first = content_hash(_texts(root))
    assert first == content_hash(_texts(root)) and len(first) == 64
    world = root / "data" / "worlds" / "w" / "world.json"
    world.write_text(world.read_text(encoding="utf-8").replace("gone", "missing"), encoding="utf-8")
    second = content_hash(_texts(root))
    events = root / "data" / "worlds" / "w" / "events.csv"
    events.write_text(events.read_text(encoding="utf-8") + "2026-01-02,ben\n", encoding="utf-8")
    third = content_hash(_texts(root))
    ex = root / "data" / "exercises" / "ex.json"
    ex.write_text(ex.read_text(encoding="utf-8").replace("Who had it?", "Who had it last?"), encoding="utf-8")
    assert len({first, second, third, content_hash(_texts(root))}) == 4


def test_a_change_to_the_rubric_or_the_answer_matching_does_not_ask_for_a_new_review(tmp_path):
    root = _project(tmp_path)
    first = content_hash(_texts(root))
    ex = root / "data" / "exercises" / "ex.json"
    data = json.loads(ex.read_text(encoding="utf-8"))
    data["rubric"]["criteria"][0]["description"] = "Reads the whole log"
    data["answer_key"]["s1"]["accept_terms"] = [["ana", "anna"]]
    data["answer_key"]["s1"]["reject_terms"] = ["hana", "diana"]
    ex.write_text(json.dumps(data), encoding="utf-8")
    assert content_hash(_texts(root)) == first


def test_words_are_found_whole_in_any_letter_case_with_where_and_an_excerpt():
    texts = [("briefing", "The team met for Casino  Night. DAMN, said Shelly, the shooter game was fun."), ("step s1: prompt", "Was it a bomb?")]
    flags = review(texts, TERMS).flags
    assert [(f["category"], f["found"], f["where"]) for f in flags] == [
        ("profanity", "DAMN", "briefing"), ("substances", "Casino Night", "briefing"), ("violence", "bomb", "step s1: prompt")]
    assert all(len(f["excerpt"]) <= 160 for f in flags) and "DAMN" in flags[0]["excerpt"]


def test_a_word_inside_another_word_is_not_a_match():
    assert review([("briefing", "The shell script was bombastic and the beers were shooting.")], TERMS).flags == []


@pytest.mark.parametrize("text, category", [
    ("Write to maria.lopez@gmail.com today.", "email address"), ("See https://www.realbank.com/login now.", "web address"),
    ("See www.realshop.co.uk for prices.", "web address"), ("Call 555-123-4567 after nine.", "phone number"),
    ("Call (415) 555 0199.", "phone number"), ("Ring +1 415-555-0199.", "phone number"),
])
def test_addresses_and_numbers_that_look_real_are_flagged(text, category):
    assert [f["category"] for f in review([("briefing", text)], {}).flags] == [category]


@pytest.mark.parametrize("text", [
    "Write to maria@school.example or help@example.com.", "See https://portal.clinic.example/login and http://intranet.test/x.",
    "At 2026-11-12 22:00:00 host 10.40.10.130 sent 4155550199 bytes to 203.0.113.61.", "KB5046120 failed with 0x80070070 on SUR-04.",
    "Serial SNH0131X, ticket D-9301, MAC 02-00-00-00-01-0A.", "Version 10.0.19045 and build 555.123.4567.89.",
])
def test_reserved_example_addresses_and_ordinary_technical_text_are_not(text):
    assert review([("briefing", text)], {}).flags == []


def test_the_reading_level_is_higher_for_harder_prose_and_reads_prose_only():
    easy = review([("briefing", "The cat sat. The dog ran. We read the log.")], {})
    hard = review([("briefing", "Notwithstanding organisational considerations, administrators customarily authenticate "
                                "infrastructure configurations simultaneously.")], {})
    assert easy.reading_grade < 3 < 12 < hard.reading_grade and easy.word_count == 10
    same = review([("briefing", "The cat sat. The dog ran. We read the log."), ("world: a.b", "Notwithstanding organisational considerations.")], {})
    assert same.reading_grade == easy.reading_grade


def test_no_prose_gives_no_reading_level():
    assert review([], {}).reading_grade is None and review([("world: x", "words here")], {}).reading_grade is None


@pytest.mark.parametrize("damage", ["{not json", "[]", "7", json.dumps({"steps": "none", "answer_key": [], "title": 9}),
                                    json.dumps({"steps": [7, None, {"id": ["x"], "prompt": {"a": 1}}], "briefing": "ok\x00\x1b[31m text"})])
def test_a_damaged_exercise_or_world_gives_a_report_and_never_raises(tmp_path, damage):
    root = _project(tmp_path)
    for path in (root / "data" / "exercises" / "ex.json", root / "data" / "worlds" / "w" / "world.json"):
        path.write_text(damage, encoding="utf-8")
    texts = _texts(root)
    assert texts and all(isinstance(where, str) and isinstance(text, str) for where, text in texts)
    assert review(texts, TERMS).flags is not None and len(content_hash(texts)) == 64


def test_a_missing_file_says_so(tmp_path):
    texts = student_texts(tmp_path / "nothing.json", tmp_path / "nowhere")
    assert any("could not be read" in text for _, text in texts)


def test_a_very_large_or_deeply_nested_world_is_read_within_limits(tmp_path):
    deep = current = {}
    for _ in range(400):
        current["a"] = {}
        current = current["a"]
    current["a"] = "bottom"
    wide = {"id": "w", "events_file": "events.csv", "deep": deep, "rows": [f"row {n} with a bomb" for n in range(30000)], "big": "x" * 500000}
    root = _project(tmp_path, world=wide, events="a,b\n" + "1,2\n" * 400000)
    texts = _texts(root)
    report = review(texts, TERMS)
    assert len(texts) <= 20001 and max(len(text) for _, text in texts) <= 200000
    assert len(report.flags) == 500 and report.truncated


def test_the_shipped_terms_are_used_when_the_instructors_file_is_missing_or_damaged(tmp_path):
    shipped = load_terms(ROOT / "data")
    assert shipped and all(isinstance(words, list) and words for words in shipped.values())
    assert load_terms(tmp_path) == shipped
    for bad in ("{oops", json.dumps([1, 2]), json.dumps({"x": "not a list"}), json.dumps({"x": [1, None]})):
        (tmp_path / "content_review_terms.json").write_text(bad, encoding="utf-8")
        assert load_terms(tmp_path) == shipped
    (tmp_path / "content_review_terms.json").write_text(json.dumps({"mascots": ["wildcats"]}), encoding="utf-8")
    assert load_terms(tmp_path) == {"mascots": ["wildcats"]}


def test_a_sign_off_matches_until_the_text_changes(tmp_path):
    data = tmp_path / "data"
    assert review_status(data, "ex", "a" * 64) == "not reviewed"
    sign_off(data, "ex", "a" * 64, "DB", "Read all of it.", "2026-12-01")
    assert review_status(data, "ex", "a" * 64) == "reviewed" and review_status(data, "ex", "b" * 64) == "changed since review"
    assert review_status(data, "other", "a" * 64) == "not reviewed"
    saved = json.loads((data / REVIEW_FILE).read_text(encoding="utf-8"))["reviews"]["ex"]
    assert saved == {"hash": "a" * 64, "reviewer": "DB", "note": "Read all of it.", "date": "2026-12-01"}


@pytest.mark.parametrize("reviewer, note", [("", "x"), ("   ", "x"), ("D" * 41, "x"), ("DB", "n" * 301), (7, "x"), ("D\nB", "x")])
def test_a_sign_off_needs_initials_and_a_short_note(tmp_path, reviewer, note):
    with pytest.raises(ValueError):
        sign_off(tmp_path, "ex", "a" * 64, reviewer, note, "2026-12-01")
    assert not (tmp_path / REVIEW_FILE).exists()


@pytest.mark.parametrize("content", ["{oops", "[]", json.dumps({"reviews": []}), json.dumps({"reviews": {"ex": "yes"}})])
def test_a_damaged_sign_off_file_counts_as_no_review_and_can_be_written_over(tmp_path, content):
    (tmp_path / REVIEW_FILE).write_text(content, encoding="utf-8")
    assert review_status(tmp_path, "ex", "a" * 64) == "not reviewed"
    sign_off(tmp_path, "ex", "a" * 64, "DB", "", "2026-12-01")
    assert review_status(tmp_path, "ex", "a" * 64) == "reviewed"


def test_unreviewed_lists_the_exercises_and_the_practice_they_need(tmp_path):
    from core.lab.exercise import load_exercise

    graded = load_exercise(ROOT / "data" / "exercises" / "device_requests_mdm.json")
    practice = load_exercise(ROOT / "data" / "exercises" / "mdm_basics_practice.json")
    data = tmp_path / "data"
    assert unreviewed(data, [graded, practice], ROOT) == [graded.title, practice.title]
    texts = student_texts(ROOT / "data" / "exercises" / f"{graded.id}.json", ROOT / "data" / "worlds" / graded.world)
    assert texts
    sign_off(data, graded.id, fingerprint(ROOT / "data" / "exercises" / f"{graded.id}.json", ROOT / "data" / "worlds" / graded.world),
             "DB", "", "2026-12-01")
    assert unreviewed(data, [graded, practice], ROOT) == [practice.title]


def test_a_world_nested_too_deeply_to_be_read_is_reported_and_does_not_raise(tmp_path):
    root = _project(tmp_path)
    (root / "data" / "worlds" / "w" / "world.json").write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    assert ("world file", "The world file could not be read.") in _texts(root)


# ---- found in the final review ---------------------------------------------------------------------

def _print(root):
    return fingerprint(root / "data" / "exercises" / "ex.json", root / "data" / "worlds" / "w")


def test_the_fingerprint_a_sign_off_is_tied_to_changes_with_any_student_text_and_not_with_the_rubric(tmp_path):
    root = _project(tmp_path)
    seen = {_print(root)}
    assert _print(root) in seen and len(_print(root)) == 64
    ex = root / "data" / "exercises" / "ex.json"
    data = json.loads(ex.read_text(encoding="utf-8"))
    data["rubric"]["criteria"][0]["description"] = "Reads the whole log"
    data["answer_key"]["s1"]["accept_terms"] = [["ana", "anna"]]
    data["answer_key"]["s1"]["reject_terms"] = ["hana", "diana"]
    ex.write_text(json.dumps(data), encoding="utf-8")
    assert _print(root) in seen  # the instructor's own parts
    for change in ("prompt", "model answer", "world text", "world key", "world number", "events", "another file"):
        if change == "prompt":
            data["steps"][0]["prompt"] = "Who had it last?"
        elif change == "model answer":
            data["answer_key"]["s1"]["expected_answer"] = "Ana had it on Friday."
        ex.write_text(json.dumps(data), encoding="utf-8")
        world = root / "data" / "worlds" / "w" / "world.json"
        if change == "world text":
            world.write_text(world.read_text(encoding="utf-8").replace("gone", "missing"), encoding="utf-8")
        elif change == "world key":
            world.write_text(world.read_text(encoding="utf-8").replace('"description"', '"complaint"'), encoding="utf-8")
        elif change == "world number":
            world.write_text(world.read_text(encoding="utf-8").replace('"id": "w"', '"id": "w", "ports": [22, 3389]'), encoding="utf-8")
        elif change == "events":
            (root / "data" / "worlds" / "w" / "events.csv").write_text("timestamp,user\n2026-01-01,ben\n", encoding="utf-8")
        elif change == "another file":
            (root / "data" / "worlds" / "w" / "notes.txt").write_text("A note the package would carry.", encoding="utf-8")
        new = _print(root)
        assert new not in seen, change
        seen.add(new)


def test_text_beyond_what_the_review_reads_still_changes_the_fingerprint_and_the_report_says_it_was_partial(tmp_path):
    long_events = "a,b\n" + "1,2\n" * 80000  # longer than the review reads
    root = _project(tmp_path, events=long_events)
    first = _print(root)
    report = review(_texts(root), TERMS)
    assert report.partial and "events.csv" in report.partial_note
    (root / "data" / "worlds" / "w" / "events.csv").write_text(long_events + "damn,bomb\n", encoding="utf-8")
    assert _print(root) != first
    many = _project(tmp_path / "many", world={"id": "w", "events_file": "events.csv", "rows": [f"row {n}" for n in range(25000)]})
    before = _print(many)
    assert review(_texts(many), TERMS).partial
    world = many / "data" / "worlds" / "w" / "world.json"
    world.write_text(world.read_text(encoding="utf-8").replace("row 24990", "row 24990 damn"), encoding="utf-8")
    assert _print(many) != before


def test_an_ordinary_exercise_is_read_whole(tmp_path):
    report = review(_texts(_project(tmp_path)), TERMS)
    assert not report.partial and report.partial_note == ""


def test_a_fingerprint_of_files_that_are_missing_or_damaged_does_not_raise(tmp_path):
    assert len(fingerprint(tmp_path / "nothing.json", tmp_path / "nowhere")) == 64
    root = _project(tmp_path)
    (root / "data" / "exercises" / "ex.json").write_text("{not json", encoding="utf-8")
    assert len(_print(root)) == 64


@pytest.mark.parametrize("text", ["A" * 200000, "ab12" * 50000, ("x" * 70 + "@") * 2500, "a.b-c_d%e+f" * 18000],
                         ids=["one_letter", "letters_and_digits", "near_addresses", "address_characters"])
def test_a_long_unbroken_run_of_characters_is_scanned_quickly(text):
    import time

    started = time.perf_counter()
    review([("world: blob", text)], TERMS)
    assert time.perf_counter() - started < 2.0
