from core.tutor.ladder import StepProgress, PRESETS, allowed_level, LEVEL_NAMES

C, H = PRESETS["college"], PRESETS["high_school"]


def test_first_question_gets_only_a_socratic_question():
    assert allowed_level(StepProgress(), C) == 0
    assert allowed_level(StepProgress(help_requests=1, seconds_on_step=10), C) == 0   # asked, but too soon


def test_levels_need_both_effort_and_time():
    assert allowed_level(StepProgress(help_requests=1, seconds_on_step=60), C) == 1
    assert allowed_level(StepProgress(help_requests=9, seconds_on_step=170), C) == 1  # time-capped
    assert allowed_level(StepProgress(help_requests=2, seconds_on_step=9999), C) == 2 # effort-capped
    assert allowed_level(StepProgress(help_requests=2, failed_attempts=2, seconds_on_step=480), C) == 4


def test_reveal_requires_a_failed_attempt_and_every_earlier_rung():
    assert allowed_level(StepProgress(help_requests=9, seconds_on_step=9999, highest_level_given=4), C) == 4
    assert allowed_level(StepProgress(help_requests=8, failed_attempts=1, seconds_on_step=9999, highest_level_given=3), C) == 4
    assert allowed_level(StepProgress(help_requests=8, failed_attempts=1, seconds_on_step=9999, highest_level_given=4), C) == 5


def test_high_school_escalates_sooner_with_fuller_hints():
    p = StepProgress(help_requests=2, seconds_on_step=90)
    assert allowed_level(p, H) == 2 and allowed_level(p, C) == 1
    assert H.hint_style == "elaborate" and C.hint_style == "concise"


def test_every_level_has_a_name():
    assert LEVEL_NAMES[0] == "socratic_question" and LEVEL_NAMES[5] == "reveal" and sorted(LEVEL_NAMES) == [0, 1, 2, 3, 4, 5]
