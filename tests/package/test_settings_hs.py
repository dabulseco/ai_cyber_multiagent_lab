"""The class settings a student copy obeys: which pages it shows, which model it uses, and the privacy tick."""
import json

import pytest

from core.package.settings import SETTINGS_FILE, LabSettings, from_dict, high_school_preset, load_settings, save_settings, to_dict
from core.tutor.ladder import PRESETS


def test_the_new_settings_default_to_what_a_careful_instructor_would_choose():
    settings = LabSettings()
    assert (settings.show_expert_pages, settings.student_model, settings.require_privacy_ack) == (False, "", False)
    assert from_dict(to_dict(settings)) == settings


def test_they_round_trip_and_are_saved(tmp_path):
    chosen = LabSettings(show_expert_pages=True, student_model="llama3.1:8b", require_privacy_ack=True)
    assert from_dict(to_dict(chosen)) == chosen
    save_settings(tmp_path, chosen)
    assert load_settings(tmp_path) == (chosen, None)


def test_a_settings_file_from_before_this_step_loads_with_the_defaults(tmp_path):
    old = {key: value for key, value in to_dict(LabSettings(audience="college", allow_cloud_models=False)).items()
           if key not in ("show_expert_pages", "student_model", "require_privacy_ack")}
    (tmp_path / SETTINGS_FILE).write_text(json.dumps(old), encoding="utf-8")
    settings, warning = load_settings(tmp_path)
    assert warning is None and settings.audience == "college" and not settings.allow_cloud_models
    assert (settings.show_expert_pages, settings.student_model, settings.require_privacy_ack) == (False, "", False)


@pytest.mark.parametrize("field, value", [
    ("show_expert_pages", "yes"), ("show_expert_pages", 1), ("require_privacy_ack", None), ("require_privacy_ack", "true"),
    ("student_model", 7), ("student_model", ["llama3"]), ("student_model", "x" * 81), ("student_model", "two\nlines"),
])
def test_a_wrong_value_is_refused_and_the_field_is_named(field, value):
    data = to_dict(LabSettings())
    data[field] = value
    with pytest.raises(ValueError, match=field):
        from_dict(data)


def test_a_model_name_is_trimmed():
    assert from_dict({**to_dict(LabSettings()), "student_model": "  llama3.1:8b "}).student_model == "llama3.1:8b"


@pytest.mark.parametrize("content", ["{not json", "[]", json.dumps({"show_expert_pages": "yes"}), json.dumps({"audience": "everyone"})])
def test_a_damaged_file_gives_the_cautious_choice_for_every_setting(tmp_path, content):
    (tmp_path / SETTINGS_FILE).write_text(content, encoding="utf-8")
    settings, warning = load_settings(tmp_path)
    assert warning and "Tell your instructor" in warning
    assert not settings.allow_cloud_models and not settings.show_expert_pages and settings.require_privacy_ack
    assert settings.student_model == ""


def test_the_high_school_preset_sets_five_things_and_says_which_it_changed():
    before = LabSettings(title="Period 3", track="it", student_model="llama3.1:8b", exercise_ids=["a"], show_expert_pages=True)
    after, changed = high_school_preset(before)
    assert (after.audience, after.allow_cloud_models, after.require_practice, after.require_privacy_ack, after.show_expert_pages) == (
        "high_school", False, True, True, False)
    assert (after.title, after.track, after.student_model, after.exercise_ids, after.ladders) == (
        "Period 3", "it", "llama3.1:8b", ["a"], PRESETS)
    assert len(changed) == 5 and all(isinstance(line, str) and line for line in changed)
    assert before.audience == "student_chooses" and before.show_expert_pages  # the settings passed in are not altered


def test_the_preset_applied_twice_changes_nothing_the_second_time():
    once, _ = high_school_preset(LabSettings())
    twice, changed = high_school_preset(once)
    assert twice == once and changed == []
