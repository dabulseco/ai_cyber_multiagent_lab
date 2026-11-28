from core.model_choice import default_judge_model, is_cloud_model, model_label, same_model


def test_cloud_models_are_labelled():
    assert is_cloud_model("gpt-oss:120b-cloud") and not is_cloud_model("llama3.1:8b")
    assert model_label("gpt-oss:120b-cloud").endswith("(cloud: leaves this device)")
    assert model_label("llama3.1:8b") == "llama3.1:8b"


def test_default_judge_prefers_a_different_local_model():
    assert default_judge_model(["a:cloud", "b", "c"], "b") == "c"
    assert default_judge_model(["a:cloud", "b"], "b") == "a:cloud"
    assert default_judge_model(["b"], "b") == "b"
    assert default_judge_model([], "b") is None


def test_same_model_ignores_case_and_the_latest_tag():
    assert same_model("Llama3", "llama3:latest")
    assert not same_model("llama3:8b", "llama3:70b")
    assert not same_model("", "")
