from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]


def test_main_loads_with_two_model_selectors():
    at = AppTest.from_file(str(ROOT / "app" / "main.py")).run(timeout=120)
    assert not at.exception
    labels = [s.label for s in at.selectbox]
    assert "Main model (tutor)" in labels and "Judge model (advisory scoring)" in labels
