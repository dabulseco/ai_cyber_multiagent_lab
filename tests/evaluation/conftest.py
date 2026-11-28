import pytest

from eval_helpers import play_session


@pytest.fixture
def play(tmp_path):
    """Play a real lab session with a fake tutor and return its turn-in zip."""
    return lambda **kwargs: play_session(tmp_path, **kwargs)
