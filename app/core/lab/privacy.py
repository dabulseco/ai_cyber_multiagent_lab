"""What the lab tells a student about their data, before they start.

The notice is built from where this copy actually saves files and where its model
actually runs, so that it stays true when an instructor points the lab at a lab
server or a student picks a model that runs off the device.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlsplit

from core.model_choice import is_cloud_model

FIRST_LINE = (
    "This session is saved to a file on this computer. You turn that file in. "
    "Nothing is sent anywhere except to the model server your instructor configured."
)
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "")


def _host(ollama_url) -> str:
    try:
        return (urlsplit(ollama_url if isinstance(ollama_url, str) else "").hostname or "").lower()
    except ValueError:
        return ""


def model_place(ollama_url, model) -> str:
    """One sentence on where a student's questions to the tutor go."""
    host = _host(ollama_url)
    if is_cloud_model(model if isinstance(model, str) else ""):
        return ("The tutor's model runs on the internet, not in this room. Your questions to the tutor, and the part of your work "
                "they are about, leave this computer.")
    if host in LOCAL_HOSTS:
        return "The tutor's model runs on this computer. Your questions to the tutor do not leave it."
    return (f"The tutor's model runs on another computer your instructor set up ({host}). Your questions to the tutor, and the part "
            "of your work they are about, are sent there and nowhere else.")


def privacy_notice(log_dir, ollama_url, model) -> List[str]:
    """What is saved, where, who reads it, and what leaves this computer. Plain lines, in the order a student should read them."""
    where = str(log_dir) if log_dir else "the lab's logs folder"
    return [
        FIRST_LINE,
        "What is saved: your student ID, every command you run, every answer you give, every question you ask the tutor with "
        "its reply, and the time of each.",
        f"Where: in the folder {where} on this computer. It stays there until someone deletes it.",
        "Who reads it: your instructor, once you turn the file in. It is used to see how you worked, not only whether you finished.",
        model_place(ollama_url, model),
        "The lab has no account and no password, and it does not ask for your name. Use the ID your instructor gave you, "
        "and do not type your name, address or anything else personal into a console, an answer or a question to the tutor.",
    ]
