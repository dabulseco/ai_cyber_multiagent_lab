"""The help-desk ticket queue."""
import copy
import random

import pytest

from core.lab.tickets import CHECKS, TicketQueue, run_tickets

SPEC = {
    "now": "2026-11-16 08:40:00", "me": "you", "my_group": "Service Desk",
    "groups": ["Service Desk", "Network", "Security"],
    "categories": ["Account", "Network", "Hardware", "Security"],
    "kb": [{"id": "KB-1", "title": "Priority matrix", "text": "P1: many people cannot work. P4: one person, a cosmetic problem."},
           {"id": "KB-2", "title": "Password resets", "text": "Confirm who is asking before any reset."}],
    "tickets": [
        {"id": "T-1", "opened": "2026-11-16 07:50:00", "requester": "Ann Lee", "contact": "ann.lee@corp.example", "department": "Finance",
         "site": "Head office", "channel": "phone", "subject": "Locked out", "description": "I cannot sign in since Friday.",
         "priority": "p3", "category": "Account", "status": "open", "group": "Service Desk", "assignee": "you",
         "comments": [{"time": "2026-11-16 08:05:00", "from": "Ann Lee", "text": "Any news?"}]},
        {"id": "T-2", "opened": "2026-11-16 08:01:00", "requester": "Bo Diaz", "site": "Annex", "channel": "portal",
         "subject": "Shared drive unreachable", "description": "The S: drive will not open."},
        {"id": "T-3", "opened": "2026-11-16 08:03:00", "requester": "Cy Okoro", "site": "Annex", "channel": "email",
         "subject": "Cannot open S drive", "description": "Same for the whole Annex floor."},
        {"id": "T-4", "opened": "2026-11-15 16:00:00", "requester": "Dee Park", "subject": "New mouse", "description": "Arrived, thanks.",
         "status": "resolved", "group": "Service Desk", "assignee": "m.osei", "priority": "p4", "category": "Hardware"},
    ],
    "followups": [
        {"when": {"met": {"tickets_assigned": [["T-2", ["Network"]]]}}, "ticket": "T-2", "from": "Network team",
         "time": "2026-11-16 09:05:00", "text": "Confirmed: the Annex switch has failed."},
        {"when": [{"met": {"tickets_resolved": ["T-1"]}}, {"not_met": {"dir_unlocked": ["ann.lee"]}}], "ticket": "T-1", "from": "Ann Lee",
         "time": "2026-11-16 09:10:00", "text": "It still does not work.", "reopen": True},
    ],
}


@pytest.fixture
def q():
    return TicketQueue.from_spec(copy.deepcopy(SPEC))


def run(q, text):
    return run_tickets(text, q)


def bad(**change):
    spec = copy.deepcopy(SPEC)
    spec.update(change)
    return spec


def ticket(**change):
    return bad(tickets=[{**SPEC["tickets"][0], **change}], followups=[])


@pytest.mark.parametrize("spec", [
    None, [], {}, bad(tickets=[]), bad(now="today"), bad(groups=[]), bad(groups=["Service Desk", "service desk"]), bad(my_group="Nobody"),
    bad(categories="Account"), bad(kb=[{"id": "KB 1", "title": "t", "text": "x"}]), bad(kb=[{"id": "KB-1", "title": "", "text": "x"}]),
    ticket(id="T 1"), ticket(priority="p9"), ticket(category="Weather"), ticket(status="lost"), ticket(group="Nobody"),
    ticket(opened="early"), ticket(subject=""), ticket(comments="hello"), ticket(comments=[{"time": "x", "from": "A", "text": "t"}]),
    bad(tickets=SPEC["tickets"] + [dict(SPEC["tickets"][0], id="t-1")]),
    bad(tickets=[dict(SPEC["tickets"][1], linked_to="T-9")] + SPEC["tickets"][2:], followups=[]),
    bad(followups=[{"when": {"met": {"tickets_resolved": ["T-1"]}}, "ticket": "T-9", "from": "A", "time": "2026-11-16 09:00:00", "text": "x"}]),
    bad(followups=[{"when": {"maybe": {"tickets_resolved": ["T-1"]}}, "ticket": "T-1", "from": "A", "time": "2026-11-16 09:00:00", "text": "x"}]),
    bad(followups=[{"when": {"met": {"tickets_resolved": ["T-1"]}}, "ticket": "T-1", "from": "A", "time": "2026-11-16 09:00:00", "text": ""}]),
    bad(followups=[{"when": [], "ticket": "T-1", "from": "A", "time": "2026-11-16 09:00:00", "text": "x"}]),
    bad(tickets=[dict(SPEC["tickets"][0], id=f"T-{i}") for i in range(301)], followups=[]),
])
def test_a_malformed_section_is_refused(spec):
    with pytest.raises(ValueError):
        TicketQueue.from_spec(spec)


def test_follow_up_conditions_are_listed_for_the_world_to_check(q):
    assert q.conditions() == [("tickets_assigned", [["T-2", ["Network"]]]), ("tickets_resolved", ["T-1"]), ("dir_unlocked", ["ann.lee"])]


# ---- reading -------------------------------------------------------------------------------------

def test_help_lists_the_commands(q):
    out = run(q, "help")
    assert out.ok and all(word in out.text for word in ("show queue", "set priority", "assign", "link", "note", "reply", "resolve", "show article"))


def test_the_queue_shows_open_tickets_oldest_first_and_has_other_views(q):
    out = run(q, "show queue")
    lines = out.text.splitlines()
    assert out.count == 3 and lines[0].split()[:3] == ["ID", "OPENED", "PRI"] and [line.split()[0] for line in lines[1:4]] == ["T-1", "T-2", "T-3"]
    assert run(q, "show queue all").count == 4 and run(q, "show queue mine").count == 1 and run(q, "show queue unassigned").count == 2
    assert not run(q, "show queue yours").ok


def test_a_ticket_is_shown_in_full(q):
    out = run(q, "show ticket t-1")
    for part in ("T-1", "open", "p3", "Account", "Ann Lee", "Finance", "Head office", "phone", "Locked out", "since Friday", "Any news?", "you"):
        assert part in out.text
    assert out.ok and out.count == 1 and not run(q, "show ticket T-9").ok and not run(q, "show ticket").ok


def test_search_finds_tickets_and_articles_by_every_word(q):
    assert run(q, "search drive").count == 2 and run(q, "search annex floor").count == 1
    found = run(q, "search reset")
    assert found.count == 1 and "KB-2" in found.text
    assert run(q, "search zebra").count == 0 and run(q, "search zebra").ok and not run(q, "search").ok


def test_the_knowledge_base_groups_and_categories_can_be_read(q):
    assert run(q, "show kb").count == 2 and "many people cannot work" in run(q, "show article kb-1").text
    assert "Network" in run(q, "show groups").text and "Hardware" in run(q, "show categories").text
    assert not run(q, "show article KB-9").ok


# ---- changes --------------------------------------------------------------------------------------

def test_priority_category_and_assignment(q):
    assert run(q, "set priority T-2 P1").ok and run(q, "set category T-2 network").ok and run(q, "assign T-2 network").ok
    shown = run(q, "show ticket T-2").text
    assert "p1" in shown and "Network" in shown
    assert q.check("tickets_priority", [["T-2", ["p1", "p2"]]]) is True and q.check("tickets_priority", [["T-2", ["p3"]]]) is False
    assert q.check("tickets_category", [["T-2", ["Network"]]]) is True and q.check("tickets_assigned", [["T-2", ["Network"]]]) is True
    assert not run(q, "set priority T-2 urgent").ok and not run(q, "set category T-2 Weather").ok and not run(q, "assign T-2 Nobody").ok
    assert not run(q, "set priority T-9 p1").ok and not run(q, "set colour T-2 red").ok


def test_assigning_to_another_group_takes_the_ticket_off_your_name(q):
    assert run(q, "assign T-1 Security").ok and run(q, "show queue mine").count == 0
    assert run(q, "assign T-1 service desk").ok and "Service Desk" in run(q, "show ticket T-1").text


def test_linking_makes_one_group_of_tickets_around_a_parent(q):
    assert q.check("tickets_grouped", [["T-2", "T-3"]]) is False
    assert run(q, "link T-3 T-2").ok and q.check("tickets_grouped", [["T-2", "T-3"]]) is True
    assert "T-2" in run(q, "show ticket T-3").text and "T-3" in run(q, "show ticket T-2").text
    assert not run(q, "link T-2 T-2").ok and not run(q, "link T-1 T-3").ok  # link to the parent, not to another child
    assert not run(q, "link T-2 T-1").ok  # a parent with children cannot become a child
    assert run(q, "unlink T-3").ok and q.check("tickets_grouped", [["T-2", "T-3"]]) is False and not run(q, "unlink T-3").ok


def test_notes_replies_and_resolving(q):
    assert run(q, "note T-1 Checked the account: locked at 08:31 from LT-0147.").ok
    assert run(q, "reply T-1 Hello Ann, your account is unlocked. Please try again.").ok
    shown = run(q, "show ticket T-1").text
    assert "locked at 08:31 from LT-0147." in shown and "Please try again." in shown and shown.index("Any news?") < shown.index("Please try again.")
    assert q.check("tickets_noted", ["T-1"]) is True and q.check("tickets_replied", ["T-1"]) is True and q.check("tickets_noted", ["T-2"]) is False
    assert not run(q, "resolve T-1").ok and not run(q, "resolve T-1 fixed").ok  # a resolution has to say something
    assert run(q, "resolve T-1 Unlocked the account and retired the old laptop.").ok
    assert q.check("tickets_resolved", ["T-1"]) is True and q.check("tickets_not_resolved", ["T-1"]) is False
    assert run(q, "show queue").count == 2 and not run(q, "resolve T-1 again and again").ok
    assert run(q, "reopen T-1").ok and q.check("tickets_resolved", ["T-1"]) is False and not run(q, "reopen T-1").ok
    assert not run(q, "note T-1").ok and not run(q, "reply T-9 hello there").ok


def test_a_short_note_does_not_count_as_documented(q):
    run(q, "note T-2 ok")
    assert q.check("tickets_noted", ["T-2"]) is False
    run(q, "resolve T-2 Restarted the switch in the Annex comms room.")
    assert q.check("tickets_noted", ["T-2"]) is True


def test_student_text_is_stored_plain_and_bounded(q):
    assert run(q, "note T-1 line\x1b[31m one‮ " + "x" * 2000).ok is False  # longer than the console accepts
    assert run(q, "note T-1 colour\x1b[31m and ‮direction").ok
    row = q.snapshot()[0]
    assert row["notes"] == "colour[31m and direction"
    for i in range(40):
        run(q, f"note T-1 note number {i}")
    assert "30" in run(q, "note T-1 one more").text and len(q.snapshot()[0]["notes"]) <= 800


def test_the_snapshot_lists_only_the_tickets_the_student_changed(q):
    assert q.snapshot() == []
    run(q, "set priority T-2 p1")
    run(q, "link T-3 T-2")
    run(q, "reply T-3 We are treating this with T-2.")
    assert q.snapshot() == [
        {"ticket": "T-2", "priority": "p1", "category": "", "group": "", "status": "new", "linked_to": "", "notes": "", "replies": ""},
        {"ticket": "T-3", "priority": "", "category": "", "group": "", "status": "new", "linked_to": "T-2", "notes": "",
         "replies": "We are treating this with T-2."},
    ]


# ---- checks and follow-ups ------------------------------------------------------------------------

@pytest.mark.parametrize("name,value", [
    ("tickets_resolved", []), ("tickets_resolved", "T-1"), ("tickets_resolved", ["T-9"]), ("tickets_priority", [["T-1", []]]),
    ("tickets_priority", [["T-1", ["p7"]]]), ("tickets_category", [["T-1", ["Weather"]]]), ("tickets_assigned", [["T-1", ["Nobody"]]]),
    ("tickets_assigned", [["T-1"]]), ("tickets_grouped", [["T-1"]]), ("tickets_grouped", [["T-1", "T-9"]]), ("other", ["T-1"]),
])
def test_a_check_the_section_cannot_read_is_not_valid_and_is_none(q, name, value):
    assert q.valid_check(name, value) is False and q.check(name, value) is None


def test_every_check_name_is_valid_with_a_sound_value(q):
    sound = {"tickets_priority": [["T-1", ["p1"]]], "tickets_category": [["T-1", ["account"]]], "tickets_assigned": [["T-1", ["security"]]],
             "tickets_grouped": [["T-2", "T-3"]]}
    assert all(q.valid_check(name, sound.get(name, ["T-1"])) for name in CHECKS)


def test_follow_ups_add_replies_marked_new_and_can_reopen_a_ticket(q):
    run(q, "assign T-2 Network")
    run(q, "resolve T-1 Unlocked the account for the user.")
    world = {"tickets_assigned": True, "tickets_resolved": True, "dir_unlocked": False}
    assert q.reveal_followups(lambda name, value: world[name]) == 2 and q.reveal_followups(lambda name, value: True) == 0
    assert "Annex switch has failed" in run(q, "show ticket T-2").text and "still does not work" in run(q, "show ticket T-1").text
    queue = run(q, "show queue").text
    assert "T-1" in queue and "new repl" in queue  # reopened by the reply, and the queue says there is something to read
    assert q.check("tickets_resolved", ["T-1"]) is False


def test_a_follow_up_whose_conditions_are_not_all_met_adds_nothing(q):
    run(q, "resolve T-1 Unlocked the account for the user.")
    assert q.reveal_followups(lambda name, value: {"tickets_assigned": False, "tickets_resolved": True, "dir_unlocked": True}[name]) == 0
    assert q.check("tickets_resolved", ["T-1"]) is True


def test_after_verify_triage_is_locked_but_notes_replies_and_resolving_stay_open(q):
    q.reveal_followups(lambda name, value: False)
    for command in ("set priority T-2 p1", "set category T-2 Network", "assign T-2 Network", "link T-3 T-2"):
        out = run(q, command)
        assert not out.ok and "already acted" in out.text
    assert run(q, "note T-2 Leaving this as it is; see T-3.").ok and run(q, "reply T-2 We are looking into it now.").ok
    assert run(q, "resolve T-2 Network replaced the failed switch.").ok and run(q, "reopen T-2").ok


def test_changes_can_be_switched_off(q):
    out = run_tickets("note T-1 this should not be saved at all", q, changes_allowed=False)
    assert not out.ok and q.snapshot() == [] and run_tickets("show queue", q, changes_allowed=False).ok


def test_no_input_raises():
    q = TicketQueue.from_spec(copy.deepcopy(SPEC))
    rng = random.Random(11)
    words = ["show", "queue", "ticket", "T-1", "T-2", "t-3", "T-9", "set", "priority", "category", "p1", "p5", "assign", "Network",
             "service", "desk", "link", "unlink", "note", "reply", "resolve", "reopen", "search", "kb", "article", "KB-1", "help", "all",
             "mine", "", " ", "‮", "\x00", "é", "x" * 50, "groups", "categories", "-1", "'", '"']
    for _ in range(6000):
        out = run(q, " ".join(rng.choice(words) for _ in range(rng.randint(0, 7))))
        assert isinstance(out.text, str) and isinstance(out.ok, bool)
    for text in (None, 5, ["show"]):
        assert run(q, text).ok is False
    assert isinstance(q.snapshot(), list)
