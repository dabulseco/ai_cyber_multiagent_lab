import copy

import pytest

from core.lab.mail import MAX_MESSAGES, Mailbox, run_mail

FAKE, REAL = "acme-supp1y.example", "acme-supply.example"


def message(mid, time, sender, name, subject, **extra):
    domain = sender.split("@")[1]
    base = {
        "id": mid, "time": time, "mailbox": "pay@school.example", "to": "pay@school.example", "from": sender,
        "from_name": name, "subject": subject, "body": "Line one.\nLine two.", "read": True,
        "return_path": f"bounce@{domain}", "message_id": f"<{mid.lower()}@{domain}>",
        "received": [
            {"from": f"mail.{domain}", "ip": "203.0.113.77", "by": "mx1.school.example", "time": time},
            {"from": "mx1.school.example", "by": "store.school.example", "time": time},
        ],
        "auth": {"spf": "pass", "spf_domain": domain, "dkim": "pass", "dkim_domain": domain, "dmarc": "pass"},
    }
    base.update(extra)
    return base


SPEC = {
    "org_domains": ["school.example"],
    "messages": [
        message("M-101", "2026-06-01T09:00:00Z", f"lee@{REAL}", "Lee Park", "June statement"),
        message("M-102", "2026-06-03T14:05:00Z", f"lee@{FAKE}", "Lee Park", "New bank details", attachments=["form.pdf"],
                reply_to="lee.park@freemail.example", mailer="BulkSend 2"),
        message("M-103", "2026-06-03T14:20:00Z", f"accounts@{FAKE}", "Acme Accounts", "Second request", read=False,
                mailbox="kim@school.example", to="kim@school.example"),
        message("M-104", "2026-06-02T08:00:00Z", "news@lists.example", "Parent News", "Newsletter",
                auth={"spf": "softfail", "spf_domain": "lists.example", "dkim": "fail", "dkim_domain": "lists.example", "dmarc": "fail"}),
    ],
    "domains": {
        FAKE: {"registered": "2026-05-30", "registrar": "QuickNames", "mx": f"mail.{FAKE}", "spf": "v=spf1 ip4:203.0.113.77 -all"},
        REAL: {"registered": "2011-03-14", "registrar": "Old Registrar", "mx": f"mail.{REAL}", "spf": "v=spf1 ip4:198.51.100.24 -all"},
    },
    "ips": {"203.0.113.77": {"rdns": "host77.cheaphost.example", "org": "CheapHost", "country": "NL"}},
    "followups": [
        message("M-201", "2026-06-03T16:00:00Z", f"billing@{FAKE}", "Lee Park", "Third request", read=False),
        message("M-202", "2026-06-03T16:05:00Z", f"lee@{REAL}", "Lee Park", "Unpaid invoice?", read=False),
    ],
}


@pytest.fixture
def box():
    return Mailbox.from_spec(copy.deepcopy(SPEC))


def mail(box, text, allowed=True):
    return run_mail(text, box, changes_allowed=allowed)


# ---- reading -----------------------------------------------------------------------------

def test_list_shows_the_name_a_reader_sees_and_never_the_address(box):
    r = mail(box, "list")
    lines = r.text.splitlines()
    assert r.ok and r.count == 4 and lines[0].split() == ["ID", "TIME", "STATE", "TO", "FROM", "SUBJECT"]
    assert [line.split()[0] for line in lines[1:]] == ["M-101", "M-104", "M-102", "M-103"]        # oldest first
    assert "Lee Park" in lines[1] and "unread" in lines[4] and FAKE not in r.text and REAL not in r.text
    assert mail(box, "LIST", allowed=False).ok


def test_list_can_be_narrowed_by_sender_name_or_address(box):
    assert mail(box, "list from lee park").count == 2
    fake = mail(box, f"list from {FAKE}")
    assert fake.count == 2 and "M-102" in fake.text and "M-103" in fake.text
    none = mail(box, "list from nobody")
    assert none.ok and none.count == 0 and "No messages" in none.text


def test_show_is_the_message_as_the_reader_saw_it(box):
    text = mail(box, "show m-102").text
    assert "From:    Lee Park" in text and "form.pdf" in text and "Line one.\nLine two." in text
    assert FAKE not in text and "freemail" not in text


def test_headers_are_raw_with_the_newest_hop_first(box):
    text = mail(box, "headers M-102").text
    lines = text.splitlines()
    assert lines[0] == f"Return-Path: <bounce@{FAKE}>"
    received = [line for line in lines if line.startswith("Received:")]
    assert len(received) == 2 and "by store.school.example" in received[0] and "(203.0.113.77)" in received[1]
    assert f'From: "Lee Park" <lee@{FAKE}>' in lines and "Reply-To: <lee.park@freemail.example>" in lines
    assert f"spf=pass smtp.mailfrom={FAKE}" in text and f"dkim=pass header.d={FAKE}" in text and "dmarc=pass" in text
    assert "X-Mailer: BulkSend 2" in lines and "Reply-To" not in mail(box, "headers M-101").text


def test_analyze_takes_the_headers_apart_and_gives_no_verdict(box):
    text = mail(box, "analyze M-102").text
    for needle in (f"lee@{FAKE}", "lee.park@freemail.example", f"bounce@{FAKE}", "203.0.113.77", "Lee Park"):
        assert needle in text, needle
    assert text.index("mail." + FAKE) < text.index("store.school.example")              # oldest hop first
    checks = {line.split()[0]: line.split()[1] for line in text.splitlines() if line.split()[:1] and line.split()[0] in ("SPF", "DKIM", "DMARC")}
    assert checks == {"SPF": "pass", "DKIM": "pass", "DMARC": "pass"}
    for word in ("spoof", "fraud", "phish", "suspicious", "lookalike", "warning", "malicious"):
        assert word not in text.lower(), word
    news = mail(box, "analyze M-104").text
    assert "softfail" in news and "fail" in news and "(not set" in news


def test_lookup_gives_registration_for_a_domain_and_the_owner_of_an_address(box):
    text = mail(box, f"lookup {FAKE.upper()}").text
    assert "2026-05-30" in text and "QuickNames" in text and "v=spf1" in text
    assert "CheapHost" in mail(box, "lookup 203.0.113.77").text and "NL" in mail(box, "lookup 203.0.113.77").text
    assert "no record" in mail(box, "lookup other.example").text and "no record" in mail(box, "lookup 198.51.100.9").text
    assert "not a domain or an IP address" in mail(box, "lookup hello").text


# ---- changing ----------------------------------------------------------------------------

def test_changes_are_refused_until_the_defend_phase(box):
    for command in (f"block sender {FAKE}", f"unblock sender {FAKE}", "quarantine M-103", "release M-103"):
        r = mail(box, command, allowed=False)
        assert not r.ok and "Defend phase" in r.text
    assert "(none)" in mail(box, "show blocked").text


def test_blocking_a_sender(box):
    r = mail(box, f"block sender {FAKE.upper()}")
    assert r.ok and r.delta == {"blocked_sender": FAKE} and "already delivered" in r.text and "From address is at" in r.text
    assert FAKE in mail(box, "show blocked").text and not mail(box, f"block sender {FAKE}").ok
    assert mail(box, f"block sender lee@{REAL}").delta == {"blocked_sender": f"lee@{REAL}"}
    assert mail(box, f"unblock sender lee@{REAL}").delta == {"unblocked_sender": f"lee@{REAL}"}
    assert not mail(box, f"unblock sender lee@{REAL}").ok
    own = mail(box, "block sender school.example")
    assert not own.ok and "your own" in own.text and not mail(box, "block sender pay@school.example").ok
    assert "not an address or a domain" in mail(box, "block sender lee").text


def test_quarantine_and_release(box):
    r = mail(box, "quarantine m-103")
    assert r.ok and r.delta == {"quarantined": "M-103"}
    assert "quarantined" in mail(box, "list").text.splitlines()[4] and not mail(box, "quarantine M-103").ok
    assert "quarantined" in mail(box, "show M-103").text.splitlines()[0]
    assert mail(box, "release M-103").delta == {"released": "M-103"} and not mail(box, "release M-103").ok


@pytest.mark.parametrize("command, needle", [
    ("", "unknown command"),
    ("show", "Usage: show <id>"),
    ("show M-999", "no message with id M-999"),
    ("headers", "Usage: headers <id>"),
    ("analyze M-1 M-2", "Usage: analyze <id>"),
    ("lookup", "Usage: lookup <domain or IP address>"),
    ("list to kim", "Usage: list [from <text>]"),
    ("block " + FAKE, "Usage: block sender <address or domain>"),
    ("quarantine", "Usage: quarantine <id>"),
    ("delete M-101", "unknown command"),
    ("list from " + "x" * 600, "unknown command"),
])
def test_mistakes_come_back_as_error_lines(box, command, needle):
    r = mail(box, command)
    assert not r.ok and needle in r.text and r.count == 0


def test_help_lists_the_commands(box):
    r = mail(box, "help")
    assert r.ok and all(word in r.text for word in ("list", "headers <id>", "analyze <id>", "lookup", "block sender", "quarantine"))


# ---- checks, follow-ups, snapshot --------------------------------------------------------

def test_blocking_one_address_is_not_blocking_the_sender(box):
    mail(box, f"block sender lee@{FAKE}")
    assert box.check("senders_blocked", [FAKE]) is False and box.check("senders_not_blocked", [REAL]) is True
    mail(box, f"block sender {FAKE}"), mail(box, f"block sender lee@{REAL}")
    assert box.check("senders_blocked", [FAKE]) is True and box.check("senders_not_blocked", [REAL]) is False


def test_message_checks(box):
    assert box.check("messages_quarantined", ["M-103"]) is False and box.check("messages_not_quarantined", ["M-101"]) is True
    mail(box, "quarantine M-103"), mail(box, "quarantine M-101")
    assert box.check("messages_quarantined", ["m-103"]) is True and box.check("messages_not_quarantined", ["M-101"]) is False
    assert box.check("nonsense", ["M-101"]) is None
    assert box.valid_check("senders_blocked", [FAKE]) and not box.valid_check("senders_blocked", ["not a domain"])
    assert not box.valid_check("senders_blocked", []) and not box.valid_check("senders_not_blocked", REAL)
    assert box.valid_check("messages_quarantined", ["M-103"]) and not box.valid_check("messages_quarantined", ["M-999"])
    assert not box.valid_check("messages_quarantined", ["M-201"])                        # it has not arrived yet


def test_followup_mail_is_rejected_or_delivered_by_the_block_list(box):
    mail(box, f"block sender lee@{FAKE}")                                               # the wrong address at the right domain
    assert box.reveal_followups() == 2 and box.reveal_followups() == 0
    lines = {line.split()[0]: line for line in mail(box, "list").text.splitlines()[1:]}
    assert "unread" in lines["M-201"] and "unread" in lines["M-202"]

    good = Mailbox.from_spec(copy.deepcopy(SPEC))
    mail(good, f"block sender {FAKE}")
    good.reveal_followups()
    lines = {line.split()[0]: line for line in mail(good, "list").text.splitlines()[1:]}
    assert "rejected" in lines["M-201"] and "unread" in lines["M-202"]
    assert not mail(good, "quarantine M-201").ok                                         # it was never delivered

    heavy = Mailbox.from_spec(copy.deepcopy(SPEC))
    mail(heavy, f"block sender {REAL}")
    heavy.reveal_followups()
    assert "rejected" in mail(heavy, "list from unpaid").text or "rejected" in mail(heavy, "list").text.splitlines()[-1]


def test_snapshot_lists_what_the_student_changed_and_what_arrived_afterwards(box):
    assert box.snapshot() == []
    mail(box, f"block sender {FAKE}"), mail(box, "quarantine M-103")
    box.reveal_followups()
    snap = box.snapshot()
    assert {"kind": "blocked sender", "value": FAKE} in snap
    assert any(row["kind"] == "quarantined" and row["value"].startswith("M-103") for row in snap)
    later = [row["value"] for row in snap if row["kind"] == "arrived after containment"]
    assert len(later) == 2 and "rejected" in later[0] and "delivered" in later[1]


# ---- packaged content is checked ---------------------------------------------------------

def _spec(change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    return spec


@pytest.mark.parametrize("change, needle", [
    (lambda s: s.update(messages=[]), "at least one message"),
    (lambda s: s.update(messages=[dict(s["messages"][0], id=f"M-{i}") for i in range(MAX_MESSAGES + 1)]), "too many messages"),
    (lambda s: s["messages"][1].update(id="M-101"), "more than once"),
    (lambda s: s["messages"][1].update(id="bad id"), "id"),
    (lambda s: s["messages"][1].update({"from": "not-an-address"}), "From address"),
    (lambda s: s["messages"][1].update(received=[]), "hop"),
    (lambda s: s["messages"][1].update(received=[{"from": "a", "by": "b", "ip": "1.2.3.999"}]), "hop"),
    (lambda s: s["messages"][1]["auth"].update(spf="maybe"), "spf"),
    (lambda s: s["messages"][1].update(auth="pass"), "auth"),
    (lambda s: s.update(org_domains=["not a domain"]), "org_domains"),
    (lambda s: s.update(org_domains=[]), "org_domains"),
    (lambda s: s.update(domains={"bad domain": {}}), "lookup"),
    (lambda s: s.update(ips={"1.2.3.999": {}}), "lookup"),
    (lambda s: s["followups"][0].update(id="M-101"), "more than once"),
    (lambda s: s.update(followups="x"), "follow-up"),
])
def test_a_malformed_section_is_refused_with_a_reason(change, needle):
    with pytest.raises(ValueError, match=needle):
        Mailbox.from_spec(_spec(change))
    with pytest.raises(ValueError):
        Mailbox.from_spec("x")


def test_control_characters_in_packaged_text_never_reach_the_screen():
    spec = _spec(lambda s: s["messages"][1].update(subject="Hi\x1b[2J\nFrom: forged ‮", body="ok\x07\nsecond\x1b[0m"))
    box = Mailbox.from_spec(spec)
    for command in ("list", "show M-102", "headers M-102", "analyze M-102"):
        text = run_mail(command, box, True).text
        assert "\x1b" not in text and "‮" not in text and "\x07" not in text and "\nFrom: forged" not in text
    assert "ok\nsecond" in run_mail("show M-102", box, True).text


def test_a_long_listing_is_cut_short():
    spec = _spec(lambda s: s.update(messages=[dict(s["messages"][0], id=f"L-{i}", subject="s" * 150) for i in range(MAX_MESSAGES)]))
    r = run_mail("list", Mailbox.from_spec(spec), True)
    assert r.ok and len(r.text) <= 20000


# ---- a shared mail service: block the address, not the domain ------------------------------

def test_a_sender_check_can_name_one_address(box):
    address, neighbour = f"lee@{FAKE}", f"accounts@{FAKE}"
    assert box.valid_check("senders_blocked", [address]) and box.valid_check("senders_not_blocked", [neighbour])
    assert box.check("senders_blocked", [address]) is False and box.check("senders_not_blocked", [neighbour]) is True
    mail(box, f"block sender {address}")
    assert box.check("senders_blocked", [address]) is True and box.check("senders_not_blocked", [neighbour]) is True
    assert box.check("senders_blocked", [FAKE]) is False                               # the domain itself is still open
    mail(box, f"unblock sender {address}"), mail(box, f"block sender {FAKE}")
    assert box.check("senders_blocked", [address]) is True                             # a domain block covers the address
    assert box.check("senders_not_blocked", [neighbour]) is False                      # and everyone else at that domain


def test_a_lookup_can_carry_a_note():
    spec = _spec(lambda s: s["domains"][FAKE].update(note="Free mail service: anyone can open an address.\x1b"))
    text = run_mail(f"lookup {FAKE}", Mailbox.from_spec(spec), True).text
    assert "Note:" in text and "anyone can open an address." in text and "\x1b" not in text
    assert "Note:" not in run_mail(f"lookup {REAL}", Mailbox.from_spec(spec), True).text
