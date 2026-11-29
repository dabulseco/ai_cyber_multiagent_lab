import copy

import pytest

from core.lab.vuln import MAX_FINDINGS, VulnReport, run_vuln

SPEC = {
    "scan_time": "2026-10-05T06:00:00Z",
    "assets": [
        {"name": "web01", "ip": "198.51.100.10", "role": "Public website", "exposure": "internet", "criticality": "high",
         "packages": [{"name": "fastjson-lite", "version": "2.1.0"}, {"name": "openssl", "version": "3.0.8"}]},
        {"name": "lab-scope", "ip": "10.9.9.9", "role": "Lab oscilloscope", "exposure": "isolated", "criticality": "low",
         "notes": "On its own switch with no route to any other network.", "packages": []},
        {"name": "build01", "ip": "10.9.1.4", "role": "Build server", "exposure": "internal", "criticality": "high",
         "packages": [{"name": "fastjson-lite", "version": "2.0.9"}]},
    ],
    "findings": [
        {"id": "VS-101", "asset": "lab-scope", "title": "Unauthenticated firmware upload", "cvss": 9.8,
         "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "exploited": False, "first_seen": "2026-09-01",
         "evidence": "Firmware 1.2 answers on port 80.", "fix": "Install firmware 1.4."},
        {"id": "VS-102", "asset": "web01", "title": "Remote code execution in fastjson-lite 2.1.0", "cvss": 8.1,
         "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "exploited": True, "exploit_note": "Used in attacks since 2 October.",
         "first_seen": "2026-10-05", "evidence": "Package fastjson-lite 2.1.0 is installed.", "fix": "Upgrade to 2.1.1."},
        {"id": "VS-103", "asset": "build01", "title": "Remote code execution in fastjson-lite 2.1.0", "cvss": 8.1,
         "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "exploited": True, "first_seen": "2026-10-05",
         "evidence": "Matched on the package name only. Installed version is 2.0.9, which is not affected.", "fix": "None needed."},
        {"id": "VS-104", "asset": "web01", "title": "TLS certificate expires in 20 days", "cvss": 3.7,
         "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "exploited": False, "first_seen": "2026-10-05", "evidence": "x", "fix": "Renew."},
    ],
    "events": [{"time": "2026-10-05T06:00:00Z", "text": "Weekly scan finished."}],
    "followups": [
        {"when": {"priority_not_in": ["VS-102", ["p1"]]}, "event": {"time": "2026-10-06T03:10:00Z", "text": "web01 was defaced."}},
        {"when": [{"priority_in": ["VS-102", ["p1"]]}, {"priority_in": ["VS-103", ["fp"]]}],
         "event": {"time": "2026-10-05T18:00:00Z", "text": "web01 upgraded; build01 left alone."}},
        {"when": {"priority_in": ["VS-101", ["p1"]]}, "event": {"time": "2026-10-05T17:00:00Z", "text": "A day went on the oscilloscope."}},
    ],
}


@pytest.fixture
def rep():
    return VulnReport.from_spec(copy.deepcopy(SPEC))


def vuln(rep, text, allowed=True):
    return run_vuln(text, rep, changes_allowed=allowed)


def ids(result):
    return [line.split()[0] for line in result.text.splitlines()[1:] if line.startswith("VS-")]


def test_show_assets_gives_exposure_criticality_and_finding_counts(rep):
    r = vuln(rep, "show assets")
    rows = [line.split() for line in r.text.splitlines()]
    assert r.count == 3 and rows[0][:5] == ["ASSET", "ADDRESS", "EXPOSURE", "CRITICALITY", "FINDINGS"]
    assert rows[1][:5] == ["web01", "198.51.100.10", "internet", "high", "2"] and rows[2][2] == "isolated"
    detail = vuln(rep, "show asset LAB-SCOPE").text
    assert "no route to any other network" in detail and "VS-101" in detail
    assert "fastjson-lite 2.1.0" in vuln(rep, "show asset web01").text


def test_show_findings_is_ordered_by_score_and_gives_no_advice(rep):
    r = vuln(rep, "show findings")
    assert r.count == 4 and ids(r) == ["VS-101", "VS-102", "VS-103", "VS-104"]
    assert r.text.splitlines()[0].split()[:6] == ["ID", "CVSS", "SEVERITY", "EXPLOITED", "ASSET", "TRIAGE"]
    assert r.text.splitlines()[1].split()[:6] == ["VS-101", "9.8", "critical", "no", "lab-scope", "-"]
    assert r.text.splitlines()[2].split()[3] == "yes" and r.text.splitlines()[4].split()[2] == "low"
    assert ids(vuln(rep, "show findings web01")) == ["VS-102", "VS-104"]
    for word in ("recommend", "fix first", "false positive", "priority 1", "ignore"):
        assert word not in r.text.lower()


def test_show_finding_spells_out_the_vector_and_the_evidence(rep):
    text = vuln(rep, "show finding vs-102").text
    for needle in ("CVSS 8.1", "high", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "Attack vector", "Network", "Attack complexity", "High",
                   "Used in attacks since 2 October", "fastjson-lite 2.1.0 is installed", "Upgrade to 2.1.1", "internet", "Public website"):
        assert needle in text, needle
    assert "No exploitation has been reported" in vuln(rep, "show finding VS-101").text
    assert "isolated" in vuln(rep, "show finding VS-101").text and "2.0.9" in vuln(rep, "show finding VS-103").text


def test_find_package_shows_where_it_is_installed_and_at_which_version(rep):
    r = vuln(rep, "find package FastJSON")
    rows = [line.split() for line in r.text.splitlines()[1:]]
    assert r.count == 2 and ["web01", "fastjson-lite", "2.1.0"] in rows and ["build01", "fastjson-lite", "2.0.9"] in rows
    none = vuln(rep, "find package leftpad")
    assert none.ok and none.count == 0 and "No asset" in none.text


def test_triage_is_locked_until_defend_then_recorded(rep):
    assert "Defend phase" in vuln(rep, "triage VS-102 p1", allowed=False).text
    r = vuln(rep, "triage vs-102 P1")
    assert r.ok and r.delta == {"triage": "VS-102=p1"}
    vuln(rep, "triage VS-103 fp"), vuln(rep, "triage VS-101 p3")
    listing = vuln(rep, "show triage")
    assert ids(listing) == ["VS-102", "VS-101", "VS-103", "VS-104"]                  # p1 first, then dismissed, unset last
    assert vuln(rep, "show findings").text.splitlines()[2].split()[5] == "p1"
    assert vuln(rep, "triage VS-101 clear").delta == {"triage": "VS-101=none"}
    assert rep.snapshot() == [
        {"finding": "VS-102", "asset": "web01", "cvss": "8.1", "exploited": True, "priority": "p1"},
        {"finding": "VS-103", "asset": "build01", "cvss": "8.1", "exploited": True, "priority": "fp"},
    ]


@pytest.mark.parametrize("command, needle", [
    ("", "unknown command"), ("show", "unknown command"), ("show asset", "Usage: show asset <name>"),
    ("show asset nosuch", "no asset named 'nosuch'"), ("show findings nosuch", "no asset named 'nosuch'"),
    ("show finding VS-999", "no finding with id VS-999"), ("show finding", "Usage: show finding <id>"),
    ("find package", "Usage: find package <name>"), ("triage VS-101", "Usage: triage <id> <p1|p2|p3|p4|fp|clear>"),
    ("triage VS-101 urgent", "Usage: triage <id> <p1|p2|p3|p4|fp|clear>"), ("triage VS-999 p1", "no finding with id VS-999"),
    ("patch web01", "unknown command"), ("show findings " + "x" * 500, "unknown command"),
])
def test_mistakes_come_back_as_error_lines(rep, command, needle):
    r = vuln(rep, command)
    assert not r.ok and needle in r.text and r.count == 0


def test_help_explains_the_levels(rep):
    r = vuln(rep, "help")
    assert r.ok and all(w in r.text for w in ("show findings", "find package", "triage <id>", "p1", "fp", "show events"))


def test_checks(rep):
    assert rep.check("findings_first", ["VS-102"]) is False and rep.check("findings_not_first", ["VS-101"]) is True
    assert rep.check("findings_dismissed", ["VS-103"]) is False and rep.check("findings_not_dismissed", ["VS-102"]) is True
    for command in ("triage VS-102 p1", "triage VS-101 p1", "triage VS-103 fp"):
        vuln(rep, command)
    assert rep.check("findings_first", ["VS-102"]) is True and rep.check("findings_not_first", ["VS-101"]) is False
    assert rep.check("findings_dismissed", ["VS-103"]) is True
    vuln(rep, "triage VS-102 fp")
    assert rep.check("findings_not_dismissed", ["VS-102"]) is False
    assert rep.check("nonsense", ["VS-101"]) is None and not rep.valid_check("findings_first", ["VS-999"])
    assert not rep.valid_check("findings_first", []) and not rep.valid_check("findings_first", "VS-101")


def test_events_follow_from_the_triage(rep):
    assert vuln(rep, "show events").count == 1
    assert rep.reveal_followups() == 1 and rep.reveal_followups() == 0             # nothing triaged: the website pays for it
    text = vuln(rep, "show events").text
    assert "defaced" in text and text.index("Weekly scan") < text.index("defaced")

    good = VulnReport.from_spec(copy.deepcopy(SPEC))
    vuln(good, "triage VS-102 p1"), vuln(good, "triage VS-103 fp")
    assert good.reveal_followups() == 1 and "left alone" in vuln(good, "show events").text

    busy = VulnReport.from_spec(copy.deepcopy(SPEC))
    vuln(busy, "triage VS-102 p1"), vuln(busy, "triage VS-101 p1")
    busy.reveal_followups()
    assert "oscilloscope" in vuln(busy, "show events").text and "left alone" not in vuln(busy, "show events").text


def _spec(change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    return spec


@pytest.mark.parametrize("change, needle", [
    (lambda s: s.update(assets=[]), "at least one asset"),
    (lambda s: s["assets"][0].update(name="bad name"), "name"),
    (lambda s: s["assets"][1].update(name="WEB01"), "more than once"),
    (lambda s: s["assets"][0].update(exposure="cloudy"), "exposure"),
    (lambda s: s["assets"][0].update(criticality="vital"), "criticality"),
    (lambda s: s["assets"][0].update(packages="x"), "packages"),
    (lambda s: s.update(findings=[]), "at least one finding"),
    (lambda s: s.update(findings=[dict(s["findings"][0], id=f"VS-{i}") for i in range(MAX_FINDINGS + 1)]), "too many findings"),
    (lambda s: s["findings"][1].update(id="VS-101"), "more than once"),
    (lambda s: s["findings"][0].update(asset="nosuch"), "asset"),
    (lambda s: s["findings"][0].update(cvss=11), "cvss"),
    (lambda s: s["findings"][0].update(cvss="9.8"), "cvss"),
    (lambda s: s["findings"][0].update(cvss=True), "cvss"),
    (lambda s: s["findings"][0].update(vector="AV:X/AC:L"), "vector"),
    (lambda s: s["followups"][0].update(when={"priority_in": ["VS-999", ["p1"]]}), "follow-up"),
    (lambda s: s["followups"][0].update(when={"priority_in": ["VS-101", ["urgent"]]}), "follow-up"),
    (lambda s: s["followups"][0].update(when=[]), "follow-up"),
    (lambda s: s.update(events="x"), "events"),
])
def test_a_malformed_section_is_refused_with_a_reason(change, needle):
    with pytest.raises(ValueError, match=needle):
        VulnReport.from_spec(_spec(change))
    with pytest.raises(ValueError):
        VulnReport.from_spec(7)


def test_control_characters_in_packaged_text_never_reach_the_screen():
    spec = _spec(lambda s: s["findings"][0].update(title="Bad\x1b[2J\nVS-999 fake", evidence="e‮\x07"))
    rep = VulnReport.from_spec(spec)
    for command in ("show findings", "show finding VS-101", "show triage"):
        text = run_vuln(command, rep, True).text
        assert "\x1b" not in text and "‮" not in text and "\x07" not in text and "\nVS-999" not in text
