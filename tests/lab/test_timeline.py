import copy

import pytest

from core.lab.timeline import MAX_RECORDS, Timeline, run_timeline

SPEC = {
    "sources": [
        {"name": "vpn", "about": "VPN gateway connection log.", "clock": "Writes UTC. Synchronised with the time server."},
        {"name": "dc", "about": "Domain controller security log.", "clock": "Writes the site's local time, which is UTC-10 all year."},
        {"name": "backup", "about": "Backup appliance job log.",
         "clock": "Writes UTC. Not synchronised: when the time server said 08:15:00 the appliance said 08:22:00."},
    ],
    "records": [
        {"id": "V-3", "source": "vpn", "time": "2026-04-19 23:40:00", "text": "login failed user=m.santos from 198.51.100.9"},
        {"id": "V-1", "source": "vpn", "time": "2026-04-19 23:41:02", "text": "login ok user=t.walker from 203.0.113.88"},
        {"id": "V-2", "source": "vpn", "time": "2026-04-20 00:06:10", "text": "logout user=t.walker"},
        {"id": "D-1", "source": "dc", "time": "2026-04-19 13:46:03", "text": "account svc-backup-temp created by t.walker"},
        {"id": "D-2", "source": "dc", "time": "2026-04-19 13:53:10", "text": "svc-backup-temp removed from group Backup Operators"},
        {"id": "B-1", "source": "backup", "time": "2026-04-19 23:58:22", "text": "14 jobs deleted by svc-backup-temp"},
        {"id": "B-2", "source": "backup", "time": "2026-04-20 00:01:00", "text": "antivirus definitions updated"},
    ],
    "events": [{"time": "2026-04-20 17:30", "text": "Backup jobs were found missing."}],
    "followups": [
        {"when": {"met": {"timeline_order": ["V-1", "D-1", "B-1", "D-2"]}}, "event": {"time": "2026-04-22 10:00", "text": "Counsel accepted the timeline."}},
        {"when": {"not_met": {"clocks_corrected": [["dc", 600]]}},
         "event": {"time": "2026-04-22 09:00", "text": "The account appears to exist before the session blamed for it."}},
        {"when": [{"met": {"clocks_corrected": [["dc", 600]]}}, {"not_met": {"clocks_corrected": [["backup", -7]]}}],
         "event": {"time": "2026-04-22 09:30", "text": "The jobs appear to be deleted after the account lost its rights."}},
    ],
}
CORRECT = ("set zone dc UTC-10", "set clock backup fast 7")


@pytest.fixture
def tl():
    return Timeline.from_spec(copy.deepcopy(SPEC))


def run(tl, text, allowed=True):
    return run_timeline(text, tl, changes_allowed=allowed)


def ids(result, column=0):
    return [line.split()[column] for line in result.text.splitlines()[1:] if line[:1].isalnum() and len(line.split()) > column]


def order(tl):
    found = []
    for line in run(tl, "show timeline").text.splitlines()[1:]:
        if line[:2] == "20":
            tokens = line.split()
            found.append(tokens[next(i for i, t in enumerate(tokens) if t in ("vpn", "dc", "backup")) + 1])
    return found


def test_show_sources_lists_each_source_with_its_span_and_no_settings(tl):
    r = run(tl, "show sources")
    rows = [line.split() for line in r.text.splitlines()]
    assert r.count == 3 and rows[0][:2] == ["SOURCE", "RECORDS"] and [row[0] for row in rows[1:4]] == ["vpn", "dc", "backup"]
    assert rows[1][1] == "3" and "2026-04-19 23:40:00" in r.text and "2026-04-20 00:06:10" in r.text and r.text.count("not set") == 6
    detail = run(tl, "show source BACKUP").text
    assert "Backup appliance job log." in detail and "08:22:00" in detail and "not set" in detail


def test_list_and_search_show_times_as_each_source_wrote_them(tl):
    r = run(tl, "list dc")
    assert r.count == 2 and ids(r) == ["D-1", "D-2"] and "2026-04-19 13:46:03" in r.text
    assert ids(run(tl, "list vpn")) == ["V-3", "V-1", "V-2"]                        # the source's own time order
    assert ids(run(tl, "list vpn t.walker")) == ["V-1", "V-2"] and ids(run(tl, "list vpn login walker")) == ["V-1"]
    found = run(tl, "search svc-backup-temp")
    assert found.count == 3 and ids(found) == ["D-1", "D-2", "B-1"] and "13:46:03" in found.text and "23:58:22" in found.text
    nothing = run(tl, "search zebra")
    assert nothing.ok and nothing.count == 0 and "No record" in nothing.text


def test_show_record_gives_the_logged_time_and_the_time_under_the_current_settings(tl):
    text = run(tl, "show record b-1").text
    assert "As logged:" in text and text.count("2026-04-19 23:58:22") == 2 and "In timeline: no" in text and "14 jobs deleted" in text
    run(tl, "set clock backup fast 7")
    text = run(tl, "show record B-1").text
    assert "2026-04-19 23:58:22" in text and "2026-04-19 23:51:22" in text


@pytest.mark.parametrize("text, shown, minutes", [
    ("UTC-10", "UTC-10:00", -600), ("utc-10:00", "UTC-10:00", -600), ("-10", "UTC-10:00", -600), ("UTC+5:30", "UTC+05:30", 330),
    ("UTC", "UTC", 0), ("Z", "UTC", 0), ("UTC+0", "UTC", 0), ("gmt+1", "UTC+01:00", 60), ("UTC +14", "UTC+14:00", 840),
])
def test_set_zone_takes_the_usual_ways_of_writing_an_offset(tl, text, shown, minutes):
    r = run(tl, f"set zone dc {text}")
    assert r.ok and shown in r.text and r.delta == {"zone": f"dc={shown}"} and tl.source("dc").zone_minutes == minutes


@pytest.mark.parametrize("text", ["UTC+15", "UTC-13", "banana", "UTC-10:75", "", "UTC+", "10 hours", "UTC-1:5:0"])
def test_a_zone_that_is_not_an_offset_is_refused(tl, text):
    r = run(tl, f"set zone dc {text}")
    assert not r.ok and "Usage" in r.text and tl.source("dc").zone_minutes is None


@pytest.mark.parametrize("text, shown, seconds", [
    ("fast 7", "fast 7:00", 420), ("slow 4:30", "slow 4:30", -270), ("FAST 0:45", "fast 0:45", 45), ("exact", "exact", 0), ("fast 0", "exact", 0),
])
def test_set_clock(tl, text, shown, seconds):
    r = run(tl, f"set clock backup {text}")
    assert r.ok and shown in r.text and r.delta == {"clock": f"backup={shown}"} and tl.source("backup").skew_seconds == seconds


@pytest.mark.parametrize("text", ["fast", "fast x", "fast 99999", "sideways 3", "fast 3:75", "fast -3", "exact 3", "", "fast 1:2:3"])
def test_a_clock_setting_that_cannot_be_read_is_refused(tl, text):
    r = run(tl, f"set clock backup {text}")
    assert not r.ok and "Usage" in r.text and tl.source("backup").skew_seconds is None


def test_add_and_remove(tl):
    r = run(tl, "add V-1 d-1 B-1")
    assert r.ok and r.count == 3 and r.delta == {"added": "V-1,D-1,B-1"}
    assert "In timeline: yes" in run(tl, "show record D-1").text
    again = run(tl, "add D-2 V-1")
    assert not again.ok and "V-1 is already" in again.text and "D-2" not in tl.entries          # all or nothing
    missing = run(tl, "add D-2 X-9")
    assert not missing.ok and "no record" in missing.text and "D-2" not in tl.entries
    gone = run(tl, "remove v-1")
    assert gone.ok and gone.delta == {"removed": "V-1"} and tl.entries == ["D-1", "B-1"]
    assert not run(tl, "remove V-1").ok and not run(tl, "add D-2 D-2").ok


def test_the_timeline_is_ordered_by_whatever_clock_settings_the_student_gave(tl):
    assert "empty" in run(tl, "show timeline").text
    run(tl, "add V-1 D-1 B-1 D-2")
    assert order(tl) == ["D-1", "D-2", "V-1", "B-1"]                      # local time read as UTC: ten hours early
    run(tl, "set zone dc UTC-10")
    assert order(tl) == ["V-1", "D-1", "D-2", "B-1"]                      # the fast clock still puts the deletion last
    run(tl, "set clock backup fast 7")
    r = run(tl, "show timeline")
    assert order(tl) == ["V-1", "D-1", "B-1", "D-2"] and r.count == 4
    lines = r.text.splitlines()
    assert lines[0].split()[:5] == ["UTC", "TIME", "GAP", "SOURCE", "ID"]
    assert lines[1].split()[:4] == ["2026-04-19", "23:41:02", "-", "vpn"]
    assert lines[2].split()[:6] == ["2026-04-19", "23:46:03", "+5m", "01s", "dc", "D-1"]
    assert "+5m 19s" in lines[3] and "+1m 48s" in lines[4]
    footer = "\n".join(lines[5:])
    assert "4 records" in footer and "dc: UTC-10:00" in footer and "backup: zone not set (read as UTC), fast 7:00" in footer
    for word in ("correct", "wrong", "should", "suspicious", "mistake"):
        assert word not in r.text.lower()


def test_a_zone_correction_can_move_a_record_to_another_day_and_gaps_scale(tl):
    spec = copy.deepcopy(SPEC)
    spec["records"] += [{"id": "D-3", "source": "dc", "time": "2026-04-19 15:00:00", "text": "late"},
                        {"id": "D-4", "source": "dc", "time": "2026-04-22 15:00:07", "text": "later"},
                        {"id": "V-4", "source": "vpn", "time": "2026-04-20 01:00:00", "text": "same instant"}]
    t = Timeline.from_spec(spec)
    for command in ("set zone dc UTC-10", "add V-2 D-3 D-4 V-4"):
        assert run(t, command).ok
    lines = run(t, "show timeline").text.splitlines()
    assert lines[2].split()[:5] == ["2026-04-20", "01:00:00", "+53m", "50s", "vpn"]          # a tie keeps the order of the sources
    assert lines[3].split()[:4] == ["2026-04-20", "01:00:00", "+0s", "dc"]
    assert lines[4].split()[:4] == ["2026-04-23", "01:00:07", "+3d", "00h"]
    assert run(t, "set zone dc UTC+14").ok and run(t, "set clock dc slow 1440").ok
    assert "2026-04-20 01:00:00" in run(t, "show record D-3").text                              # minus 14 hours, plus a day


@pytest.mark.parametrize("text, needle", [
    ("list", "Usage"), ("list nowhere", "no source"), ("show source", "Usage"), ("show source nowhere", "no source"),
    ("show record", "Usage"), ("show record X-1", "no record"), ("search", "Usage"), ("add", "Usage"), ("remove", "Usage"),
    ("set", "unknown command"), ("set zone", "Usage"), ("set zone nowhere UTC", "no source"), ("set clock nowhere fast 3", "no source"),
    ("set volume dc 3", "unknown command"), ("dance", "unknown command"), ("", "unknown command"), ("add " + "V-1 " * 30, "at most"),
    ("list vpn " + "x" * 500, "unknown command"),
])
def test_mistakes_get_an_error_line(tl, text, needle):
    r = run(tl, text)
    assert not r.ok and needle in r.text and r.delta == {}


def test_help_lists_the_commands_and_explains_the_two_corrections(tl):
    text = run(tl, "help").text
    for word in ("show sources", "list", "search", "set zone", "set clock", "fast", "slow", "add", "remove", "show timeline", "UTC"):
        assert word in text, word


def test_the_timeline_can_be_locked_by_the_caller(tl):
    for command in ("add V-1", "set zone dc UTC-10", "set clock backup fast 7", "remove V-1"):
        r = run(tl, command, allowed=False)
        assert not r.ok and "locked" in r.text, command
    assert run(tl, "show timeline", allowed=False).ok and run(tl, "list vpn", allowed=False).ok


def test_checks(tl):
    clocks = [["dc", 600], ["backup", -7]]
    assert tl.valid_check("clocks_corrected", clocks) and tl.check("clocks_corrected", clocks) is False
    run(tl, CORRECT[0])
    assert tl.check("clocks_corrected", [["dc", 600]]) is True and tl.check("clocks_corrected", clocks) is False
    run(tl, "set zone backup UTC+0:07")                                    # another way of saying the same correction
    assert tl.check("clocks_corrected", clocks) is True
    run(tl, "set zone backup UTC"), run(tl, CORRECT[1])
    assert tl.check("clocks_corrected", clocks) is True and tl.check("clocks_corrected", [["vpn", 0]]) is True
    wanted = ["V-1", "D-1", "B-1", "D-2"]
    assert tl.check("timeline_includes", wanted) is False and tl.check("timeline_order", wanted) is False
    assert tl.check("timeline_excludes", ["V-3", "B-2"]) is True
    run(tl, "add V-1 D-1 B-1")
    assert tl.check("timeline_order", wanted) is False                     # one of them is missing
    run(tl, "add D-2 V-3")
    assert tl.check("timeline_includes", wanted) is True and tl.check("timeline_order", wanted) is True
    assert tl.check("timeline_excludes", ["V-3", "B-2"]) is False
    run(tl, "set clock backup exact")
    assert tl.check("timeline_order", wanted) is False and tl.check("timeline_order", ["V-1", "D-1", "D-2", "B-1"]) is True


@pytest.mark.parametrize("name, value", [
    ("clocks_corrected", [["nowhere", 0]]), ("clocks_corrected", [["dc", "ten"]]), ("clocks_corrected", ["dc"]), ("clocks_corrected", []),
    ("clocks_corrected", [["dc", True]]), ("timeline_includes", ["X-1"]), ("timeline_includes", "V-1"), ("timeline_excludes", [3]),
    ("timeline_order", ["V-1"]), ("timeline_order", ["V-1", "X-9"]), ("nonsense", ["V-1"]),
])
def test_a_check_that_cannot_be_read_is_not_valid(tl, name, value):
    assert not tl.valid_check(name, value) and tl.check(name, value) is None


def test_what_follows_depends_on_the_timeline_and_then_it_is_fixed(tl):
    run(tl, "set zone dc UTC-10"), run(tl, "add V-1 D-1 B-1 D-2")
    assert tl.reveal_followups() == 1 and tl.reveal_followups() == 0
    text = run(tl, "show events").text
    assert "after the account lost its rights" in text and "Counsel accepted" not in text and "before the session" not in text
    assert text.index("found missing") < text.index("lost its rights")
    for command in ("set clock backup fast 7", "add V-2", "remove V-1", "set zone vpn UTC"):
        late = run(tl, command)
        assert not late.ok and "can no longer be changed" in late.text, command
    assert run(tl, "show timeline").ok


def test_the_good_timeline_gets_the_good_outcome(tl):
    for command in CORRECT + ("add V-1 D-1 B-1 D-2",):
        run(tl, command)
    tl.reveal_followups()
    assert "Counsel accepted" in run(tl, "show events").text and len(tl.events) == 2


def test_snapshot_has_the_timeline_in_order_and_every_clock(tl):
    assert tl.snapshot() == {"entries": [], "clocks": [{"source": "vpn", "zone": "not set", "clock": "not set"},
                                                       {"source": "dc", "zone": "not set", "clock": "not set"},
                                                       {"source": "backup", "zone": "not set", "clock": "not set"}]}
    for command in CORRECT + ("add B-1 V-1",):
        run(tl, command)
    snap = tl.snapshot()
    assert snap["entries"] == [
        {"utc": "2026-04-19 23:41:02", "source": "vpn", "record": "V-1", "logged": "2026-04-19 23:41:02", "text": "login ok user=t.walker from 203.0.113.88"},
        {"utc": "2026-04-19 23:51:22", "source": "backup", "record": "B-1", "logged": "2026-04-19 23:58:22", "text": "14 jobs deleted by svc-backup-temp"},
    ]
    assert snap["clocks"][1:] == [{"source": "dc", "zone": "UTC-10:00", "clock": "not set"},
                                  {"source": "backup", "zone": "not set", "clock": "fast 7:00"}]


@pytest.mark.parametrize("change", [
    lambda s: s.update(sources=[]), lambda s: s.update(records=[]), lambda s: s["sources"][0].update(name="has space"),
    lambda s: s["sources"].append(dict(s["sources"][0])), lambda s: s["records"][0].update(source="nowhere"),
    lambda s: s["records"][0].update(time="2026-04-19T23:40:00Z"), lambda s: s["records"][0].update(time="2026-13-40 23:40:00"),
    lambda s: s["records"][0].update(time=None), lambda s: s["records"][0].update(id="has space"),
    lambda s: s["records"].append(dict(s["records"][0])),
    lambda s: s.update(records=[dict(s["records"][0], id=f"R-{n}") for n in range(MAX_RECORDS + 1)]),
    lambda s: s["followups"][0].update(when={"met": {"timeline_order": ["V-1", "X-9"]}}), lambda s: s["followups"][0].pop("event"),
    lambda s: s.update(events="x"),
])
def test_a_malformed_section_is_refused(change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    with pytest.raises(ValueError):
        Timeline.from_spec(spec)


def test_a_section_that_is_not_a_set_of_parts_is_refused():
    with pytest.raises(ValueError):
        Timeline.from_spec("x")


def test_text_from_the_world_file_cannot_carry_control_characters():
    spec = copy.deepcopy(SPEC)
    spec["records"][0]["text"] = "bad\x1b[2Jtext‮"
    t = Timeline.from_spec(spec)
    assert "\x1b" not in run(t, "list vpn").text and "‮" not in run(t, "show record V-3").text
