import copy

import pytest

from core.lab.edr import MAX_HOSTS, MAX_PROCESSES, Endpoints, run_edr

BAD = "C:\\ProgramData\\upd.exe"
HELPER = "C:\\ProgramData\\helper.exe"

SPEC = {
    "now": "2026-05-02T09:00:00Z",
    "hosts": [
        {"name": "pc-1", "ip": "10.2.0.11", "os": "Windows 11", "role": "Front desk PC", "user": "amy", "processes": [
            {"pid": 4, "ppid": 0, "name": "System", "user": "SYSTEM", "started": "2026-05-01T07:00:00Z",
             "signer": "Microsoft Windows", "protected": True},
            {"pid": 700, "ppid": 4, "name": "svchost.exe", "user": "SYSTEM", "started": "2026-05-01T07:00:09Z",
             "path": "C:\\Windows\\System32\\svchost.exe", "signer": "Microsoft Windows", "cmdline": "svchost.exe -k netsvcs"},
            {"pid": 2208, "ppid": 700, "name": "helper.exe", "user": "SYSTEM", "started": "2026-05-02T02:10:00Z",
             "path": HELPER, "signer": "", "cmdline": "helper.exe --service", "sha256": "aa11"},
            {"pid": 3344, "ppid": 2208, "name": "upd.exe", "user": "SYSTEM", "started": "2026-05-02T02:10:05Z",
             "path": BAD, "signer": "", "cmdline": "upd.exe -q", "sha256": "bb22", "restarted_by": 2208,
             "connections": [{"dst": "203.0.113.9", "port": 443, "sent": "4.1 GB", "received": "2 MB"}],
             "files": "Renamed 1,204 files to *.locked under D:\\Shares"},
            {"pid": 5000, "ppid": 700, "name": "old.exe", "user": "amy", "started": "2026-05-02T01:00:00Z",
             "path": "C:\\Temp\\old.exe", "signer": "", "running": False, "ended": "2026-05-02T01:04:00Z"},
        ]},
        {"name": "srv-1", "ip": "10.2.0.5", "os": "Windows Server 2022", "role": "Catalogue server", "user": "", "processes": [
            {"pid": 4, "ppid": 0, "name": "System", "user": "SYSTEM", "started": "2026-04-20T07:00:00Z",
             "signer": "Microsoft Windows", "protected": True},
        ]},
    ],
    "alerts": [
        {"id": "A-100", "time": "2026-05-02T02:11:00Z", "host": "pc-1", "severity": "critical", "title": "Mass file rename",
         "pid": 3344, "detail": "1,204 files renamed in 40 seconds."},
        {"id": "A-090", "time": "2026-05-01T12:00:00Z", "host": "srv-1", "severity": "low", "title": "Scheduled script ran",
         "detail": "Nightly index job."},
    ],
    "followups": [
        {"when": {"host_online": "pc-1"}, "alert": {"id": "A-200", "time": "2026-05-02T09:20:00Z", "host": "srv-1",
                                                     "severity": "critical", "title": "upd.exe started", "detail": "Copied from pc-1."}},
        {"when": {"host_isolated": "srv-1"}, "alert": {"id": "A-201", "time": "2026-05-02T09:21:00Z", "host": "srv-1",
                                                       "severity": "high", "title": "Catalogue unreachable", "detail": "9 kiosks offline."}},
        {"when": {"process_running": ["pc-1", BAD]}, "alert": {"id": "A-202", "time": "2026-05-02T09:22:00Z", "host": "pc-1",
                                                               "severity": "critical", "title": "More files renamed", "detail": "x"}},
    ],
}


@pytest.fixture
def ep():
    return Endpoints.from_spec(copy.deepcopy(SPEC))


def edr(ep, text, allowed=True):
    return run_edr(text, ep, changes_allowed=allowed)


# ---- reading -----------------------------------------------------------------------------

def test_show_hosts_lists_every_machine_with_its_state_and_alert_count(ep):
    r = edr(ep, "show hosts")
    rows = [line.split() for line in r.text.splitlines()]
    assert r.ok and r.count == 2 and rows[0][:4] == ["HOST", "ADDRESS", "STATE", "ALERTS"]
    assert rows[1][:4] == ["pc-1", "10.2.0.11", "online", "1"] and "Front desk PC" in r.text
    assert edr(ep, "SHOW HOSTS", allowed=False).ok                       # reading works in every phase


def test_show_alerts_is_newest_first_and_can_be_narrowed_to_a_machine(ep):
    r = edr(ep, "show alerts")
    assert r.count == 2 and r.text.index("A-100") < r.text.index("A-090") and "critical" in r.text
    one = edr(ep, "show alerts srv-1")
    assert one.count == 1 and "A-090" in one.text and "A-100" not in one.text
    assert "1,204" in edr(ep, "show alert a-100").text and "process 3344" in edr(ep, "show alert A-100").text


def test_show_processes_lists_running_ones_and_all_adds_the_exited(ep):
    r = edr(ep, "show processes pc-1")
    assert r.count == 4 and "old.exe" not in r.text and "upd.exe" in r.text
    assert r.text.splitlines()[0].split() == ["PID", "PPID", "USER", "STARTED", "STATE", "NAME"]
    every = edr(ep, "show processes pc-1 all")
    assert every.count == 5 and "exited" in every.text and "old.exe" in every.text


def test_show_process_gives_the_file_signer_parents_network_and_files(ep):
    text = edr(ep, "show process pc-1 3344").text
    for needle in (BAD, "(not signed)", "bb22", "upd.exe -q", "203.0.113.9:443", "4.1 GB", "*.locked",
                   "helper.exe (2208)", "svchost.exe (700)", "System (4)"):
        assert needle in text, needle
    assert "Microsoft Windows" in edr(ep, "show process pc-1 700").text
    for word in ("malicious", "ransom", "suspicious"):
        assert word not in text.lower()                                    # the console gives no verdict


def test_show_connections_lists_them_by_process(ep):
    r = edr(ep, "show connections pc-1")
    assert r.count == 1 and "upd.exe" in r.text and "203.0.113.9" in r.text and "4.1 GB" in r.text
    assert "No network connections" in edr(ep, "show connections srv-1").text


# ---- changing ----------------------------------------------------------------------------

def test_changes_are_refused_until_the_defend_phase(ep):
    for command in ("isolate host pc-1", "release host pc-1", "kill process pc-1 3344"):
        r = edr(ep, command, allowed=False)
        assert not r.ok and "Defend phase" in r.text
    assert not ep.host("pc-1").isolated


def test_isolating_a_machine_cuts_its_connections_but_not_the_agent(ep):
    r = edr(ep, "isolate host pc-1")
    assert r.ok and r.delta == {"isolated_host": "pc-1"} and ep.host("pc-1").isolated
    assert "isolated" in edr(ep, "show hosts").text.splitlines()[1]
    assert "blocked by isolation" in edr(ep, "show connections pc-1").text
    assert edr(ep, "show processes pc-1").count == 4                     # the agent still reports
    assert not edr(ep, "isolate host pc-1").ok
    assert edr(ep, "release host pc-1").delta == {"released_host": "pc-1"} and not ep.host("pc-1").isolated
    assert not edr(ep, "release host pc-1").ok


def test_a_killed_process_comes_back_while_its_launcher_is_running(ep):
    r = edr(ep, "kill process pc-1 3344")
    assert r.ok and "3344" in r.text and r.delta == {"killed_process": "pc-1:3344 upd.exe"}
    listing = edr(ep, "show processes pc-1").text
    assert "upd.exe" in listing and " 3344 " not in f" {listing} ".replace("\n", " ")
    new = next(p for p in ep.host("pc-1").processes if p.name == "upd.exe" and p.running)
    assert new.pid > 5000 and new.ppid == 2208 and new.started == "2026-05-02T09:00:00Z"
    assert ep.check("processes_stopped", [["pc-1", BAD]]) is False


def test_killing_the_launcher_first_stops_it_for_good(ep):
    assert edr(ep, "kill process pc-1 2208").ok and edr(ep, "kill process pc-1 3344").ok
    assert ep.check("processes_stopped", [["pc-1", BAD.upper()], ["pc-1", HELPER]]) is True
    assert "exited" in edr(ep, "show processes pc-1 all").text
    assert not edr(ep, "kill process pc-1 3344").ok                      # already gone


def test_protected_and_unknown_processes(ep):
    assert "protected" in edr(ep, "kill process pc-1 4").text and not edr(ep, "kill process pc-1 4").ok
    assert "no process 9999" in edr(ep, "kill process pc-1 9999").text
    assert "not running" in edr(ep, "kill process pc-1 5000").text


@pytest.mark.parametrize("command, needle", [
    ("", "unknown command"),
    ("show", "unknown command"),
    ("show host", "unknown command"),
    ("show alerts nosuch", "no machine named 'nosuch'"),
    ("show alert A-999", "no alert with id A-999"),
    ("show alert", "Usage: show alert <id>"),
    ("show processes", "Usage: show processes <host> [all]"),
    ("show processes pc-1 everything", "Usage: show processes <host> [all]"),
    ("show process pc-1", "Usage: show process <host> <pid>"),
    ("show process pc-1 abc", "not a process id"),
    ("show process pc-1 ²", "not a process id"),
    ("show process nosuch 4", "no machine named 'nosuch'"),
    ("isolate pc-1", "unknown command"),
    ("isolate host", "Usage: isolate host <host>"),
    ("kill process pc-1", "Usage: kill process <host> <pid>"),
    ("kill 3344", "unknown command"),
    ("show hosts " + "x" * 600, "unknown command"),
])
def test_mistakes_come_back_as_error_lines(ep, command, needle):
    r = edr(ep, command)
    assert not r.ok and needle in r.text and r.count == 0


def test_help_lists_the_commands(ep):
    r = edr(ep, "help")
    assert r.ok and all(word in r.text for word in ("show hosts", "show process <host> <pid>", "isolate host", "kill process"))


# ---- checks, follow-ups, snapshot --------------------------------------------------------

def test_checks(ep):
    assert ep.check("hosts_isolated", ["pc-1"]) is False and ep.check("hosts_kept_online", ["srv-1"]) is True
    edr(ep, "isolate host pc-1"), edr(ep, "isolate host srv-1")
    assert ep.check("hosts_isolated", ["pc-1"]) is True and ep.check("hosts_kept_online", ["srv-1"]) is False
    assert ep.check("processes_stopped", [["pc-1", "C:\\Temp\\old.exe"]]) is True       # it had already exited
    assert ep.check("nonsense", ["pc-1"]) is None
    assert ep.valid_check("hosts_isolated", ["pc-1"]) and not ep.valid_check("hosts_isolated", ["nosuch"])
    assert not ep.valid_check("hosts_isolated", []) and not ep.valid_check("hosts_kept_online", "srv-1")
    assert ep.valid_check("processes_stopped", [["pc-1", BAD]]) and not ep.valid_check("processes_stopped", [["pc-1"]])
    assert not ep.valid_check("processes_stopped", [["pc-1", "C:\\nothing.exe"]])       # no such program on that machine


def test_followups_depend_on_what_the_student_left(ep):
    assert ep.reveal_followups() == 2 and ep.reveal_followups() == 0
    text = edr(ep, "show alerts").text
    assert "A-200" in text and "A-202" in text and "A-201" not in text
    assert text.index("A-202") < text.index("A-100")

    contained = Endpoints.from_spec(copy.deepcopy(SPEC))
    for command in ("isolate host pc-1", "kill process pc-1 2208", "kill process pc-1 3344"):
        edr(contained, command)
    assert contained.reveal_followups() == 0

    heavy = Endpoints.from_spec(copy.deepcopy(SPEC))
    edr(heavy, "isolate host srv-1")
    heavy.reveal_followups()
    assert "A-201" in edr(heavy, "show alerts").text


def test_snapshot_says_what_was_isolated_and_killed(ep):
    edr(ep, "isolate host pc-1"), edr(ep, "kill process pc-1 2208")
    assert ep.snapshot() == [
        {"host": "pc-1", "isolated": True, "killed": "helper.exe (2208)"},
        {"host": "srv-1", "isolated": False, "killed": ""},
    ]


# ---- packaged content is checked ---------------------------------------------------------

def _spec(change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    return spec


@pytest.mark.parametrize("change, needle", [
    (lambda s: s.update(hosts=[]), "at least one machine"),
    (lambda s: s.update(hosts="x"), "at least one machine"),
    (lambda s: s["hosts"][0].update(name="bad name"), "name"),
    (lambda s: s["hosts"][1].update(name="PC-1"), "more than once"),
    (lambda s: s["hosts"][0].update(ip="10.2.0.999"), "address"),
    (lambda s: s["hosts"][0]["processes"][1].update(pid="700"), "process id"),
    (lambda s: s["hosts"][0]["processes"][1].update(pid=4), "more than once"),
    (lambda s: s["hosts"][0]["processes"][3].update(restarted_by=1234), "restarted_by"),
    (lambda s: s["hosts"][0].update(processes=[dict(s["hosts"][0]["processes"][1], pid=i + 10) for i in range(MAX_PROCESSES + 1)]),
     "too many processes"),
    (lambda s: s.update(hosts=[dict(s["hosts"][1], name=f"h{i}", ip="10.2.1.1") for i in range(MAX_HOSTS + 1)]), "too many machines"),
    (lambda s: s["alerts"][0].update(host="nosuch"), "alert"),
    (lambda s: s["alerts"][1].update(id="A-100"), "more than once"),
    (lambda s: s["alerts"][0].update(severity="scary"), "severity"),
    (lambda s: s["followups"][0].update(when={"host_online": "nosuch"}), "follow-up"),
    (lambda s: s["followups"][0].update(when={"moon": "full"}), "follow-up"),
    (lambda s: s["followups"][0].update(when={}), "follow-up"),
    (lambda s: s["followups"][0]["alert"].update(id="A-100"), "more than once"),
    (lambda s: s.update(alerts="x"), "alerts"),
])
def test_a_malformed_section_is_refused_with_a_reason(change, needle):
    with pytest.raises(ValueError, match=needle):
        Endpoints.from_spec(_spec(change))
    with pytest.raises(ValueError):
        Endpoints.from_spec(["x"])


def test_control_characters_in_packaged_text_never_reach_the_screen():
    spec = _spec(lambda s: s["hosts"][0]["processes"][3].update(cmdline="upd.exe\x1b[2J\nFAKE LINE \u202e"))
    text = run_edr("show process pc-1 3344", Endpoints.from_spec(spec), True).text
    assert "\x1b" not in text and "\u202e" not in text and "\nFAKE LINE" not in text


def test_a_long_listing_is_cut_short():
    spec = _spec(lambda s: (s.pop("followups"), s.update(alerts=[])) and s["hosts"][0].update(processes=[
        {"pid": 10 + i, "ppid": 4, "name": "n" * 60 + ".exe", "user": "u" * 40, "started": "2026-05-01T07:00:00Z",
         "path": "C:\\" + "p" * 190, "cmdline": "c" * 400} for i in range(MAX_PROCESSES)]))
    r = run_edr("show processes pc-1", Endpoints.from_spec(spec), True)
    assert r.ok and len(r.text) <= 20000
