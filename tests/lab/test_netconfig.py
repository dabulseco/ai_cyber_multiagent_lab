"""The network configuration console: DHCP, DNS, machine addresses, and the Windows tools run on a machine."""
import copy
import random

import pytest

from core.lab.netconfig import CHECKS, NetConfig, run_netconfig

M = "00-50-56-00-00-"
DNS = ["10.1.20.10"]


def host(name, segment, last, mode, address, gateway, kind="workstation", prefix=24, dns=DNS, **more):
    return {"name": name, "kind": kind, "location": "Floor 1", "segment": segment, "mac": M + last, "mode": mode, "address": address,
            "prefix": prefix, "gateway": gateway, "dns": list(dns), **more}


SPEC = {
    "now": "2026-12-08 09:00:00", "after": "2026-12-09 09:00:00", "domain": "shop.example",
    "router": {"name": "RTR-1", "wan_up": True, "hops": ["198.51.100.1"]},
    "internet": [{"name": "www.example.org", "address": "203.0.113.80"}],
    "resolvers": ["9.9.9.9"],
    "segments": [{"name": "Office", "network": "10.1.10.0/24", "gateway": "10.1.10.1", "description": "Desks"},
                 {"name": "Servers", "network": "10.1.20.0/24", "gateway": "10.1.20.1", "description": "Server room"}],
    "hosts": [
        host("SRV-1", "Servers", "01", "static", "10.1.20.10", "10.1.20.1", kind="server", protected=True, description="DHCP and DNS"),
        host("FS-1", "Servers", "02", "static", "10.1.20.15", "10.1.20.1", kind="server"),
        host("PC-1", "Office", "11", "dhcp", "10.1.10.100", "10.1.10.1"),
        host("PC-2", "Office", "12", "dhcp", "10.1.10.101", "10.1.10.1"),
        host("PC-3", "Office", "13", "dhcp", "169.254.7.33", "", prefix=16, dns=[]),  # the scope was full when it started
        host("CAD-1", "Office", "50", "static", "10.1.10.50", "10.1.10.254"),  # the gateway is mistyped
        host("PRN-1", "Office", "20", "static", "10.1.10.20", "10.1.10.1", kind="printer", shell=False),
    ],
    "dhcp": {"server": "SRV-1", "scopes": [{
        "name": "Office", "segment": "Office", "first": "10.1.10.100", "last": "10.1.10.102", "router": "10.1.10.1", "dns": DNS,
        "lease_hours": 192, "enabled": True, "exclusions": [], "reservations": [],
        "leases": [{"address": "10.1.10.100", "mac": M + "11", "name": "PC-1", "expires": "2026-12-15 08:00:00"},
                   {"address": "10.1.10.101", "mac": M + "12", "name": "PC-2", "expires": "2026-12-15 08:10:00"},
                   {"address": "10.1.10.102", "mac": "AA-BB-CC-00-00-99", "name": "VISITOR-PHONE", "expires": "2026-12-14 10:00:00"}]}]},
    "dns": {"server": "SRV-1", "forwarders": ["9.9.9.9"], "zones": [{"name": "shop.example", "records": [
        {"name": "srv-1", "type": "A", "value": "10.1.20.10"},
        {"name": "files", "type": "A", "value": "10.1.10.15"},  # FS-1 moved to 10.1.20.15 and the record was left behind
        {"name": "docs", "type": "CNAME", "value": "files"},
        {"name": "prn-1", "type": "A", "value": "10.1.10.20"}]}]},
    "log": [{"time": "2026-12-08 08:41:10", "source": "dhcp", "text": "Scope Office: no free address for 00-50-56-00-00-13 (PC-3)"}],
    "followups": [{"when": {"not_met": {"net_addressed": ["PC-3"]}},
                   "event": {"time": "2026-12-09 08:30:00", "source": "dhcp", "text": "Scope Office: still no free address for PC-3"}}],
}


@pytest.fixture
def net():
    return NetConfig.from_spec(copy.deepcopy(SPEC))


def run(net, text, allowed=True):
    return run_netconfig(text, net, changes_allowed=allowed)


def out(net, text):
    result = run(net, text)
    assert result.ok, result.text
    return result.text


def bad(**change):
    spec = copy.deepcopy(SPEC)
    spec.update(change)
    return spec


def hosts(index, **change):
    spec = copy.deepcopy(SPEC)
    spec["hosts"][index].update(change)
    return spec


def scope(**change):
    spec = copy.deepcopy(SPEC)
    spec["dhcp"]["scopes"][0].update(change)
    return spec


def zone(records):
    spec = copy.deepcopy(SPEC)
    spec["dns"]["zones"][0]["records"] = records
    return spec


# ---- loading ---------------------------------------------------------------------------------

@pytest.mark.parametrize("spec", [
    None, [], {}, bad(now="today"), bad(after="2026-12-01 09:00:00"), bad(segments=[]), bad(hosts=[]), bad(domain="not a domain"),
    bad(segments=[{"name": "Office", "network": "10.1.10.0/24", "gateway": "10.9.9.1"}]),
    bad(router={"name": "RTR 1", "wan_up": True}), bad(internet=[{"name": "www.example.org", "address": "nowhere"}]), bad(resolvers="9.9.9.9"),
    hosts(0, segment="Basement"), hosts(1, address="10.1.20.999"), hosts(1, mac="not-a-mac"), hosts(1, mode="magic"), hosts(1, prefix=40),
    hosts(1, name="SRV-1"), hosts(1, mac=M + "01"), hosts(2, address="10.1.10.150"),  # a DHCP machine with an address it has no lease for
    hosts(5, mode="dhcp"), hosts(1, dns="10.1.20.10"),
    bad(dhcp={"server": "NOBODY", "scopes": []}), scope(segment="Basement"), scope(first="10.1.10.120", last="10.1.10.110"),
    scope(first="10.1.30.5"), scope(lease_hours=0), scope(router="10.1.30.1"), scope(leases=[{"address": "10.1.99.1", "mac": M + "11", "name": "x",
                                                                                           "expires": "2026-12-15 08:00:00"}]),
    scope(exclusions=[["10.1.10.101"]]), scope(reservations=[{"mac": "zz", "address": "10.1.10.100"}]),
    bad(dns={"server": "NOBODY", "zones": []}), zone([{"name": "files", "type": "MX", "value": "10.1.1.1"}]),
    zone([{"name": "files", "type": "A", "value": "files"}]),
    zone([{"name": "docs", "type": "CNAME", "value": "files"}, {"name": "docs", "type": "A", "value": "10.1.10.9"}]),
    bad(log=[{"time": "soon", "source": "dhcp", "text": "x"}]), bad(log=[{"time": "2026-12-08 08:00:00", "source": "mail", "text": "x"}]),
    bad(followups=[{"when": {"met": {"net_addressed": ["NOBODY"]}}, "event": {"time": "2026-12-09 08:30:00", "source": "dhcp", "text": "x"}}]),
    bad(followups=[{"when": {"met": {"no_such": ["PC-1"]}}, "event": {"time": "2026-12-09 08:30:00", "source": "dhcp", "text": "x"}}]),
    bad(hosts=[host(f"H{n}", "Office", f"{n:02X}", "static", "10.1.10.9", "10.1.10.1") for n in range(201)]),
])
def test_a_malformed_section_is_refused(spec):
    with pytest.raises(ValueError):
        NetConfig.from_spec(spec)


def test_the_section_loads(net):
    assert len(net.hosts) == 7 and net.host("pc-1").address == "10.1.10.100" and net.host("NOBODY") is None


# ---- reading ---------------------------------------------------------------------------------

def test_help_lists_the_commands_and_gives_no_verdict(net):
    text = out(net, "help")
    for word in ("show hosts", "ipconfig", "ping", "tracert", "nslookup", "arp -a", "set scope", "add record", "set host"):
        assert word in text
    assert "should" not in text.lower()


def test_the_lists(net):
    assert run(net, "show hosts").count == 7 and "PRN-1" in out(net, "SHOW HOSTS") and "printer" in out(net, "show hosts")
    assert run(net, "show segments").count == 2 and "10.1.20.0/24" in out(net, "show segments")
    text = out(net, "show host cad-1")
    assert "10.1.10.50" in text and "10.1.10.254" in text and "fixed" in text.lower()
    assert "automatic" in out(net, "show host PC-1").lower()
    assert not run(net, "show host NOBODY").ok and "no machine" in run(net, "show host NOBODY").text.lower()


def test_dhcp_can_be_read(net):
    text = out(net, "show dhcp")
    assert "Office" in text and "3 of 3" in text and "SRV-1" in text
    text = out(net, "show scope office")
    assert "10.1.10.100" in text and "10.1.10.102" in text and "8 days" in text and "10.1.20.10" in text
    leases = run(net, "show leases Office")
    assert leases.count == 3 and "VISITOR-PHONE" in leases.text and "2026-12-14 10:00:00" in leases.text
    assert not run(net, "show scope Basement").ok


def test_dns_and_the_log_can_be_read(net):
    assert "shop.example" in out(net, "show dns") and "9.9.9.9" in out(net, "show dns")
    records = run(net, "show zone shop.example")
    assert records.count == 4 and "CNAME" in records.text and "10.1.10.15" in records.text
    assert run(net, "show log").count == 1 and "no free address" in out(net, "show log dhcp")
    assert run(net, "show log dns").ok and run(net, "show log dns").count == 0


# ---- the Windows tools, run on a machine -----------------------------------------------------

def test_ipconfig(net):
    text = out(net, "on PC-1 ipconfig")
    assert "Windows IP Configuration" in text and "IPv4 Address. . . . . . . . . . . : 10.1.10.100" in text
    assert "Default Gateway . . . . . . . . . : 10.1.10.1" in text and "Physical Address" not in text
    text = out(net, "on pc-1 IPCONFIG /ALL")
    for part in ("Host Name . . . . . . . . . . . . : PC-1", "Physical Address. . . . . . . . . : 00-50-56-00-00-11",
                 "DHCP Enabled. . . . . . . . . . . : Yes", "Lease Expires . . . . . . . . . . : 2026-12-15 08:00:00",
                 "DHCP Server . . . . . . . . . . . : 10.1.20.10", "DNS Servers . . . . . . . . . . . : 10.1.20.10"):
        assert part in text, part
    text = out(net, "on CAD-1 ipconfig /all")
    assert "DHCP Enabled. . . . . . . . . . . : No" in text and "Lease Expires" not in text
    text = out(net, "on PC-3 ipconfig")
    assert "Autoconfiguration IPv4 Address. . : 169.254.7.33" in text and "255.255.0.0" in text
    assert "Default Gateway . . . . . . . . . :\n" in text + "\n"


def test_only_a_machine_with_a_shell_can_run_the_tools(net):
    result = run(net, "on PRN-1 ipconfig")
    assert not result.ok and "show host" in result.text
    assert not run(net, "on NOBODY ipconfig").ok and not run(net, "on PC-1").ok and not run(net, "on PC-1 format c:").ok
    assert not run(net, "on PC-1 ipconfig /everything").ok


def test_ping_on_the_same_network_through_the_router_and_to_the_internet(net):
    text = out(net, "on PC-1 ping 10.1.10.101")
    assert "Pinging 10.1.10.101 with 32 bytes of data:" in text and text.count("Reply from 10.1.10.101: bytes=32 time<1ms TTL=128") == 4
    assert "Sent = 4, Received = 4, Lost = 0 (0% loss)" in text
    assert "Reply from 10.1.20.15: bytes=32 time=1ms TTL=127" in out(net, "on PC-1 ping 10.1.20.15")
    text = out(net, "on PC-1 ping www.example.org")
    assert "Pinging www.example.org [203.0.113.80]" in text and "TTL=56" in text
    assert "Reply from 9.9.9.9" in out(net, "on PC-1 ping 9.9.9.9")
    assert "Reply from 10.1.10.1:" in out(net, "on PC-1 ping 10.1.10.1")


def test_ping_failures_read_like_the_real_tool(net):
    # The name still points at the address the server had before it moved: nothing on the office network holds it.
    text = out(net, "on PC-1 ping files")
    assert "Pinging files.shop.example [10.1.10.15]" in text and "Reply from 10.1.10.100: Destination host unreachable." in text
    assert "Ping request could not find host nosuch. Please check the name and try again." in out(net, "on PC-1 ping nosuch")
    # A mistyped gateway: the machine's own network works, anything beyond it does not.
    assert "Reply from 10.1.10.20: bytes=32" in out(net, "on CAD-1 ping 10.1.10.20")
    assert "Reply from 10.1.10.50: Destination host unreachable." in out(net, "on CAD-1 ping 10.1.20.15")
    # The request arrives, but the answer has no way back.
    text = out(net, "on FS-1 ping 10.1.10.50")
    assert text.count("Request timed out.") == 4 and "(100% loss)" in text
    assert "Request timed out." in out(net, "on PC-1 ping 10.1.20.77") and "Request timed out." in out(net, "on PC-1 ping 192.0.2.1")
    # No address from DHCP: nothing beyond the machine can be reached.
    assert "PING: transmit failed. General failure." in out(net, "on PC-3 ping 10.1.10.1")
    assert not run(net, "on PC-1 ping").ok and not run(net, "on PC-1 ping a b c").ok


def test_a_router_with_no_way_out_stops_internet_traffic_only():
    net = NetConfig.from_spec(bad(router={"name": "RTR-1", "wan_up": False, "hops": ["198.51.100.1"]}))
    assert "Reply from 10.1.10.1: Destination net unreachable." in out(net, "on PC-1 ping 9.9.9.9")
    assert "Reply from 10.1.20.15: bytes=32" in out(net, "on PC-1 ping 10.1.20.15")
    assert "could not find host www.example.org" in out(net, "on PC-1 ping www.example.org")


def test_tracert(net):
    text = out(net, "on PC-1 tracert 10.1.20.15")
    assert "Tracing route to 10.1.20.15 over a maximum of 30 hops" in text and "Trace complete." in text
    lines = [line for line in text.splitlines() if line.strip()[:1].isdigit()]
    assert len(lines) == 2 and lines[0].endswith("10.1.10.1") and lines[1].endswith("10.1.20.15")
    lines = [line for line in out(net, "on PC-1 tracert www.example.org").splitlines() if line.strip()[:1].isdigit()]
    assert [line.split()[-1] for line in lines] == ["10.1.10.1", "198.51.100.1", "203.0.113.80"]
    assert "CAD-1 [10.1.10.50]  reports: Destination host unreachable." in out(net, "on CAD-1 tracert 10.1.20.15")
    text = out(net, "on PC-1 tracert 10.1.20.77")
    assert "10.1.10.1" in text and "Request timed out." in text
    assert "Unable to resolve target system name nosuch." in out(net, "on PC-1 tracert nosuch")
    assert "Transmit error: code 1231." in out(net, "on PC-3 tracert 10.1.20.15")


def test_nslookup(net):
    text = out(net, "on PC-1 nslookup files")
    assert "Server:  srv-1.shop.example\nAddress:  10.1.20.10" in text and "Name:    files.shop.example\nAddress:  10.1.10.15" in text
    text = out(net, "on PC-1 nslookup docs.shop.example")
    assert "Name:    files.shop.example" in text and "Aliases:  docs.shop.example" in text
    assert "*** srv-1.shop.example can't find nosuch: Non-existent domain" in out(net, "on PC-1 nslookup nosuch")
    text = out(net, "on PC-1 nslookup www.example.org")
    assert "Non-authoritative answer:" in text and "203.0.113.80" in text
    text = out(net, "on PC-1 nslookup files 9.9.9.9")
    assert "Address:  9.9.9.9" in text and "can't find files: Non-existent domain" in text
    assert "203.0.113.80" in out(net, "on PC-1 nslookup www.example.org 9.9.9.9")
    assert "DNS request timed out." in out(net, "on PC-1 nslookup files 10.1.20.15")  # a server, but not a DNS server
    assert "No response from server" in out(net, "on PC-3 nslookup files")


def test_arp_shows_who_holds_each_address_nearby(net):
    result = run(net, "on PC-1 arp -a")
    assert result.ok and "Interface: 10.1.10.100" in result.text and result.count == 4
    for part in ("10.1.10.1 ", "10.1.10.101", "00-50-56-00-00-12", "10.1.10.50", "10.1.10.20", "dynamic"):
        assert part in result.text
    assert "10.1.20.15" not in result.text and "No ARP Entries Found." in out(net, "on PC-3 arp -a")


def test_renew_and_release(net):
    text = out(net, "on PC-3 ipconfig /renew", )
    assert "unable to contact your DHCP server" in text and net.host("PC-3").address == "169.254.7.33"
    assert run(net, "on PC-3 ipconfig /renew", allowed=False).ok  # renewing is not a change to the organisation's settings
    assert out(net, "remove lease Office 10.1.10.102")
    text = out(net, "on PC-3 ipconfig /renew")
    assert "IPv4 Address. . . . . . . . . . . : 10.1.10.102" in text and "Default Gateway . . . . . . . . . : 10.1.10.1" in text
    assert "Reply from 10.1.20.15" in out(net, "on PC-3 ping 10.1.20.15") and "PC-3" in out(net, "show leases Office")
    out(net, "on PC-1 ipconfig /release")
    assert net.host("PC-1").address == "" and "PC-1" not in out(net, "show leases Office")
    assert "General failure" in out(net, "on PC-1 ping 10.1.10.1") and "Media" not in out(net, "on PC-1 ipconfig")
    assert "10.1.10.100" in out(net, "on PC-1 ipconfig /renew")
    assert "Successfully flushed the DNS Resolver Cache." in out(net, "on PC-1 ipconfig /flushdns")
    assert "The operation failed as no adapter is in the state permissible" in out(net, "on CAD-1 ipconfig /renew")


def test_a_machine_with_its_cable_out():
    net = NetConfig.from_spec(hosts(1, link=False))
    assert "Media State . . . . . . . . . . . : Media disconnected" in out(net, "on FS-1 ipconfig")
    assert "General failure" in out(net, "on FS-1 ping 10.1.20.10") and "Request timed out." in out(net, "on PC-1 ping 10.1.20.15")


# ---- changes ---------------------------------------------------------------------------------

CHANGES = ["set scope Office range 10.1.10.100 10.1.10.120", "set scope Office router 10.1.10.1", "set scope Office dns 10.1.20.10",
           "set scope Office lease 8h", "disable scope Office", "enable scope Office", "add exclusion Office 10.1.10.100",
           "remove exclusion Office 10.1.10.100", "add reservation Office 00-50-56-00-00-13 10.1.10.101", "remove reservation Office 10.1.10.101",
           "remove lease Office 10.1.10.102", "add record shop.example new A 10.1.20.15", "remove record shop.example new",
           "set host CAD-1 gateway 10.1.10.1", "set host CAD-1 ip dhcp", "set host CAD-1 dns 10.1.20.10"]


@pytest.mark.parametrize("command", CHANGES)
def test_changes_are_locked_until_fix_and_end_at_verify(net, command):
    locked = run(net, command, allowed=False)
    assert not locked.ok and "Fix phase" in locked.text
    net.reveal_followups()
    after = run(net, command)
    assert not after.ok and "can no longer be changed" in after.text


def test_every_change_works_in_order(net):
    for command in CHANGES:
        result = run(net, command)
        assert result.ok and result.delta, (command, result.text)


def test_scope_settings(net):
    result = run(net, "set scope office range 10.1.10.100 10.1.10.120")
    assert result.ok and result.delta == {"scope": "Office", "range": "10.1.10.100-10.1.10.120"} and "3 of 21" in out(net, "show dhcp")
    for wrong in ("set scope Office range 10.1.10.120 10.1.10.100", "set scope Office range 10.1.30.1 10.1.30.9", "set scope Office range x y",
                  "set scope Office range 10.1.10.100", "set scope Office range 10.1.10.0 10.1.10.50", "set scope Office range 10.1.10.200 10.1.10.255",
                  "set scope Basement range 10.1.10.100 10.1.10.120", "set scope Office router 10.1.20.1", "set scope Office dns none",
                  "set scope Office lease soon", "set scope Office lease 0h", "set scope Office lease 400d", "set scope Office colour blue"):
        assert not run(net, wrong).ok, wrong
    assert out(net, "set scope Office dns 10.1.20.10, 9.9.9.9") and "10.1.20.10, 9.9.9.9" in out(net, "show scope Office")
    assert out(net, "set scope Office lease 2d") and "2 days" in out(net, "show scope Office")
    assert out(net, "set scope Office lease 8h") and "8 hours" in out(net, "show scope Office")
    assert out(net, "disable scope Office") and "disabled" in out(net, "show dhcp")
    assert not run(net, "disable scope Office").ok


def test_exclusions_reservations_and_leases(net):
    out(net, "set scope Office range 10.1.10.100 10.1.10.110")
    assert run(net, "add exclusion Office 10.1.10.103 10.1.10.109").ok and "10.1.10.103 - 10.1.10.109" in out(net, "show scope Office")
    assert not run(net, "add exclusion Office 10.1.10.150").ok and not run(net, "add exclusion Office 10.1.10.105 10.1.10.103").ok
    assert not run(net, "remove exclusion Office 10.1.10.104").ok and run(net, "remove exclusion Office 10.1.10.103 10.1.10.109").ok
    for mac in ("00:50:56:00:00:13", "0050.5600.0013", "005056000013"):
        assert run(net, f"add reservation Office {mac} 10.1.10.110").ok, mac
        assert "00-50-56-00-00-13" in out(net, "show scope Office") and run(net, "remove reservation Office 10.1.10.110").ok
    out(net, "add reservation Office 00-50-56-00-00-13 10.1.10.110")
    assert "10.1.10.110" in out(net, "on PC-3 ipconfig /renew")
    for wrong in ("add reservation Office nonsense 10.1.10.105", "add reservation Office 00-50-56-00-00-12 10.1.10.110",
                  "add reservation Office 00-50-56-00-00-13 10.1.10.105", "add reservation Office 00-50-56-00-00-12 10.1.20.5",
                  "remove reservation Office 10.1.10.105", "remove lease Office 10.1.10.105", "remove lease Office"):
        assert not run(net, wrong).ok, wrong


def test_dns_records(net):
    # Two records for one name: the name now answers with both addresses, as real DNS does.
    assert run(net, "add record shop.example files A 10.1.20.15").delta == {"zone": "shop.example", "added": "files A 10.1.20.15"}
    assert "Addresses:  10.1.10.15\n\t  10.1.20.15" in out(net, "on PC-1 nslookup files")
    assert run(net, "remove record shop.example files 10.1.10.15").ok
    assert "Reply from 10.1.20.15" in out(net, "on PC-1 ping files") and "Reply from 10.1.20.15" in out(net, "on PC-1 ping docs")
    assert run(net, "add record shop.example plans CNAME files").ok and "files.shop.example" in out(net, "on PC-1 nslookup plans")
    for wrong in ("add record shop.example files A 10.1.20.15", "add record shop.example files CNAME srv-1", "add record shop.example docs A 10.1.20.9",
                  "add record nozone.example x A 10.1.20.15", "add record shop.example x A nowhere", "add record shop.example x MX 10.1.20.15",
                  "add record shop.example bad_name! A 10.1.20.15", "remove record shop.example nosuch", "remove record shop.example files 10.9.9.9",
                  "add record shop.example x"):
        assert not run(net, wrong).ok, wrong
    assert run(net, "remove record shop.example docs").ok and "could not find host docs" in out(net, "on PC-1 ping docs")


def test_machine_settings(net):
    assert run(net, "set host CAD-1 gateway 10.1.10.1").delta == {"host": "CAD-1", "gateway": "10.1.10.1"}
    assert "Reply from 10.1.20.15" in out(net, "on CAD-1 ping 10.1.20.15") and "Reply from 10.1.10.50" in out(net, "on FS-1 ping 10.1.10.50")
    assert run(net, "set host PC-3 ip static 10.1.10.60 255.255.255.0 10.1.10.1").ok
    assert "DHCP Enabled. . . . . . . . . . . : No" in out(net, "on PC-3 ipconfig /all") and net.host("PC-3").dns == []
    assert run(net, "set host PC-3 dns 10.1.20.10,9.9.9.9").ok and "10.1.10.15" in out(net, "on PC-3 nslookup files")
    assert run(net, "set host PC-3 ip static 10.1.10.61/24").ok and net.host("PC-3").gateway == ""
    assert run(net, "set host PC-3 gateway 10.1.10.1").ok and run(net, "set host PC-3 gateway none").ok
    assert run(net, "set host PC-3 ip dhcp").ok and run(net, "set host PC-3 dns dhcp").ok  # the scope is full, so it has no address
    assert net.host("PC-3").address.startswith("169.254.") and net.host("PC-3").dns == []
    assert run(net, "set host PRN-1 gateway 10.1.10.1").ok  # a managed printer can be set from here
    denied = run(net, "set host SRV-1 gateway none")
    assert not denied.ok and denied.text == "Access is denied."
    for wrong in ("set host PC-3 ip static 10.1.10.300 255.255.255.0", "set host PC-3 ip static 10.1.10.60 255.0.255.0",
                  "set host PC-3 ip static 10.1.10.60", "set host PC-3 ip static 10.1.10.60/40", "set host PC-3 ip maybe",
                  "set host PC-3 gateway next door", "set host PC-3 dns", "set host PC-3 dns here", "set host NOBODY ip dhcp",
                  "set host PC-3 colour blue", "set host PC-3 ip static 10.1.10.0/24", "set host PC-3 ip static 10.1.10.255/24"):
        assert not run(net, wrong).ok, wrong


def test_protected_scopes_and_zones_cannot_be_changed():
    spec = copy.deepcopy(SPEC)
    spec["dhcp"]["scopes"][0]["protected"] = True
    spec["dns"]["zones"][0]["protected"] = True
    net = NetConfig.from_spec(spec)
    for command in ("set scope Office lease 8h", "remove lease Office 10.1.10.102", "add record shop.example x A 10.1.20.15"):
        assert run(net, command).text == "Access is denied."


# ---- evidence --------------------------------------------------------------------------------

def held(net, name, value):
    return net.check(name, value)


def test_checks_at_the_start(net):
    assert held(net, "net_addressed", ["PC-1", "PC-2"]) is True and held(net, "net_addressed", ["PC-3"]) is False
    assert held(net, "net_addressed", ["CAD-1"]) is False  # a fixed address is not an address from DHCP
    assert held(net, "net_reaches", [["PC-1", "10.1.20.15"], ["PC-1", "www.example.org"]]) is True
    assert held(net, "net_reaches", [["CAD-1", "10.1.20.15"]]) is False and held(net, "net_reaches", [["PC-1", "files"]]) is False
    assert held(net, "net_resolves", [["PC-1", "files", "10.1.10.15"]]) is True and held(net, "net_resolves", [["PC-1", "files", "10.1.20.15"]]) is False
    assert held(net, "net_keeps_address", [["CAD-1", "10.1.10.50"]]) is True and held(net, "net_keeps_address", [["CAD-1", "10.1.10.51"]]) is False
    assert held(net, "net_no_conflicts", ["Office", "Servers"]) is True and held(net, "net_unchanged", ["FS-1", "CAD-1"]) is True


@pytest.mark.parametrize("name, value", [
    ("net_addressed", ["NOBODY"]), ("net_addressed", []), ("net_addressed", "PC-1"), ("net_reaches", [["PC-1"]]), ("net_reaches", [["NOBODY", "10.1.1.1"]]),
    ("net_reaches", [["PC-1", 5]]), ("net_resolves", [["PC-1", "files"]]), ("net_resolves", [["PC-1", "files", "nowhere"]]),
    ("net_keeps_address", [["PC-1", "nowhere"]]), ("net_no_conflicts", ["Basement"]), ("net_unchanged", [["PC-1"]]), ("no_such", ["PC-1"]),
])
def test_a_check_the_section_cannot_read(net, name, value):
    assert net.valid_check(name, value) is False and net.check(name, value) is None


def test_every_check_has_a_readable_form(net):
    samples = {"net_reaches": [["PC-1", "files"]], "net_resolves": [["PC-1", "files", "10.1.20.15"]], "net_addressed": ["PC-3"],
               "net_keeps_address": [["CAD-1", "10.1.10.50"]], "net_no_conflicts": ["Office"], "net_unchanged": ["FS-1"]}
    assert set(samples) == set(CHECKS) and all(net.valid_check(name, value) for name, value in samples.items())


def test_checks_read_the_state_after_every_machine_has_renewed(net):
    out(net, "set scope Office range 10.1.10.100 10.1.10.110")
    # PC-3 has not renewed, and still shows no address, but it will get one.
    assert net.host("PC-3").address == "169.254.7.33" and held(net, "net_addressed", ["PC-3"]) is True
    assert held(net, "net_reaches", [["PC-3", "10.1.20.15"]]) is True and net.host("PC-3").address == "169.254.7.33"
    assert net.reveal_followups() == 0
    assert "IPv4 Address. . . . . . . . . . . : 10.1.10.103" in out(net, "on PC-3 ipconfig") and "PC-3" in out(net, "show leases Office")
    assert "2026-12-17 09:00:00" in out(net, "on PC-3 ipconfig /all")  # a lease from the renewal, for eight days


def test_a_lease_that_runs_out_frees_its_address_when_the_device_has_gone():
    spec = copy.deepcopy(SPEC)
    spec["dhcp"]["scopes"][0]["leases"][2]["expires"] = "2026-12-08 20:00:00"
    net = NetConfig.from_spec(spec)
    assert held(net, "net_addressed", ["PC-3"]) is True and "VISITOR-PHONE" in out(net, "show leases Office")
    net.reveal_followups()
    assert net.host("PC-3").address == "10.1.10.102" and "VISITOR-PHONE" not in out(net, "show leases Office")


def test_a_shorter_lease_time_alone_frees_nothing(net):
    out(net, "set scope Office lease 8h")
    assert held(net, "net_addressed", ["PC-3"]) is False


def test_a_fixed_address_typed_into_a_workstation_fails_its_checks(net):
    out(net, "set host PC-3 ip static 10.1.10.102 255.255.255.0 10.1.10.1")
    out(net, "set host PC-3 dns 10.1.20.10")
    assert "Reply from 10.1.20.15" in out(net, "on PC-3 ping 10.1.20.15")  # it works today
    assert held(net, "net_addressed", ["PC-3"]) is False and held(net, "net_no_conflicts", ["Office"]) is False
    assert held(net, "net_unchanged", ["PC-3"]) is False


def test_a_range_widened_over_the_fixed_addresses_is_a_conflict(net):
    out(net, "set scope Office range 10.1.10.20 10.1.10.102")
    assert held(net, "net_addressed", ["PC-3"]) is True and held(net, "net_no_conflicts", ["Office"]) is False
    net.reveal_followups()
    assert net.host("PC-3").address == "10.1.10.20" == net.host("PRN-1").address  # the server does not test before it leases
    out(net, "show hosts")


def test_an_exclusion_over_the_fixed_addresses_removes_the_conflict(net):
    out(net, "set scope Office range 10.1.10.20 10.1.10.110")
    out(net, "add exclusion Office 10.1.10.20 10.1.10.99")
    assert held(net, "net_no_conflicts", ["Office"]) is True and held(net, "net_addressed", ["PC-3"]) is True


def test_the_three_faults_fixed(net):
    out(net, "remove lease Office 10.1.10.102")
    out(net, "remove record shop.example files 10.1.10.15")
    out(net, "add record shop.example files A 10.1.20.15")
    out(net, "set host CAD-1 gateway 10.1.10.1")
    assert held(net, "net_addressed", ["PC-1", "PC-2", "PC-3"]) and held(net, "net_resolves", [["PC-3", "docs", "10.1.20.15"]])
    assert held(net, "net_reaches", [["PC-3", "files"], ["CAD-1", "files"], ["CAD-1", "www.example.org"], ["FS-1", "10.1.10.50"]])
    assert held(net, "net_keeps_address", [["CAD-1", "10.1.10.50"]]) and held(net, "net_no_conflicts", ["Office"])
    assert held(net, "net_unchanged", ["FS-1"]) is True and held(net, "net_unchanged", ["CAD-1"]) is False


def test_two_addresses_for_one_name_do_not_count_as_resolved(net):
    out(net, "add record shop.example files A 10.1.20.15")
    assert held(net, "net_resolves", [["PC-1", "files", "10.1.20.15"]]) is False


def test_moving_the_server_back_is_seen(net):
    out(net, "set host FS-1 ip static 10.1.10.15 255.255.255.0 10.1.10.1")
    assert held(net, "net_unchanged", ["FS-1"]) is False and held(net, "net_reaches", [["PC-1", "files"]]) is False  # it is on the server network


def test_followups_are_added_once_and_only_when_their_condition_holds(net):
    assert net.reveal_followups() == 1 and net.reveal_followups() == 0
    assert "still no free address" in out(net, "show log") and run(net, "show log").count == 2
    fixed = NetConfig.from_spec(copy.deepcopy(SPEC))
    out(fixed, "remove lease Office 10.1.10.102")
    assert fixed.reveal_followups() == 0 and run(fixed, "show log").count == 1


def test_the_snapshot_lists_the_changes_in_order(net):
    assert net.snapshot() == []
    out(net, "remove lease Office 10.1.10.102")
    out(net, "set host CAD-1 gateway 10.1.10.1")
    out(net, "on PC-3 ipconfig /renew")
    run(net, "set host NOBODY gateway 10.1.10.1")
    assert net.snapshot() == [{"object": "scope Office", "change": "removed the lease for 10.1.10.102 (VISITOR-PHONE)"},
                              {"object": "CAD-1", "change": "gateway set to 10.1.10.1"},
                              {"object": "PC-3", "change": "renewed its address: 10.1.10.102"}]


# ---- input that must never raise ---------------------------------------------------------------

@pytest.mark.parametrize("text", [
    None, 5, "", "   ", "show", "show host", "show scope", "show leases", "show zone", "show log everything", "on", "on PC-1 ping " + "9" * 500,
    "x" * 5000, "set", "set scope", "set host", "add", "add record", "remove", "remove record", "on PC-1 nslookup", "on PC-1 arp",
    "on PC-1 arp -d", "on PC-1 tracert", "on PC-1 ping 10.1.10.1; show hosts", "set host PC-1 ip static \x00 \x1b[31m", "show host ../../etc",
    "on PC-1 ping 0.0.0.0", "on PC-1 ping 255.255.255.255", "on PC-1 ping 10.1.10.100", "on PC-1 nslookup " + "a." * 200,
    "set scope Office range 10.1.10.100 10.1.10.100", "on PC-1 ping ١٠.١.١٠.١", "on PC-1 ping 010.001.010.001",
])
def test_odd_input_gets_an_answer_and_never_an_exception(net, text):
    result = run_netconfig(text, net, True)
    assert isinstance(result.text, str) and result.text and "\x1b" not in result.text and "\x00" not in result.text
    assert "Traceback" not in result.text


def test_a_machine_can_ping_itself(net):
    assert "Reply from 10.1.10.100: bytes=32 time<1ms TTL=128" in out(net, "on PC-1 ping 10.1.10.100")


def test_random_commands_never_raise(net):
    rng = random.Random(5)
    words = ["show", "set", "add", "remove", "on", "hosts", "host", "scope", "leases", "zone", "dns", "dhcp", "log", "segments", "range", "router",
             "lease", "exclusion", "reservation", "record", "ip", "static", "gateway", "none", "enable", "disable", "ipconfig", "/all",
             "/renew", "/release", "ping", "tracert", "nslookup", "arp", "-a", "PC-1", "PC-3", "CAD-1", "SRV-1", "PRN-1", "Office", "Servers",
             "shop.example", "files", "docs", "A", "CNAME", "10.1.10.1", "10.1.10.100", "10.1.20.15", "10.1.10.102", "255.255.255.0", "/24",
             "00-50-56-00-00-13", "8h", "2d", "9.9.9.9", "www.example.org", "", "*", "'", '"', "|", "$"]
    for _ in range(6000):
        text = " ".join(rng.choice(words) for _ in range(rng.randint(1, 7)))
        result = run_netconfig(text, net, rng.random() < 0.8)
        assert isinstance(result.ok, bool) and isinstance(result.text, str) and result.text, text
        assert result.text != "Error: the command could not be run. Check it and try again.", text
    assert net.check("net_no_conflicts", ["Office"]) in (True, False)
