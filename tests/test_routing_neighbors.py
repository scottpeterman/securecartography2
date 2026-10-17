"""
Routing-neighbor discovery tests.

Fixtures in tests/fixtures/routing: internet-rtr_ios.txt is a real lab
capture; the *_SYNTHETIC files are hand-built to the lab drawing.

The crawl test mocks the device layer (discover_device) and runs the real
crawl loop, queueing, dedup, routing-neighbor synthesis and map build over
the lab topology:

    site1 wan1 (Cisco, CDP only) ---------+
    site2 wan2 (Arista, LLDP only) -------+-- internet-rtr (Cisco, CDP only)
    site3 wan3 (vMX, LLDP) -- spine3-1    |   (eBGP + LLDP on that link)
    wan1 -- wan2 (eBGP, no common L2 discovery protocol)
"""

import asyncio
import json
import re
from pathlib import Path

import pytest

from sc2.scng.discovery.engine import DiscoveryEngine
from sc2.scng.discovery.models import Device, DeviceVendor, DiscoveryProtocol, Neighbor, NeighborProtocol
from sc2.scng.discovery.routing import (
    IpInterfaceAddress,
    RoutingPeer,
    build_routing_neighbors,
    collect_routing_ssh,
    connected_interface,
    parse_junos_bgp_summary,
    parse_junos_interfaces_terse,
)

FIXTURES = Path(__file__).parent / "fixtures" / "routing"
PROMPT = re.compile(r'^(?P<prompt>[\w\-.@]+[#>])\s*(?P<cmd>\S.*)$')


def load_capture(name: str) -> dict:
    """Split a CLI capture into {command: output-with-echo}, as _exec returns it."""
    out, cmd, buf = {}, None, []
    for line in (FIXTURES / name).read_text().splitlines():
        m = PROMPT.match(line)
        if m:
            if cmd is not None:
                out[cmd] = "\n".join(buf)
            cmd, buf = m.group('cmd').strip(), [line]
        elif cmd is not None:
            buf.append(line)
    if cmd is not None:
        out[cmd] = "\n".join(buf)
    return out


def exec_from(name: str):
    cap = load_capture(name)
    return lambda command: cap.get(command, "% Invalid input detected at '^' marker.")


def collect(name: str, platform: str):
    return collect_routing_ssh(exec_from(name), platform)


norm = DiscoveryEngine(verbose=False)._normalize_interface


# =============================================================================
# Per-platform parsing
# =============================================================================

def test_ios_real_capture_internet_rtr():
    addrs, peers = collect("internet-rtr_ios.txt", "cisco_ios")
    got = {(a.interface, a.ip, a.prefix_len) for a in addrs}
    assert ("Ethernet1/0", "192.168.250.253", 30) in got
    assert ("Ethernet1/2", "192.168.250.5", 30) in got
    assert ("Ethernet1/3", "192.168.250.13", 30) in got
    assert ("Loopback0", "192.168.255.1", 32) in got
    assert not any(a.interface.startswith("Ethernet2/") for a in addrs)  # no IP / admin down

    bgp = {p.peer_ip: p for p in peers if p.protocol == "bgp"}
    assert set(bgp) == {"192.168.250.2", "192.168.250.6", "192.168.250.14"}
    assert all(p.established for p in bgp.values())
    assert bgp["192.168.250.6"].remote_as == "65200"
    assert not [p for p in peers if p.protocol != "bgp"]  # no OSPF/EIGRP configured


def test_eos_synthetic():
    addrs, peers = collect("wan2_eos_SYNTHETIC.txt", "arista_eos")
    got = {(a.interface, a.ip, a.prefix_len) for a in addrs}
    assert ("Ethernet3", "192.168.250.6", 30) in got
    assert ("Ethernet4", "192.168.250.18", 30) in got
    assert not any(a.interface == "Management1" for a in addrs)  # unassigned
    assert {(p.peer_ip, p.remote_as, p.established) for p in peers} == {
        ("192.168.250.5", "65000", True), ("192.168.250.17", "65100", True),
    }


def test_junos_synthetic():
    addrs, peers = collect("wan3_junos_SYNTHETIC.txt", "juniper_junos")
    got = {(a.interface, a.ip, a.prefix_len) for a in addrs}
    assert ("ge-0/0/3.0", "192.168.250.14", 30) in got
    assert ("ge-0/0/2.0", "192.168.253.1", 30) in got
    assert ("lo0.0", "192.168.255.50", 32) in got
    assert ("fxp0.0", "10.10.10.53", 24) in got
    # internal / host-path addresses never enter the cross-device index
    assert not any(a.interface.startswith(("em1", "lo0.16384")) for a in addrs)

    bgp = {p.peer_ip: p for p in peers if p.protocol == "bgp"}
    assert bgp["192.168.250.13"].established and bgp["192.168.250.13"].remote_as == "65000"
    assert bgp["192.168.253.2"].established and bgp["192.168.253.2"].remote_as == "65301"
    assert not bgp["10.99.99.1"].established          # "1d 2:03:04 Active"
    assert not [p for p in peers if p.protocol == "ospf"]


def test_junos_terse_secondary_and_families():
    out = parse_junos_interfaces_terse(
        "Interface               Admin Link Proto    Local                 Remote\n"
        "xe-0/0/1.0              up    up   inet     10.0.0.1/31\n"
        "                                            10.0.0.5/31\n"
        "                                   inet6    2001:db8::1/127\n"
        "                                            fe80::1/64\n"
        "ae0.100                 up    up   inet     172.16.0.1/30\n"
    )
    assert [(a.interface, a.ip, a.prefix_len) for a in out] == [
        ("xe-0/0/1.0", "10.0.0.1", 31),
        ("xe-0/0/1.0", "10.0.0.5", 31),
        ("ae0.100", "172.16.0.1", 30),
    ]


def test_junos_bgp_states():
    peers = parse_junos_bgp_summary(
        "10.0.0.1     65001   10   12   0   0      5:01 Establ\n"
        "  inet.0: 3/3/3/0\n"
        "10.0.0.2     65002    0    0   0   3  2w1d 3:04:05 Connect\n"
        "10.0.0.3+179 65003   99   98   0   0     12:00 3/4/4/0  0/0/0/0\n"
    )
    assert [(p.peer_ip, p.established) for p in peers] == [
        ("10.0.0.1", True), ("10.0.0.2", False), ("10.0.0.3", True),
    ]


def test_unconfigured_protocols_are_silent():
    """Error lines ('% BGP not active', invalid input) contribute nothing."""
    replies = {
        "show ip interface": "r1#show ip interface\nEthernet0/0 is up, line protocol is up\n"
                             "  Internet address is 10.0.0.1/30\n",
        "show ip bgp summary": "r1#show ip bgp summary\n% BGP not active\n",
    }
    addrs, peers = collect_routing_ssh(
        lambda c: replies.get(c, "% Invalid input detected at '^' marker."), "cisco_ios"
    )
    assert [(a.interface, a.ip) for a in addrs] == [("Ethernet0/0", "10.0.0.1")]
    assert peers == []


# =============================================================================
# Peers -> neighbors
# =============================================================================

def test_connected_interface_longest_prefix():
    addrs = [
        IpInterfaceAddress("Vlan10", "10.0.0.1", 16),
        IpInterfaceAddress("Eth1", "10.0.5.1", 30),
        IpInterfaceAddress("Lo0", "10.0.5.2", 32),
    ]
    assert connected_interface("10.0.5.2", addrs) == "Eth1"
    assert connected_interface("10.0.9.9", addrs) == "Vlan10"
    assert connected_interface("172.16.0.1", addrs) is None


def test_cdp_covered_link_is_not_duplicated():
    addrs, peers = collect("internet-rtr_ios.txt", "cisco_ios")
    cdp = Neighbor.from_cdp("Ethernet1/1", "wan1", "Ethernet1/0", ip_address="192.168.250.2")
    new = build_routing_neighbors([cdp], peers, addrs, norm)
    assert {(n.local_interface, n.remote_ip, n.protocol) for n in new} == {
        ("Ethernet1/2", "192.168.250.6", NeighborProtocol.BGP),
        ("Ethernet1/3", "192.168.250.14", NeighborProtocol.BGP),
    }


def test_multihop_bgp_is_data_not_an_edge():
    addrs = [IpInterfaceAddress("Eth1", "10.0.0.1", 31), IpInterfaceAddress("Lo0", "1.1.1.1", 32)]
    peers = [RoutingPeer("bgp", "2.2.2.2", established=True)]  # loopback iBGP
    assert build_routing_neighbors([], peers, addrs, norm) == []


def test_igp_wins_over_bgp_on_same_link():
    addrs = [IpInterfaceAddress("Eth1", "10.0.0.0", 31)]
    peers = [
        RoutingPeer("bgp", "10.0.0.1", established=True, remote_as="65001"),
        RoutingPeer("ospf", "10.0.0.1", local_interface="Eth1", router_id="9.9.9.9", established=True),
    ]
    new = build_routing_neighbors([], peers, addrs, norm)
    assert len(new) == 1 and new[0].protocol == NeighborProtocol.OSPF
    assert new[0].remote_router_id == "9.9.9.9"


def test_down_sessions_are_ignored():
    addrs = [IpInterfaceAddress("Eth1", "10.0.0.0", 31)]
    peers = [RoutingPeer("bgp", "10.0.0.1", established=False, state="Active")]
    assert build_routing_neighbors([], peers, addrs, norm) == []


def test_device_json_round_trip():
    addrs, peers = collect("internet-rtr_ios.txt", "cisco_ios")
    d = Device(hostname="Internet-rtr", ip_address="192.168.250.253")
    d.ip_addresses, d.routing_peers = addrs, peers
    d.neighbors = build_routing_neighbors([], peers, addrs, norm)
    back = Device.from_dict(json.loads(d.to_json()))
    assert [a.to_dict() for a in back.ip_addresses] == [a.to_dict() for a in addrs]
    assert [p.to_dict() for p in back.routing_peers] == [p.to_dict() for p in peers]
    assert {n.protocol for n in back.neighbors} == {NeighborProtocol.BGP}


def test_old_device_json_still_loads():
    legacy = {"hostname": "r1", "ip_address": "10.0.0.1", "neighbors": [
        {"local_interface": "Gi0/1", "remote_device": "r2", "remote_interface": "Gi0/2", "protocol": "cdp"}
    ]}
    d = Device.from_dict(legacy)
    assert d.ip_addresses == [] and d.routing_peers == []
    assert d.neighbors[0].remote_router_id is None


# =============================================================================
# Lab crawl (mocked device layer, real engine)
# =============================================================================

def _ssh_device(hostname, ip, vendor, neighbors):
    return Device(hostname=hostname, ip_address=ip, sys_name=hostname, vendor=vendor,
                  discovered_via=DiscoveryProtocol.SSH, neighbors=list(neighbors))


def _lab(engine: DiscoveryEngine) -> dict:
    """target IP -> Device factory, routing applied through the engine itself."""

    def internet_rtr():
        d = _ssh_device("Internet-rtr", "192.168.250.253", DeviceVendor.CISCO, [
            Neighbor.from_cdp("Ethernet1/1", "wan1", "Ethernet1/0", ip_address="192.168.250.2"),
        ])
        engine._apply_routing(d, *collect("internet-rtr_ios.txt", "cisco_ios"))
        return d

    def wan1():
        d = _ssh_device("wan1", "192.168.250.2", DeviceVendor.CISCO, [
            Neighbor.from_cdp("Ethernet1/0", "Internet-rtr", "Ethernet1/1", ip_address="192.168.250.1"),
        ])
        engine._apply_routing(d, *collect("wan1_ios_SYNTHETIC.txt", "cisco_ios"))
        return d

    def wan2():
        d = _ssh_device("wan2", "192.168.250.6", DeviceVendor.ARISTA, [
            Neighbor.from_lldp("Ethernet1", system_name="spine2-1", port_id="Ethernet3",
                               management_address="10.2.0.1"),
        ])
        engine._apply_routing(d, *collect("wan2_eos_SYNTHETIC.txt", "arista_eos"))
        return d

    def wan3():
        d = _ssh_device("wan3", "192.168.250.14", DeviceVendor.JUNIPER, [
            Neighbor.from_lldp("ge-0/0/2", system_name="spine3-1", port_id="Ethernet1",
                               management_address="192.168.253.2"),
        ])
        engine._apply_routing(d, *collect("wan3_junos_SYNTHETIC.txt", "juniper_junos"))
        return d

    def spine2_1():
        return _ssh_device("spine2-1", "10.2.0.1", DeviceVendor.ARISTA, [
            Neighbor.from_lldp("Ethernet3", system_name="wan2", port_id="Ethernet1",
                               management_address="10.2.0.0"),
        ])

    def spine3_1():
        return _ssh_device("spine3-1", "192.168.253.2", DeviceVendor.ARISTA, [
            Neighbor.from_lldp("Ethernet1", system_name="wan3", port_id="ge-0/0/2",
                               management_address="192.168.253.1"),
        ])

    return {
        "192.168.250.253": internet_rtr, "192.168.250.2": wan1, "192.168.250.6": wan2,
        "192.168.250.14": wan3, "10.2.0.1": spine2_1, "192.168.253.2": spine3_1,
    }


def _crawl(routing: bool, tmp_path: Path):
    engine = DiscoveryEngine(verbose=False, routing_neighbors=routing)
    lab = _lab(engine)
    dialed = []

    async def fake_discover(target, domains=None, depth=0, **kw):
        dialed.append(target)
        if target in lab:
            d = lab[target]()
            d.depth = depth
            if not routing:  # what the engine would have collected without the flag
                d.ip_addresses, d.routing_peers = [], []
                d.neighbors = [n for n in d.neighbors
                               if n.protocol in (NeighborProtocol.CDP, NeighborProtocol.LLDP)]
            return d
        return Device(hostname=target, ip_address=target, depth=depth,
                      discovery_success=False, discovery_errors=["unreachable"])

    engine.discover_device = fake_discover
    result = asyncio.run(engine.crawl(seeds=["192.168.250.253"], max_depth=5, output_dir=tmp_path))
    topo = json.loads((tmp_path / "map.json").read_text())
    return result, topo, dialed


def _edges(topo):
    return {
        (a, tuple(c), b)
        for a, node in topo.items()
        for b, peer in node["peers"].items()
        for c in peer["connections"]
    }


def test_crawl_without_routing_misses_site2_and_site3(tmp_path):
    result, topo, _ = _crawl(False, tmp_path)
    assert {d.hostname for d in result.devices} == {"Internet-rtr", "wan1"}


def test_crawl_with_routing_maps_the_lab(tmp_path):
    result, topo, dialed = _crawl(True, tmp_path)

    assert {d.hostname for d in result.devices} == {
        "Internet-rtr", "wan1", "wan2", "wan3", "spine2-1", "spine3-1",
    }
    # Each device dialed once: wan2 is reachable from both internet-rtr
    # (.250.6) and wan1 (.250.18); the second address is claimed by wan2's
    # interface table and never dialed.
    assert sorted(dialed) == sorted(set(dialed))
    assert "192.168.250.18" not in dialed
    assert "10.99.99.1" not in dialed  # wan3's down BGP peer

    edges = _edges(topo)
    # routing-derived links, both directions, remote ports resolved
    assert ("Internet-rtr", ("Eth1/2", "Eth3"), "wan2") in edges
    assert ("wan2", ("Eth3", "Eth1/2"), "Internet-rtr") in edges
    assert ("Internet-rtr", ("Eth1/3", "ge-0/0/3"), "wan3") in edges
    assert ("wan3", ("ge-0/0/3", "Eth1/3"), "Internet-rtr") in edges
    assert ("wan1", ("Eth1/1", "Eth4"), "wan2") in edges
    assert ("wan2", ("Eth4", "Eth1/1"), "wan1") in edges
    # CDP/LLDP links unchanged, and not duplicated by the routing tables
    assert ("Internet-rtr", ("Eth1/1", "Eth1/0"), "wan1") in edges
    assert ("wan3", ("ge-0/0/2", "Eth1"), "spine3-1") in edges
    wan3_spine = [e for e in edges if e[0] == "wan3" and e[2] == "spine3-1"]
    assert len(wan3_spine) == 1  # eBGP to AS65301 on ge-0/0/2.0 suppressed by LLDP

    # peer ip on the map is the device's discovery address, not the link /30
    assert topo["Internet-rtr"]["peers"]["wan2"]["ip"] == "192.168.250.6"

    saved = json.loads((tmp_path / "wan2" / "routing.json").read_text())
    assert {p["peer_ip"] for p in saved["routing_peers"]} == {"192.168.250.5", "192.168.250.17"}


def test_rebuild_from_saved_device_json(tmp_path):
    """`seccart2-discover rebuild` path: map from device.json alone."""
    _crawl(True, tmp_path)
    devices = [Device.from_dict(json.loads(p.read_text())) for p in tmp_path.glob("*/device.json")]
    topo = DiscoveryEngine(verbose=False)._generate_topology_map(devices)
    assert ("Internet-rtr", ("Eth1/2", "Eth3"), "wan2") in _edges(topo)


def test_router_id_fallback_when_link_ip_fails(tmp_path):
    engine = DiscoveryEngine(verbose=False, routing_neighbors=True)
    peer = _ssh_device("r2", "2.2.2.2", DeviceVendor.ARISTA, [])
    peer.ip_addresses = [IpInterfaceAddress("Ethernet1", "10.0.0.1", 31),
                         IpInterfaceAddress("Loopback0", "2.2.2.2", 32)]

    async def fake_discover(target, domains=None, depth=0, **kw):
        if target == "1.1.1.1":
            d = _ssh_device("r1", "1.1.1.1", DeviceVendor.CISCO, [])
            engine._apply_routing(
                d, [IpInterfaceAddress("Ethernet0/0", "10.0.0.0", 31)],
                [RoutingPeer("ospf", "10.0.0.1", local_interface="Ethernet0/0",
                             router_id="2.2.2.2", established=True)],
            )
            return d
        if target == "2.2.2.2":
            return peer
        return Device(hostname=target, ip_address=target, depth=depth,
                      discovery_success=False, discovery_errors=["filtered"])

    engine.discover_device = fake_discover
    result = asyncio.run(engine.crawl(seeds=["1.1.1.1"], max_depth=3, output_dir=tmp_path))
    assert {d.hostname for d in result.devices} == {"r1", "r2"}
    topo = json.loads((tmp_path / "map.json").read_text())
    assert ("r1", ("Eth0/0", "Eth1"), "r2") in _edges(topo)


# =============================================================================
# Fallbacks for advertised addresses that are unreachable from the crawler
# (lab: management is on loopbacks; most link /30s are not routed to it)
# =============================================================================

def _site3(engine, wan3_peers):
    """wan3 seeds; its LLDP neighbor spine3-1 advertises the link .253.2 (unreachable)."""
    spine = _ssh_device("spine3-1", "192.168.255.61", DeviceVendor.ARISTA, [
        Neighbor.from_lldp("Ethernet1", system_name="wan3", port_id="ge-0/0/2",
                           management_address="192.168.253.1"),
    ])
    spine.ip_addresses = [IpInterfaceAddress("Ethernet1", "192.168.253.2", 30),
                          IpInterfaceAddress("Loopback0", "192.168.255.61", 32)]
    dialed = []

    async def fake_discover(target, domains=None, depth=0, **kw):
        dialed.append(target)
        if target == "192.168.255.50":
            d = _ssh_device("wan3", "192.168.255.50", DeviceVendor.JUNIPER, [
                Neighbor.from_lldp("ge-0/0/2", system_name="spine3-1", port_id="Ethernet1",
                                   management_address="192.168.253.2"),
            ])
            engine._apply_routing(d, [IpInterfaceAddress("ge-0/0/2.0", "192.168.253.1", 30)], wan3_peers)
            return d
        if target == "192.168.255.61":
            return spine
        return Device(hostname=target, ip_address=target, depth=depth,
                      discovery_success=False, discovery_errors=["timed out"])

    engine.discover_device = fake_discover
    return dialed


def test_lldp_neighbor_falls_back_to_bgp_router_id(tmp_path):
    engine = DiscoveryEngine(verbose=False, routing_neighbors=True, no_dns=True)
    peers = [RoutingPeer("bgp", "192.168.253.2", router_id="192.168.255.61",
                         remote_as="65301", established=True, source="snmp")]
    dialed = _site3(engine, peers)
    result = asyncio.run(engine.crawl(seeds=["192.168.255.50"], max_depth=2, output_dir=tmp_path))
    assert {d.hostname for d in result.devices} == {"wan3", "spine3-1"}
    assert dialed == ["192.168.255.50", "192.168.253.2", "192.168.255.61"]
    # LLDP covers that link: one edge, from LLDP, not a duplicate BGP one
    edges = _edges(json.loads((tmp_path / "map.json").read_text()))
    assert [e for e in edges if e[0] == "wan3"] == [("wan3", ("ge-0/0/2", "Eth1"), "spine3-1")]


def test_lldp_neighbor_falls_back_to_hosts_file(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("192.168.255.61   spine3-1   # Lab-Site3\n")
    # no router-id available (SSH-collected BGP) and DNS disabled: hosts file only
    engine = DiscoveryEngine(verbose=False, routing_neighbors=True, no_dns=True, hosts_file=hosts)
    peers = [RoutingPeer("bgp", "192.168.253.2", remote_as="65301", established=True)]
    dialed = _site3(engine, peers)
    result = asyncio.run(engine.crawl(seeds=["192.168.255.50"], max_depth=2, output_dir=tmp_path / "out"))
    assert {d.hostname for d in result.devices} == {"wan3", "spine3-1"}
    assert dialed == ["192.168.255.50", "192.168.253.2", "192.168.255.61"]


def test_sessions_to_hosts_round_trip(tmp_path):
    import subprocess
    import sys as _sys
    sessions = tmp_path / "s.yaml"
    sessions.write_text(
        "- folder_name: Lab-Site3-Juniper\n"
        "  sessions:\n"
        "    - {display_name: wan3, host: 192.168.255.50, Vendor: juniper}\n"
        "    - {display_name: spine3-1, host: 192.168.255.61, Vendor: arista}\n"
        "    - {display_name: byname, host: some.host.example, Vendor: arista}\n"
    )
    out = tmp_path / "hosts.txt"
    tool = Path(__file__).parent.parent / "tools" / "sessions_to_hosts.py"
    subprocess.run([_sys.executable, str(tool), str(sessions), "-o", str(out), "--domain", "lab.local"], check=True)
    engine = DiscoveryEngine(verbose=False, hosts_file=out)
    assert engine._resolve_from_hosts("spine3-1") == "192.168.255.61"
    assert engine._resolve_from_hosts("wan3.lab.local") == "192.168.255.50"
    assert engine._resolve_from_hosts("byname") is None


# =============================================================================
# BGP router-id over SSH (summary tables don't carry it; SNMP does)
# Lab: wan1/wan3 reached on link addresses over SSH had router_id None for
# every peer, so spine1-x / spine3-1 (unreachable link IPs) had no fallback.
# =============================================================================

from sc2.scng.discovery.routing import parse_bgp_router_ids  # noqa: E402

IOS_EOS_FILTERED = """\
BGP neighbor is 192.168.250.1,  remote AS 65000, external link
  BGP version 4, remote router ID 192.168.255.1
BGP neighbor is 192.168.251.2,  remote AS 65101, external link
  BGP version 4, remote router ID 192.168.255.111
BGP neighbor is 192.168.251.6,  remote AS 65101, external link
  BGP version 4, remote router ID 0.0.0.0
"""

EOS_UNFILTERED = """\
BGP neighbor is 192.168.250.5, remote AS 65000, external link
  BGP version 4, remote router ID 192.168.255.1, VRF default
  Negotiated BGP version 4
  Last read 00:00:12, last write 00:00:12
  Hold time is 180, keepalive interval is 60 seconds
BGP neighbor is 192.168.252.2, remote AS 65201, external link
  BGP version 4, remote router ID 192.168.255.211, VRF default
"""

JUNOS = """\
Peer: 192.168.250.13+179 AS 65000 Local: 192.168.250.14+51234 AS 65300
  Peer ID: 192.168.255.1      Local ID: 192.168.255.50    Active Holdtime: 90
Peer: 192.168.253.2+50211 AS 65301 Local: 192.168.253.1+179 AS 65300
  Peer ID: 192.168.255.61     Local ID: 192.168.255.50    Active Holdtime: 90
Peer: 10.99.99.1 AS 65999   Local: 10.99.99.2 AS 65300
"""


def test_parse_bgp_router_ids_ios_eos_filtered():
    assert parse_bgp_router_ids(IOS_EOS_FILTERED) == {
        "192.168.250.1": "192.168.255.1",
        "192.168.251.2": "192.168.255.111",   # 0.0.0.0 (not established) dropped
    }


def test_parse_bgp_router_ids_eos_unfiltered():
    assert parse_bgp_router_ids(EOS_UNFILTERED) == {
        "192.168.250.5": "192.168.255.1", "192.168.252.2": "192.168.255.211",
    }


def test_parse_bgp_router_ids_junos():
    assert parse_bgp_router_ids(JUNOS) == {
        "192.168.250.13": "192.168.255.1", "192.168.253.2": "192.168.255.61",
    }


def test_ssh_collection_fills_bgp_router_id():
    cap = load_capture("wan3_junos_SYNTHETIC.txt")
    cap['show bgp neighbor | match "Peer:|Peer ID:" | no-more'] = "admin@wan3> show bgp neighbor\n" + JUNOS
    addrs, peers = collect_routing_ssh(
        lambda c: cap.get(c, "error: syntax error"), "juniper_junos")
    rid = {p.peer_ip: p.router_id for p in peers if p.protocol == "bgp"}
    assert rid["192.168.253.2"] == "192.168.255.61"
    assert rid["192.168.250.13"] == "192.168.255.1"
    assert rid["10.99.99.1"] is None


def test_router_id_command_skipped_without_bgp():
    sent = []

    def exec_fn(cmd):
        sent.append(cmd)
        return {"show ip interface": "r1#show ip interface\nEthernet0/0 is up, line protocol is up\n"
                                     "  Internet address is 10.0.0.1/30\n"}.get(cmd, "% Invalid input")
    collect_routing_ssh(exec_fn, "cisco_ios")
    assert not any("neighbors | include" in c for c in sent)


# =============================================================================
# Address-less LLDP neighbor (Junos 14.x summary LLDP has no mgmt address)
# =============================================================================

from sc2.scng.discovery.routing import fill_neighbor_addresses  # noqa: E402


def test_junos14_lldp_neighbor_gets_address_from_routing_peer(tmp_path):
    engine = DiscoveryEngine(verbose=False, routing_neighbors=True, no_dns=True)
    spine = _ssh_device("spine3-1", "192.168.255.61", DeviceVendor.ARISTA, [])
    dialed = []

    async def fake_discover(target, domains=None, depth=0, **kw):
        dialed.append(target)
        if target == "192.168.255.50":
            d = _ssh_device("wan3", "192.168.255.50", DeviceVendor.JUNIPER, [
                # `show lldp neighbors` (summary): name and port, no address
                Neighbor.from_lldp("ge-0/0/2", system_name="spine3-1", port_id="Ethernet1"),
            ])
            addrs, peers = collect_routing_ssh(_wan3_exec(), "juniper_junos")
            engine._apply_routing(d, addrs, peers)
            return d
        if target == "192.168.255.61":
            return spine
        return Device(hostname=target, ip_address=target, depth=depth,
                      discovery_success=False, discovery_errors=["timed out"])

    engine.discover_device = fake_discover
    result = asyncio.run(engine.crawl(seeds=["192.168.255.50"], max_depth=2, output_dir=tmp_path))
    assert "spine3-1" in {d.hostname for d in result.devices}
    # link address from the BGP peer on ge-0/0/2.0, then its SSH-read router-id
    i = dialed.index("192.168.253.2")
    assert dialed[i + 1] == "192.168.255.61"
    # the other BGP peer (Internet-rtr, no LLDP on that link) is queued as usual
    assert "192.168.250.13" in dialed and "192.168.255.1" in dialed
    edges = _edges(json.loads((tmp_path / "map.json").read_text()))
    assert ("wan3", ("ge-0/0/2", "Eth1"), "spine3-1") in edges


def _wan3_exec():
    cap = load_capture("wan3_junos_SYNTHETIC.txt")
    cap['show bgp neighbor | match "Peer:|Peer ID:" | no-more'] = "admin@wan3> show bgp neighbor\n" + JUNOS
    return lambda c: cap.get(c, "error: syntax error")


def test_fill_neighbor_addresses_never_guesses_on_shared_segment():
    addrs = [IpInterfaceAddress("Vlan10", "10.0.0.1", 24)]
    peers = [RoutingPeer("ospf", "10.0.0.2", local_interface="Vlan10", router_id="2.2.2.2", established=True),
             RoutingPeer("ospf", "10.0.0.3", local_interface="Vlan10", router_id="3.3.3.3", established=True)]
    n = Neighbor.from_lldp("Vlan10", system_name="sw2", port_id="Eth1")
    assert fill_neighbor_addresses([n], peers, addrs, norm) == 0
    assert n.remote_ip is None


def test_fill_neighbor_addresses_keeps_advertised_address():
    addrs = [IpInterfaceAddress("Eth1", "10.0.0.0", 31)]
    peers = [RoutingPeer("bgp", "10.0.0.1", router_id="9.9.9.9", established=True)]
    n = Neighbor.from_lldp("Eth1", system_name="r2", port_id="Eth1", management_address="172.16.0.9")
    assert fill_neighbor_addresses([n], peers, addrs, norm) == 0
    assert n.remote_ip == "172.16.0.9"


# =============================================================================
# Junos advertises its LLDP port ID as an ifIndex ("516" = ge-0/0/2)
# =============================================================================

from sc2.scng.discovery.models import Interface  # noqa: E402


def _site3_pair(wan3_neighbors, wan3_ifaces=()):
    wan3 = _ssh_device("wan3", "192.168.255.50", DeviceVendor.JUNIPER, wan3_neighbors)
    wan3.interfaces = list(wan3_ifaces)
    spine = _ssh_device("spine3-1", "192.168.255.61", DeviceVendor.ARISTA, [
        Neighbor.from_lldp("Ethernet1", system_name="wan3", port_id="516", management_address="192.168.253.1"),
    ])
    return wan3, spine


def test_numeric_port_named_from_peer_reverse_lldp():
    wan3, spine = _site3_pair([Neighbor.from_lldp("ge-0/0/2", system_name="spine3-1", port_id="Ethernet1")])
    topo = DiscoveryEngine(verbose=False)._generate_topology_map([wan3, spine])
    assert topo["spine3-1"]["peers"]["wan3"]["connections"] == [["Eth1", "ge-0/0/2"]]


def test_numeric_port_named_from_peer_iftable():
    wan3, spine = _site3_pair(
        [Neighbor.from_lldp("ge-0/0/2", system_name="spine3-1", port_id="Ethernet1")],
        [Interface(name="ge-0/0/2", if_index=516)],
    )
    topo = DiscoveryEngine(verbose=False)._generate_topology_map([wan3, spine])
    assert topo["spine3-1"]["peers"]["wan3"]["connections"] == [["Eth1", "ge-0/0/2"]]


def test_numeric_port_not_guessed_on_parallel_links():
    wan3, spine = _site3_pair([
        Neighbor.from_lldp("ge-0/0/2", system_name="spine3-1", port_id="Ethernet1"),
        Neighbor.from_lldp("ge-0/0/4", system_name="spine3-1", port_id="Ethernet2"),
    ])
    topo = DiscoveryEngine(verbose=False)._generate_topology_map([wan3, spine])
    assert topo["spine3-1"]["peers"]["wan3"]["connections"] == [["Eth1", "516"]]


def test_map_records_protocol_per_connection(tmp_path):
    _, topo, _ = _crawl(True, tmp_path)
    inet = topo["Internet-rtr"]["peers"]
    assert inet["wan1"]["protocols"] == ["cdp"]
    assert inet["wan2"]["protocols"] == ["bgp"]
    for node in topo.values():
        for peer in node["peers"].values():
            assert len(peer["protocols"]) == len(peer["connections"])
