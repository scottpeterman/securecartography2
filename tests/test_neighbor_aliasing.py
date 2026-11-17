"""Map builder merges a neighbor's name for a device into the device's own node."""

from sc2.scng.discovery.engine import DiscoveryEngine
from sc2.scng.discovery.models import Device, Neighbor, NeighborProtocol


def _nbr(local, remote_dev, remote_if, ip=None):
    return Neighbor(local_interface=local, remote_device=remote_dev, remote_interface=remote_if,
                    remote_ip=ip, protocol=NeighborProtocol.LLDP)


def _map(devices):
    return DiscoveryEngine(verbose=False)._generate_topology_map(devices)


def test_site_suffixed_name_merges_into_bare_sysname():
    agg = Device(hostname="agg469.iad2", sys_name="agg469.iad2", ip_address="10.3.0.1",
                 neighbors=[_nbr("Ethernet1", "c324.iad1", "Ethernet49")])     # no mgmt IP
    c324 = Device(hostname="c324", sys_name="c324", ip_address="10.3.102.22",
                  neighbors=[_nbr("Ethernet49", "agg469.iad2", "Ethernet1")])
    topo = _map([agg, c324])
    assert "c324.iad1" not in topo["agg469.iad2"]["peers"]
    assert "c324" in topo["agg469.iad2"]["peers"]
    assert "agg469.iad2" in topo["c324"]["peers"]


def test_management_ip_resolves_any_name():
    a = Device(hostname="spine1", sys_name="spine1", ip_address="10.0.0.1",
               neighbors=[_nbr("Ethernet1", "old-name-leaf1", "Ethernet49", ip="10.0.0.11")])
    b = Device(hostname="leaf1", sys_name="leaf1", ip_address="10.0.0.11",
               neighbors=[_nbr("Ethernet49", "spine1", "Ethernet1")])
    topo = _map([a, b])
    assert set(topo["spine1"]["peers"]) == {"leaf1"}


def test_same_short_name_at_two_sites_never_merges():
    a = Device(hostname="c101a.iad1", sys_name="c101a.iad1", ip_address="10.1.0.1",
               neighbors=[_nbr("Ethernet1", "c101a.iad2", "Ethernet1")])
    b = Device(hostname="c101a.iad2", sys_name="c101a.iad2", ip_address="10.2.0.1",
               neighbors=[_nbr("Ethernet1", "c101a.iad1", "Ethernet1")])
    topo = _map([a, b])
    assert set(topo["c101a.iad1"]["peers"]) == {"c101a.iad2"}
    assert set(topo["c101a.iad2"]["peers"]) == {"c101a.iad1"}


def test_ambiguous_bare_name_left_alone():
    # Two devices both named "sw1" bare: a neighbor's "sw1.site" can't be pinned to either
    x = Device(hostname="sw1", sys_name="sw1", ip_address="10.9.0.1")
    y = Device(hostname="10.9.0.2", sys_name="sw1", ip_address="10.9.0.2")
    z = Device(hostname="core", sys_name="core", ip_address="10.9.0.3",
               neighbors=[_nbr("Ethernet1", "sw1.site", "Ethernet1")])
    topo = _map([x, y, z])
    assert "sw1.site" in topo["core"]["peers"]


# ---------------------------------------------------------------------------
# Description-named peers and map exclusion
# ---------------------------------------------------------------------------

BCM = "Broadcom Adv. Dual 10G SFP+ Ethernet fw_version:AFW_218.0.169.2"


def test_description_named_nics_stay_separate():
    tor1 = Device(hostname="tor1", sys_name="tor1", ip_address="10.0.0.1", neighbors=[
        Neighbor(local_interface="xe-0/0/19", remote_device=BCM, remote_interface="2c:ea:7f:89:4b:1a",
                 chassis_id="2c:ea:7f:89:4b:18", protocol=NeighborProtocol.LLDP),
        Neighbor(local_interface="xe-0/0/20", remote_device=BCM, remote_interface="2c:ea:7f:89:14:e4",
                 chassis_id="2c:ea:7f:89:14:e2", protocol=NeighborProtocol.LLDP),
        Neighbor(local_interface="xe-0/0/21", remote_device=BCM, remote_interface="2c:ea:7f:89:76:2b",
                 protocol=NeighborProtocol.LLDP),                      # no chassis ID
    ])
    peers = _map([tor1])["tor1"]["peers"]
    assert BCM not in peers
    assert {"2c:ea:7f:89:4b:18", "2c:ea:7f:89:14:e2", f"{BCM} @ tor1:xe-0/0/21"} == set(peers)
    assert peers["2c:ea:7f:89:4b:18"]["platform"] == BCM


def test_excluded_neighbors_kept_off_map_but_not_discovered_devices():
    core = Device(hostname="core1", sys_name="core1", ip_address="10.0.0.1", neighbors=[
        _nbr("Ethernet1", "srv-db01", "eno1"),
        _nbr("Ethernet2", "tor-linux-01", "Ethernet49"),               # name matches, but discovered
        Neighbor(local_interface="Ethernet3", remote_device="PowerEdge R740xd", remote_interface="NIC.1",
                 chassis_id="d0:94:66:00:00:01", remote_description="Dell Inc. iDRAC",
                 protocol=NeighborProtocol.LLDP),
    ])
    core.neighbors[0].remote_description = "Ubuntu 22.04 Linux 5.15"
    tor = Device(hostname="tor-linux-01", sys_name="tor-linux-01", ip_address="10.0.0.2",
                 neighbors=[_nbr("Ethernet49", "core1", "Ethernet2")])
    eng = DiscoveryEngine(verbose=False)

    full = eng._generate_topology_map([core, tor])
    assert {"srv-db01", "tor-linux-01", "d0:94:66:00:00:01"} == set(full["core1"]["peers"])

    pruned = eng._generate_topology_map([core, tor], exclude_patterns=["linux,dell"])
    assert set(pruned["core1"]["peers"]) == {"tor-linux-01"}


def test_rebuild_reads_recorded_excludes(tmp_path):
    (tmp_path / "crawl_options.json").write_text('{"exclude": ["broadcom,linux", "Dell"]}')
    assert DiscoveryEngine.load_map_excludes(tmp_path) == ["broadcom", "linux", "dell"]
    assert DiscoveryEngine.load_map_excludes(tmp_path / "nope") == []


# ---------------------------------------------------------------------------
# Crawl: a device excluded after login (its own sysDescr matches) stays off
# the map, along with the neighbor-advertised name that led to it
# ---------------------------------------------------------------------------

def test_post_login_exclusion_keeps_device_and_its_alias_off_the_map(tmp_path):
    import asyncio
    import json as _json
    from sc2.scng.discovery.models import DeviceVendor

    engine = DiscoveryEngine(verbose=False)
    agg = Device(hostname="agg469.iad2", sys_name="agg469.iad2", ip_address="10.3.0.1",
                 vendor=DeviceVendor.ARISTA, sys_descr="Arista Networks EOS",
                 neighbors=[_nbr("Ethernet1", "c324.iad1", "eth0", ip="10.3.102.22"),
                            _nbr("Ethernet2", "tor1.iad2", "Ethernet49", ip="10.3.0.5")])
    c324 = Device(hostname="c324", sys_name="c324", ip_address="10.3.102.22",
                  vendor=DeviceVendor.LINUX, sys_descr="Linux",
                  neighbors=[_nbr("eth0", "agg469.iad2", "Ethernet1")])
    tor = Device(hostname="tor1.iad2", sys_name="tor1.iad2", ip_address="10.3.0.5",
                 vendor=DeviceVendor.ARISTA, sys_descr="Arista Networks EOS",
                 neighbors=[_nbr("Ethernet49", "agg469.iad2", "Ethernet2")])
    by_target = {"10.3.0.1": agg, "c324.iad1": c324, "10.3.102.22": c324,
                 "tor1.iad2": tor, "10.3.0.5": tor}

    async def fake_discover(target, domains=None, depth=0, **kw):
        d = by_target.get(target)
        if d is None:
            return Device(hostname=target, ip_address=target, depth=depth,
                          discovery_success=False, discovery_errors=["filtered"])
        d.depth = depth
        return d

    engine.discover_device = fake_discover
    result = asyncio.run(engine.crawl(seeds=["10.3.0.1"], max_depth=3,
                                      exclude_patterns=["linux"], output_dir=tmp_path))
    assert {d.hostname for d in result.devices} == {"agg469.iad2", "tor1.iad2"}
    assert result.excluded == 1

    topo = _json.loads((tmp_path / "map.json").read_text())
    assert "c324" not in topo
    assert set(topo["agg469.iad2"]["peers"]) == {"tor1.iad2"}          # no c324.iad1 placeholder

    opts = _json.loads((tmp_path / "crawl_options.json").read_text())
    assert "c324" in opts["excluded_devices"] and "10.3.102.22" in opts["excluded_devices"]

    # Rebuild from disk honors the recorded exclusions too
    rebuilt = engine._generate_topology_map(
        [agg, tor], exclude_patterns=DiscoveryEngine.load_map_excludes(tmp_path),
        excluded_devices=DiscoveryEngine.load_excluded_devices(tmp_path))
    assert set(rebuilt["agg469.iad2"]["peers"]) == {"tor1.iad2"}


def test_map_keeps_raw_advertised_strings():
    sw = Device(hostname="tor1", sys_name="tor1", ip_address="10.0.0.1", neighbors=[
        Neighbor(local_interface="Ethernet5", remote_device="AMI04421A1C6D19", remote_interface="eth0",
                 remote_description="Dell Inc. iDRAC9 Linux 4.19", protocol=NeighborProtocol.LLDP)])
    peer = _map([sw])["tor1"]["peers"]["AMI04421A1C6D19"]
    assert peer["advertised"] == {"name": "AMI04421A1C6D19", "description": "Dell Inc. iDRAC9 Linux 4.19"}


def test_crawl_keeps_pattern_matched_neighbor_off_live_and_final_map(tmp_path):
    """k131.iad1 advertises Debian GNU/Linux: never dialed, never drawn."""
    import asyncio
    import json as _json
    from sc2.scng.discovery.models import DeviceVendor

    engine = DiscoveryEngine(verbose=False)
    qfx = Device(hostname="qfx.iad1", sys_name="qfx.iad1", ip_address="10.1.0.1",
                 vendor=DeviceVendor.JUNIPER, sys_descr="Juniper Networks qfx5100",
                 neighbors=[
                     Neighbor(local_interface="xe-0/0/31", remote_device="k131.iad1",
                              remote_interface="eno1", remote_ip="10.1.1.56",
                              remote_description="Debian GNU/Linux 11 (bullseye) Linux 5.15.35-1-pve",
                              protocol=NeighborProtocol.LLDP),
                     _nbr("xe-0/0/48", "tor2.iad1", "Ethernet49", ip="10.1.0.2"),
                 ])
    tor = Device(hostname="tor2.iad1", sys_name="tor2.iad1", ip_address="10.1.0.2",
                 vendor=DeviceVendor.ARISTA, sys_descr="Arista Networks EOS",
                 neighbors=[_nbr("Ethernet49", "qfx.iad1", "xe-0/0/48")])
    dialed = []

    async def fake_discover(target, domains=None, depth=0, **kw):
        dialed.append(target)
        d = {"10.1.0.1": qfx, "tor2.iad1": tor, "10.1.0.2": tor}.get(target)
        if d is None:
            return Device(hostname=target, ip_address=target, depth=depth,
                          discovery_success=False, discovery_errors=["filtered"])
        d.depth = depth
        return d

    live = []
    engine.events.topology_updated = lambda topo, **kw: live.append(topo)
    engine.discover_device = fake_discover
    asyncio.run(engine.crawl(seeds=["10.1.0.1"], max_depth=3,
                             exclude_patterns=["broadcom,linux,dell"], output_dir=tmp_path))

    assert not any("k131" in t or "10.1.1.56" in t for t in dialed)
    final = _json.loads((tmp_path / "map.json").read_text())
    assert set(final["qfx.iad1"]["peers"]) == {"tor2.iad1"}
    assert live and all("k131.iad1" not in t["qfx.iad1"]["peers"] for t in live if "qfx.iad1" in t)
