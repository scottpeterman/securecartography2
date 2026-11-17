"""
MAC table parsing and the attached-devices report.

Fixtures in tests/fixtures/mactable/*_SYNTHETIC.txt are hand-built in each
platform's documented layout; replace them with real captures when available.
"""

import csv
import json
from pathlib import Path

import pytest

from sc2.scng.audit.attached import build_attached_report, collect_attached
from sc2.scng.audit.mactable import (
    bundle_members,
    is_cli_error,
    normalize_ifname,
    normalize_mac,
    parse_mac_table,
)

FIX = Path(__file__).parent / "fixtures" / "mactable"


def _parse(name):
    return parse_mac_table((FIX / name).read_text())


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_ios_xe_parses_unicast_and_drops_cpu():
    entries = _parse("ios_xe_SYNTHETIC.txt")
    assert len(entries) == 15
    roku = next(e for e in entries if e.mac == "b0:a7:37:00:00:01")
    assert (roku.vlan, roku.port, roku.entry_type) == ("10", "Gi1/0/5", "DYNAMIC")
    assert not any(e.port == "CPU" for e in entries)


def test_old_ios_mac_first_layout():
    entries = _parse("ios_old_SYNTHETIC.txt")
    assert [(e.mac, e.vlan, e.port) for e in entries] == [
        ("00:50:79:66:68:00", "1", "FastEthernet0/5"),
        ("b0:a7:37:00:00:02", "10", "FastEthernet0/6"),
    ]


def test_nxos_skips_peer_link_and_sup():
    entries = _parse("nxos_SYNTHETIC.txt")
    assert [(e.vlan, e.port) for e in entries] == [("10", "Eth1/5"), ("20", "Po101")]


def test_eos_skips_vxlan_and_handles_last_move():
    entries = _parse("eos_SYNTHETIC.txt")
    assert [(e.mac, e.port) for e in entries] == [
        ("00:50:79:66:68:00", "Et5"),
        ("b0:a7:37:00:00:04", "Po10"),
    ]


def test_junos_els():
    entries = _parse("junos_els_SYNTHETIC.txt")
    assert [(e.vlan, e.port, e.entry_type) for e in entries] == [
        ("v100", "ge-0/0/5.0", "D"),
        ("v100", "ae0.0", "D"),
    ]


def test_junos_non_els_skips_flood():
    entries = _parse("junos_nonels_SYNTHETIC.txt")
    assert [(e.port, e.entry_type) for e in entries] == [
        ("ge-0/0/5.0", "Learn"),
        ("ge-0/0/6.0", "Static"),
    ]


@pytest.mark.parametrize("raw,expected", [
    ("GigabitEthernet1/0/5", "gi1/0/5"),
    ("Gig 1/0/5", "gi1/0/5"),
    ("Gi1/0/5", "gi1/0/5"),
    ("Ethernet5", "et5"),
    ("Et5", "et5"),
    ("Eth1/5", "et1/5"),
    ("Port-channel10", "po10"),
    ("Po10", "po10"),
    ("TenGigabitEthernet1/1/1", "te1/1/1"),
    ("ge-0/0/5.0", "ge-0/0/5"),
    ("ae0.0", "ae0"),
])
def test_normalize_ifname(raw, expected):
    assert normalize_ifname(raw) == expected


def test_normalize_mac_formats():
    assert normalize_mac("B0A7.3700.0001") == "b0:a7:37:00:00:01"
    assert normalize_mac("b0-a7-37-00-00-01") == "b0:a7:37:00:00:01"
    assert normalize_mac("nope") is None


def test_cli_error_detection():
    assert is_cli_error("show mac address-table\n         ^\n% Invalid input detected at '^' marker.")
    assert is_cli_error("\nerror: syntax error, expecting <command>: ethernet-switching")
    assert not is_cli_error((FIX / "ios_xe_SYNTHETIC.txt").read_text())


def test_bundle_members_ios_and_junos():
    ios = "interface GigabitEthernet1/0/47\n channel-group 1 mode active\n!\ninterface Gi1/0/46\n!\n"
    assert bundle_members(ios) == {"gi1/0/47": "po1"}
    junos = (
        "interfaces {\n"
        "    ge-0/0/46 {\n"
        "        ether-options {\n"
        "            802.3ad ae0;\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert bundle_members(junos) == {"ge-0/0/46": "ae0"}


# ---------------------------------------------------------------------------
# Report over a small store map
# ---------------------------------------------------------------------------

def _device(hostname, ip, vendor, **extra):
    d = {"hostname": hostname, "ip_address": ip, "sys_name": hostname, "vendor": vendor,
         "interfaces": [], "neighbors": [], "arp_table": {}, "discovery_success": True}
    d.update(extra)
    return d


@pytest.fixture
def store_map(tmp_path):
    root = tmp_path / "store233"
    sw1 = root / "store-sw1"
    rtr = root / "store-rtr"
    sw2 = root / "store-sw2"
    for f in (sw1, rtr, sw2):
        f.mkdir(parents=True)

    (sw1 / "device.json").write_text(json.dumps(_device(
        "store-sw1", "10.1.0.2", "cisco",
        neighbors=[
            {"local_interface": "GigabitEthernet1/0/48", "remote_device": "store-rtr.corp.example",
             "remote_ip": "10.1.0.1", "protocol": "cdp"},
            {"local_interface": "Gi1/0/47", "remote_device": "store-sw2", "protocol": "lldp"},
            {"local_interface": "Gi1/0/3", "remote_device": "SEP0004F2AA0001",
             "remote_platform": "Polycom VVX", "protocol": "lldp"},
        ],
    )))
    (sw1 / "config.txt").write_text(
        "interface GigabitEthernet1/0/47\n channel-group 1 mode active\n!\n"
    )
    (sw1 / "mac_table.txt").write_text((FIX / "ios_xe_SYNTHETIC.txt").read_text())

    (rtr / "device.json").write_text(json.dumps(_device(
        "store-rtr", "10.1.0.1", "cisco",
        interfaces=[{"name": "Gi0/0/1", "mac_address": "00:50:79:66:68:01"}],
        arp_table={"b0:a7:37:00:00:01": "10.1.10.50", "ac:cc:8e:00:00:01": "10.1.20.11"},
        enrichment={"ssh": {"status": "ok", "mac_table_file": None}},
    )))
    (sw2 / "device.json").write_text(json.dumps(_device("store-sw2", "10.1.0.3", "arista")))
    return root


def test_attached_excludes_infrastructure(store_map):
    r = collect_attached(str(store_map))
    ports = {e.port for e in r.entries}
    assert "Gi1/0/48" not in ports            # CDP link to the router
    assert "Po1" not in ports                 # bundle whose member links to sw2
    assert "Gi1/0/9" not in ports             # router's own MAC on an access port
    assert r.infra_macs_excluded == 1
    assert r.switches_with_tables == ["store-sw1"]
    assert r.switches_missing_tables == ["store-sw2"]   # rtr was tried, has no table


def test_attached_vendor_category_and_arp(store_map):
    r = collect_attached(str(store_map))
    by_mac = {e.mac: e for e in r.entries}
    roku = by_mac["b0:a7:37:00:00:01"]
    assert roku.category == "Streaming / TV"
    assert (roku.ip, roku.arp_source) == ("10.1.10.50", "store-rtr")
    assert by_mac["00:d9:d1:11:22:33"].category == "Gaming"
    assert by_mac["ac:cc:8e:00:00:01"].category == "Camera"
    assert by_mac["7a:11:22:33:44:55"].flags == ["software-mac"]


def test_attached_phone_port_kept_with_neighbor_note(store_map):
    r = collect_attached(str(store_map))
    phone_port = [e for e in r.entries if e.port == "Gi1/0/3"]
    assert {e.mac for e in phone_port} == {"00:04:f2:aa:00:01", "dc:a6:32:00:00:09"}
    assert all("SEP0004F2AA0001" in e.neighbor for e in phone_port)
    assert all("multi-mac" not in e.flags for e in phone_port)


def test_attached_flags_unmanaged_switch(store_map):
    r = collect_attached(str(store_map))
    assert r.multi_mac_ports() == [("store-sw1", "Gi1/0/10", 5)]


def test_build_writes_html_and_csv(store_map):
    r = build_attached_report(str(store_map))
    html = Path(r.html_path).read_text()
    assert "Attached Devices - store233" in html
    assert "store-sw2" in html                # missing-table warning
    with open(r.csv_path) as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(r.entries)
    assert {"switch", "port", "mac", "vendor", "category", "ip"} <= set(rows[0])


# ---------------------------------------------------------------------------
# Collector command fallback
# ---------------------------------------------------------------------------

class _FakeClient:
    def __init__(self, replies):
        self.replies = replies
        self.sent = []

    def execute_command(self, cmd, timeout=None):
        self.sent.append(cmd)
        return self.replies.get(cmd, "")


def _collector():
    from sc2.scng.audit.collector import AuditCollector
    return AuditCollector.__new__(AuditCollector)


def test_collect_mac_table_falls_back_on_old_ios():
    c = _collector()
    c.timeout = 5
    client = _FakeClient({
        "show mac address-table": "show mac address-table\n         ^\n% Invalid input detected at '^' marker.",
        "show mac-address-table": (FIX / "ios_old_SYNTHETIC.txt").read_text(),
    })
    out = c._collect_mac_table(client, "cisco")
    assert client.sent == ["show mac address-table", "show mac-address-table"]
    assert "FastEthernet0/5" in out


def test_collect_mac_table_router_and_unsupported_vendor():
    c = _collector()
    c.timeout = 5
    rejected = _FakeClient({"show ethernet-switching table | no-more":
                            "error: syntax error, expecting <command>: ethernet-switching"})
    assert c._collect_mac_table(rejected, "juniper") is None
    unsupported = _FakeClient({})
    assert c._collect_mac_table(unsupported, "paloalto") is None
    assert unsupported.sent == []


# ---------------------------------------------------------------------------
# ARP over SSH
# ---------------------------------------------------------------------------

from sc2.scng.audit.mactable import parse_arp_table


@pytest.mark.parametrize("name,expected", [
    ("arp_ios_SYNTHETIC.txt", {
        "aa:bb:cc:00:01:00": "10.1.10.1",
        "b0:a7:37:00:00:01": "10.1.10.50",
        "ac:cc:8e:00:00:01": "10.1.20.11",
    }),
    ("arp_nxos_SYNTHETIC.txt", {
        "b0:a7:37:00:00:01": "10.1.10.50",
        "ac:cc:8e:00:00:01": "10.1.20.11",
        "00:50:79:66:68:10": "172.16.0.5",
    }),
    ("arp_eos_SYNTHETIC.txt", {
        "b0:a7:37:00:00:01": "10.1.10.50",
        "00:50:79:66:69:00": "10.1.10.99",
        "00:50:79:66:69:01": "192.168.99.1",
    }),
    ("arp_junos_SYNTHETIC.txt", {
        "b0:a7:37:00:00:01": "10.1.10.50",
        "ac:cc:8e:00:00:01": "10.1.20.11",
    }),
])
def test_parse_arp_formats(name, expected):
    assert parse_arp_table((FIX / name).read_text()) == expected


def test_collect_arp_falls_back_when_vrf_all_unsupported():
    c = _collector()
    c.timeout = 5
    client = _FakeClient({
        "show ip arp vrf all": "% IP routing table all does not exist",
        "show ip arp": (FIX / "arp_ios_SYNTHETIC.txt").read_text(),
    })
    out = c._collect_arp_table(client, "cisco")
    assert client.sent == ["show ip arp vrf all", "show ip arp"]
    assert len(parse_arp_table(out)) == 3


def test_collect_arp_prefers_vrf_all_when_it_returns_entries():
    c = _collector()
    c.timeout = 5
    client = _FakeClient({"show ip arp vrf all": (FIX / "arp_eos_SYNTHETIC.txt").read_text()})
    out = c._collect_arp_table(client, "arista")
    assert client.sent == ["show ip arp vrf all"]
    assert "192.168.99.1" in out


def test_collect_arp_empty_table_kept():
    c = _collector()
    c.timeout = 5
    empty = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
    client = _FakeClient({"show ip arp vrf all": "% Invalid input detected at '^' marker.",
                          "show ip arp": empty})
    assert c._collect_arp_table(client, "cisco") == empty


def test_attached_uses_ssh_arp_file(store_map):
    # Router reached via jump host: no SNMP ARP in device.json, only arp_table.txt
    rtr_json = store_map / "store-rtr" / "device.json"
    dev = json.loads(rtr_json.read_text())
    dev["arp_table"] = {}
    rtr_json.write_text(json.dumps(dev))
    (store_map / "store-rtr" / "arp_table.txt").write_text((FIX / "arp_ios_SYNTHETIC.txt").read_text())
    r = collect_attached(str(store_map))
    roku = next(e for e in r.entries if e.mac == "b0:a7:37:00:00:01")
    assert (roku.ip, roku.arp_source) == ("10.1.10.50", "store-rtr")


def test_enrich_ssh_pass_merges_arp_keeping_snmp():
    import asyncio
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace
    from sc2.scng.audit.collector import DeviceAuditResult
    from sc2.scng.audit.enrich import DiscoveryEnricher
    from sc2.scng.discovery.models import Device

    device = Device(hostname="store-rtr", ip_address="10.1.0.1",
                    arp_table={"b0:a7:37:00:00:01": "10.9.9.9"})   # SNMP entry

    class FakeAudit:
        def _ssh_credential_names(self, preferred=None):
            return ["lab"]

        def _audit_device(self, **kw):
            return DeviceAuditResult(
                hostname="store-rtr", ip_address="10.1.0.1", vendor="cisco", success=True,
                credential_used="lab", arp_table_file="arp_table.txt",
                arp_table=parse_arp_table((FIX / "arp_ios_SYNTHETIC.txt").read_text()),
            )

    enricher = DiscoveryEnricher(vault=None)
    engine = SimpleNamespace(_executor=ThreadPoolExecutor(1))
    record = asyncio.run(enricher._ssh_pass(engine, FakeAudit(), Path("."), device, None))
    assert record["arp_entries"] == 3 and record["arp_added"] == 2
    assert device.arp_table["b0:a7:37:00:00:01"] == "10.9.9.9"      # SNMP kept
    assert device.arp_table["ac:cc:8e:00:00:01"] == "10.1.20.11"     # SSH added


def test_trunked_server_not_flagged_multi_mac(tmp_path):
    root = tmp_path / "dc"
    tor = root / "tor1"
    tor.mkdir(parents=True)
    (tor / "device.json").write_text(json.dumps(_device("tor1", "10.0.0.1", "juniper")))
    vlans = ["kentik", "kentik-pub", "storage", "backup", "mgmt"]
    (tor / "mac_table.txt").write_text("\n".join(
        f"   {v:<18} f8:f2:1e:2c:f9:b9   D   -   xe-0/0/41.0   0   0" for v in vlans
    ))
    r = collect_attached(str(root))
    assert len(r.entries) == 5                       # one row per VLAN
    assert {e.port_mac_count for e in r.entries} == {1}
    assert r.multi_mac_ports() == []
    assert r.unique_macs == 1


def test_known_local_prefixes_named_not_generic():
    from sc2.scng.audit.attached import VendorLookup
    v = VendorLookup(oui_dir=Path("/nonexistent"))
    assert v.lookup("52:54:00:12:34:56") == ("QEMU/KVM virtual NIC", "Virtual machine")
    assert v.lookup("02:42:ac:11:00:02") == ("Docker container", "Container")
    assert v.lookup("0a:58:0a:80:00:05")[1] == "Container"
    assert v.lookup("da:a1:19:00:00:01")[1] == "Software-defined MAC"


def test_datacenter_vendors_categorized():
    from sc2.scng.audit.attached import VendorLookup
    v = VendorLookup(oui_dir=Path("/nonexistent"))
    cats = {k: v.lookup(m)[1] for k, m in {
        "supermicro": "ac:1f:6b:00:00:01", "mellanox": "0c:42:a1:00:00:01",
        "arista": "fc:59:c0:00:00:01", "juniper": "e4:f2:7c:00:00:01",
    }.items()}
    assert cats == {"supermicro": "Server", "mellanox": "Server NIC",
                    "arista": "Network gear", "juniper": "Network gear"}


@pytest.mark.parametrize("vendor,category", [
    ("APC by Schneider Electric", "PDU / UPS"),
    ("Arista Network, Inc.", "Network gear"),
    ("Arista Networks", "Network gear"),
    ("Nokia", "Network gear"),
    ("HGST a Western Digital Company", "Storage"),
    ("Celestica Platform and Cloud Solution Management", "Network gear"),
    ("Routerboard.com", "Consumer / prosumer network gear"),
    ("Cisco-Linksys, LLC", "Consumer network gear"),
])
def test_category_rules_for_registry_names(vendor, category):
    from sc2.scng.audit.attached import CATEGORY_RULES
    low = vendor.lower()
    assert next(cat for key, cat in CATEGORY_RULES if key in low) == category


def test_switch_mac_rows_marks_instead_of_dropping(store_map):
    from sc2.scng.audit.attached import switch_mac_rows
    out = switch_mac_rows(str(store_map), "store-sw1")
    rows = out["rows"]
    assert len(rows) == 15                                   # every unicast entry, nothing dropped
    by_port = {}
    for r in rows:
        by_port.setdefault(r["port"], []).append(r)
    assert all(r["uplink"] for r in by_port["Gi1/0/48"] + by_port["Po1"])
    assert not any(r["uplink"] for r in by_port["Gi1/0/5"])
    roku = by_port["Gi1/0/5"][0]
    assert (roku["vendor"].startswith("Roku"), roku["ip"], roku["arp_source"]) == (True, "10.1.10.50", "store-rtr")
    assert by_port["Gi1/0/9"][0]["note"] == "mapped device store-rtr"   # router's own MAC
    assert "SEP0004F2AA0001" in by_port["Gi1/0/3"][0]["note"]
    assert by_port["Gi1/0/10"][0]["port_macs"] == 5
    assert [r["uplink"] for r in rows] == sorted(r["uplink"] for r in rows)   # uplinks last
