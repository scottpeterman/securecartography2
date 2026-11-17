#!/usr/bin/env python3
"""
tools/make_attached_demo.py - synthetic retail map for the attached-devices report.

Builds a company-free, three-store retail chain as a discovery output folder
(device.json, config.txt, mac_table.txt, arp_table.txt per device, plus
map.json), then runs the real `sc2.scng.audit attached` report over it.

    python tools/make_attached_demo.py                  # -> examples/attached_demo
    python tools/make_attached_demo.py --out /tmp/demo
    python -m sc2.scng.audit attached examples/attached_demo

Every store is a different platform, so the demo exercises each parser and
join path the report has:

  store 0142  Cisco ISR + two Catalyst access switches (IOS-XE), Po1 between
              the switches; ARP from the router's SNMP table in device.json
  store 0217  Juniper SRX + EX2300 (ELS, VLAN names), ae0 uplink; ARP from
              the SRX over SSH (arp_table.txt, Junos format)
  store 0388  Arista L3 access switch with SVIs, `show ip arp vrf all`;
              WAN CPE neighbor that is not in the map

What it should find: POS terminals, cameras (including an off-standard
brand), phones with a PC daisy-chained behind them, a Roku on a display, a
game console in a break room, a consumer router and an unmanaged switch with
several devices behind them, a rogue Ubiquiti AP, a Raspberry Pi, a
phone's private (software-defined) MAC and one OUI nobody registered.

MACs use real IEEE OUIs (resolved offline by netaddr) with made-up lower
halves. Hostnames, IPs (RFC 1918) and the example.com domain are fictional.
"""

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from sc2.scng.discovery.engine import DiscoveryEngine  # noqa: E402
from sc2.scng.discovery.models import (  # noqa: E402
    Device, DeviceVendor, Interface, Neighbor, NeighborProtocol,
)
from sc2.scng.audit.mactable import parse_mac_table, parse_arp_table  # noqa: E402
from sc2.scng.audit.attached import collect_attached, render_html, write_csv  # noqa: E402

DOMAIN = "example.com"

# Real OUIs (IEEE MA-L) -> resolved vendor at report time.
OUI = {
    "cisco": "e8:0a:b9", "juniper": "e4:f2:7c", "arista": "fc:59:c0",
    "roku": "34:5e:08", "sony": "f4:64:12", "nintendo": "60:1a:c7",
    "axis": "b8:a4:4f", "hikvision": "0c:75:d2", "hanwha": "e4:30:22",
    "ingenico": "54:7f:54", "verifone": "00:0b:4f", "zebra": "90:75:de",
    "honeywell": "00:20:3d", "polycom": "64:16:7f", "yealink": "44:db:d2",
    "raspberrypi": "dc:a6:32", "espressif": "10:06:1c", "tplink": "68:dd:b7",
    "netgear": "9c:c9:eb", "apple": "60:fd:a6", "dell": "d0:43:1e",
    "lenovo": "50:16:f4", "brother": "00:80:77", "epson": "a4:d7:3c",
    "ubiquiti": "f0:9f:c2", "samsung": "64:1b:2f", "intel": "e4:c7:67",
    # Unassigned in the IEEE registry (checked when the demo is built)
    "unregistered": "00:3f:ac",
    # Locally administered: what a phone's private Wi-Fi MAC looks like
    "randomized": "da:a1:19",
}

_serial = {}


def mac(kind: str) -> str:
    """Next MAC for a vendor kind: real OUI + a counter."""
    n = _serial[kind] = _serial.get(kind, 0) + 1
    tail = 0x100000 + n * 0x111
    return f"{OUI[kind]}:{(tail >> 16) & 0xff:02x}:{(tail >> 8) & 0xff:02x}:{tail & 0xff:02x}"


def cisco_dotted(m: str) -> str:
    h = m.replace(":", "")
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}"


# =============================================================================
# Store builders - each returns (devices, files, arp) for write_store()
# =============================================================================

class Store:
    def __init__(self, number: str, subnet: int):
        self.number = number
        self.net = f"10.{subnet}"
        self.devices = {}          # hostname -> Device
        self.files = {}            # hostname -> {filename: text}
        self.endpoints = []        # (switch, port, vlan, mac, ip or None)
        self.links = []            # (a, a_port, b, b_port)

    def name(self, role: str) -> str:
        return f"{role}-s{self.number}"

    def add_endpoint(self, switch, port, vlan, kind, host_octets=None):
        m = mac(kind)
        ip = f"{self.net}.{host_octets}" if host_octets else None
        self.endpoints.append((switch, port, vlan, m, ip))
        return m

    def device(self, role, ip_host, vendor, model, os_version, platform, **kw):
        host = self.name(role)
        d = Device(
            hostname=host, ip_address=f"{self.net}.0.{ip_host}", sys_name=host,
            fqdn=f"{host}.{DOMAIN}", vendor=vendor, model=model,
            os_version=os_version, sys_descr=platform,
            sys_location=f"Store {self.number}", **kw,
        )
        self.devices[host] = d
        self.files[host] = {}
        return d

    def link(self, a, a_port, b, b_port, proto=NeighborProtocol.LLDP):
        """Symmetric neighbor entries between two devices in the map."""
        da, db = self.devices[a], self.devices[b]
        da.neighbors.append(Neighbor(local_interface=a_port, remote_device=f"{b}.{DOMAIN}",
                                     remote_interface=b_port, remote_ip=db.ip_address,
                                     remote_platform=db.model, protocol=proto))
        db.neighbors.append(Neighbor(local_interface=b_port, remote_device=f"{a}.{DOMAIN}",
                                     remote_interface=a_port, remote_ip=da.ip_address,
                                     remote_platform=da.model, protocol=proto))
        self.links.append((a, a_port, b, b_port))


def routed_only(d: Device, arp_file: bool) -> None:
    """Enrichment record of a router: SSH ok, MAC table command rejected."""
    d.enrichment = {"ssh": {"status": "ok", "config_file": "config.txt",
                            "mac_table_file": None, "mac_table_entries": 0,
                            "arp_table_file": "arp_table.txt" if arp_file else None}}


def store_0142() -> Store:
    """Cisco: ISR router, two Catalyst access switches bundled on Po1."""
    s = Store("0142", 142)
    rtr = s.device("rtr", 1, DeviceVendor.CISCO, "ISR4331", "17.9.5",
                   "Cisco IOS XE Software, ISR4300")
    routed_only(rtr, arp_file=False)
    rtr.interfaces.append(Interface(name="Gi0/0/1", mac_address=mac("cisco"),
                                    ip_address=f"{s.net}.0.1"))
    s.device("sw1", 2, DeviceVendor.CISCO, "C9300-48P", "17.9.5",
             "Cisco IOS XE Software, Catalyst L3 Switch")
    s.device("sw2", 3, DeviceVendor.CISCO, "C9200L-24P-4G", "17.9.5",
             "Cisco IOS XE Software, Catalyst L3 Switch")
    sw1, sw2 = s.name("sw1"), s.name("sw2")
    s.link(sw1, "GigabitEthernet1/0/48", s.name("rtr"), "GigabitEthernet0/0/1", NeighborProtocol.CDP)
    s.link(sw1, "GigabitEthernet1/0/47", sw2, "GigabitEthernet1/1/1", NeighborProtocol.CDP)
    s.link(sw1, "GigabitEthernet1/0/46", sw2, "GigabitEthernet1/1/2", NeighborProtocol.CDP)
    s.files[sw1]["config.txt"] = (
        "hostname sw1-s0142\n!\ninterface GigabitEthernet1/0/46\n channel-group 1 mode active\n!\n"
        "interface GigabitEthernet1/0/47\n channel-group 1 mode active\n!\n"
        "interface Port-channel1\n switchport mode trunk\n!\nend\n")
    s.files[sw2]["config.txt"] = (
        "hostname sw2-s0142\n!\ninterface GigabitEthernet1/1/1\n channel-group 1 mode active\n!\n"
        "interface GigabitEthernet1/1/2\n channel-group 1 mode active\n!\n"
        "interface Port-channel1\n switchport mode trunk\n!\nend\n")

    # Sales floor (sw1)
    s.add_endpoint(sw1, "Gi1/0/1", 10, "ingenico", "10.21")
    s.add_endpoint(sw1, "Gi1/0/2", 10, "ingenico", "10.22")
    s.add_endpoint(sw1, "Gi1/0/3", 10, "verifone", "10.23")
    s.add_endpoint(sw1, "Gi1/0/5", 10, "dell", "10.31")
    s.add_endpoint(sw1, "Gi1/0/6", 10, "dell", "10.32")
    s.add_endpoint(sw1, "Gi1/0/7", 10, "zebra", "10.41")
    s.add_endpoint(sw1, "Gi1/0/8", 10, "honeywell", "10.42")
    phone = s.add_endpoint(sw1, "Gi1/0/12", 30, "polycom", "30.12")
    s.add_endpoint(sw1, "Gi1/0/12", 20, "lenovo", "20.12")          # PC behind the phone
    s.devices[sw1].neighbors.append(Neighbor(
        local_interface="GigabitEthernet1/0/12", remote_device="SEP" + phone.replace(":", "").upper(),
        remote_interface="Port 1", remote_platform="Polycom VVX 450", protocol=NeighborProtocol.LLDP))
    for port, host in (("Gi1/0/14", "40.11"), ("Gi1/0/15", "40.12"), ("Gi1/0/16", "40.13")):
        s.add_endpoint(sw1, port, 40, "axis", host)
    s.add_endpoint(sw1, "Gi1/0/20", 20, "roku", "20.50")             # display wall
    s.add_endpoint(sw1, "Gi1/0/31", 20, "sony", "20.61")             # break room
    # Under the register: a TP-Link unmanaged switch with a household behind it
    s.add_endpoint(sw1, "Gi1/0/36", 20, "tplink", None)
    s.add_endpoint(sw1, "Gi1/0/36", 20, "nintendo", "20.71")
    s.add_endpoint(sw1, "Gi1/0/36", 20, "apple", "20.72")
    s.add_endpoint(sw1, "Gi1/0/36", 20, "randomized", "20.73")
    s.add_endpoint(sw1, "Gi1/0/36", 20, "espressif", "20.74")
    # Back office (sw2)
    s.add_endpoint(sw2, "Gi1/0/1", 20, "dell", "20.81")
    s.add_endpoint(sw2, "Gi1/0/2", 20, "brother", "20.82")
    s.add_endpoint(sw2, "Gi1/0/9", 40, "hikvision", "40.21")         # not the camera standard
    s.add_endpoint(sw2, "Gi1/0/17", 20, "raspberrypi", "20.91")
    s.add_endpoint(sw2, "Gi1/0/22", 20, "unregistered", None)

    # MAC tables (IOS-XE layout); uplinks carry everything learned beyond them
    for sw, uplink in ((sw1, "Gi1/0/48"), (sw2, "Po1")):
        lines = ["          Mac Address Table", "-" * 43, "",
                 "Vlan    Mac Address       Type        Ports",
                 "----    -----------       --------    -----",
                 " All    0100.0ccc.cccc    STATIC      CPU"]
        for (esw, port, vlan, m, _) in s.endpoints:
            out_port = port if esw == sw else ("Po1" if sw == sw1 else uplink)
            lines.append(f"{vlan:>4}    {cisco_dotted(m)}    DYNAMIC     {out_port}")
        lines.append(f"  10    {cisco_dotted(rtr.interfaces[0].mac_address)}    DYNAMIC     {uplink}")
        lines.append(f"Total Mac Addresses for this criterion: {len(lines) - 6}")
        s.files[sw]["mac_table.txt"] = "\n".join(lines) + "\n"

    # Router ARP via SNMP -> device.json arp_table
    rtr.arp_table = {m: ip for (_, _, _, m, ip) in s.endpoints if ip}
    return s


def store_0217() -> Store:
    """Juniper: SRX firewall/router, EX2300 access switch on ae0."""
    s = Store("0217", 217)
    s.device("fw", 1, DeviceVendor.JUNIPER, "SRX345", "22.4R3",
             "Juniper Networks, Inc. srx345 internet router, kernel JUNOS 22.4R3")
    s.device("ex", 2, DeviceVendor.JUNIPER, "EX2300-48P", "22.4R3",
             "Juniper Networks, Inc. ex2300-48p Ethernet Switch, kernel JUNOS 22.4R3")
    fw, ex = s.name("fw"), s.name("ex")
    routed_only(s.devices[fw], arp_file=True)
    s.link(ex, "ge-0/1/0", fw, "ge-0/0/14")
    s.link(ex, "ge-0/1/1", fw, "ge-0/0/15")
    s.files[ex]["config.txt"] = (
        "interfaces {\n    ge-0/1/0 {\n        ether-options {\n            802.3ad ae0;\n        }\n    }\n"
        "    ge-0/1/1 {\n        ether-options {\n            802.3ad ae0;\n        }\n    }\n"
        "    ae0 {\n        unit 0 {\n            family ethernet-switching {\n"
        "                interface-mode trunk;\n            }\n        }\n    }\n}\n")
    vlan_name = {10: "pos", 20: "store-data", 30: "voice", 40: "cctv"}

    s.add_endpoint(ex, "ge-0/0/1", 10, "verifone", "10.21")
    s.add_endpoint(ex, "ge-0/0/2", 10, "verifone", "10.22")
    s.add_endpoint(ex, "ge-0/0/4", 10, "dell", "10.31")
    s.add_endpoint(ex, "ge-0/0/5", 10, "epson", "10.41")             # receipt printer
    s.add_endpoint(ex, "ge-0/0/6", 10, "epson", "10.42")
    phone = s.add_endpoint(ex, "ge-0/0/10", 30, "yealink", "30.10")
    s.add_endpoint(ex, "ge-0/0/10", 20, "dell", "20.10")
    s.devices[ex].neighbors.append(Neighbor(
        local_interface="ge-0/0/10", remote_device="Yealink-" + phone[-8:].replace(":", ""),
        remote_interface="WAN PORT", remote_platform="Yealink T54W", protocol=NeighborProtocol.LLDP))
    for port, host in (("ge-0/0/20", "40.11"), ("ge-0/0/21", "40.12")):
        s.add_endpoint(ex, port, 40, "hanwha", host)
    s.add_endpoint(ex, "ge-0/0/22", 40, "hikvision", "40.13")
    s.add_endpoint(ex, "ge-0/0/30", 20, "samsung", "20.40")          # digital signage
    s.add_endpoint(ex, "ge-0/0/31", 20, "roku", "20.41")
    # Someone's NETGEAR router in the stockroom, NATing nothing, bridging plenty
    for kind, host in (("netgear", None), ("apple", "20.61"), ("randomized", "20.62"),
                       ("nintendo", "20.63"), ("samsung", "20.64")):
        s.add_endpoint(ex, "ge-0/0/40", 20, kind, host)

    fw_mac = mac("juniper")
    lines = ["", "MAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent static",
             "           SE - statistics enabled, NM - non configured MAC, R - remote PE MAC, O - ovsdb MAC)",
             "", "", f"Ethernet switching table : {len(s.endpoints) + 1} entries, {len(s.endpoints) + 1} learned",
             "Routing instance : default-switch",
             "   Vlan                MAC                 MAC         Age    Logical                NH        RTR",
             "   name                address             flags              interface              Index     ID"]
    for (_, port, vlan, m, _) in s.endpoints:
        lines.append(f"   {vlan_name[vlan]:<20}{m}   D             -   {port + '.0':<23}0         0")
    lines.append(f"   {'store-data':<20}{fw_mac}   D             -   {'ae0.0':<23}0         0")
    s.files[ex]["mac_table.txt"] = "\n".join(lines) + "\n\n{master:0}\n"

    # SRX ARP over SSH (Junos `show arp no-resolve`)
    arp = ["MAC Address       Address         Interface                Flags"]
    for (_, _, vlan, m, ip) in s.endpoints:
        if ip:
            arp.append(f"{m} {ip:<15} reth0.{vlan:<18} none")
    arp.append(f"Total entries: {len(arp) - 1}")
    s.files[fw]["arp_table.txt"] = "\n".join(arp) + "\n\n{primary:node0}\n"
    return s


def store_0388() -> Store:
    """Arista: one L3 access switch, routed uplink to a carrier CPE."""
    s = Store("0388", 88)
    s.device("sw1", 2, DeviceVendor.ARISTA, "CCS-720XP-48ZC2", "4.31.2F",
             "Arista Networks EOS version 4.31.2F running on an Arista CCS-720XP-48ZC2")
    sw = s.name("sw1")
    s.devices[sw].neighbors.append(Neighbor(
        local_interface="Ethernet52", remote_device="wan-cpe-s0388", remote_interface="ge-0/0/0",
        remote_platform="Carrier managed CPE", protocol=NeighborProtocol.LLDP))

    s.add_endpoint(sw, "Et1", 10, "ingenico", "10.21")
    s.add_endpoint(sw, "Et2", 10, "ingenico", "10.22")
    s.add_endpoint(sw, "Et4", 10, "apple", "10.31")                  # iPad POS dock
    s.add_endpoint(sw, "Et5", 10, "apple", "10.32")
    s.add_endpoint(sw, "Et8", 10, "zebra", "10.41")
    s.add_endpoint(sw, "Et12", 20, "intel", "20.12")
    for port, host in (("Et20", "40.11"), ("Et21", "40.12"), ("Et22", "40.13")):
        s.add_endpoint(sw, port, 40, "axis", host)
    s.add_endpoint(sw, "Et30", 20, "ubiquiti", "20.30")              # rogue AP
    s.add_endpoint(sw, "Et31", 20, "randomized", "20.31")            # phone on a USB-C dongle
    s.add_endpoint(sw, "Et33", 20, "sony", "20.33")
    cpe = mac("cisco")
    s.endpoints.append((sw, "Et52", 999, cpe, f"{s.net}.250.1"))              # CPE (has LLDP note)

    lines = ["          Mac Address Table", "-" * 66, "",
             "Vlan    Mac Address       Type        Ports      Moves   Last Move",
             "----    -----------       ----        -----      -----   ---------"]
    for (_, port, vlan, m, _) in s.endpoints:
        lines.append(f"{vlan:>4}    {cisco_dotted(m)}    DYNAMIC     {port:<10} 1       0:12:{len(lines):02d} ago")
    lines.append(f"Total Mac Addresses for this criterion: {len(s.endpoints)}")
    s.files[sw]["mac_table.txt"] = "\n".join(lines) + "\n"

    arp = ["", "VRF: default", "Address         Age (sec)  Hardware Addr   Interface"]
    for (_, port, vlan, m, ip) in s.endpoints:
        if ip:
            arp.append(f"{ip:<17} 0:01:{len(arp):02d}  {cisco_dotted(m)}  Vlan{vlan}, {port}")
    s.files[sw]["arp_table.txt"] = "\n".join(arp) + "\n"
    return s


# =============================================================================
# Write
# =============================================================================

def mark_enriched(stores) -> None:
    """Give each switch the enrichment record `audit enrich` would write."""
    for s in stores:
        for host, d in s.devices.items():
            files = s.files[host]
            if "mac_table.txt" not in files or d.enrichment:
                continue
            d.enrichment = {"collected_at": "2026-11-17T09:00:00", "ssh": {
                "status": "ok",
                "config_file": "config.txt" if "config.txt" in files else None,
                "mac_table_file": "mac_table.txt",
                "mac_table_entries": len(parse_mac_table(files["mac_table.txt"])),
                "arp_table_file": "arp_table.txt" if "arp_table.txt" in files else None,
                "arp_entries": len(parse_arp_table(files.get("arp_table.txt", ""))),
            }}


def check_ouis() -> None:
    """Fail loudly if the netaddr registry no longer maps an OUI as expected."""
    import netaddr
    for kind in ("unregistered",):
        try:
            netaddr.EUI(OUI[kind] + ":00:00:01").oui.registration()
        except netaddr.core.NotRegisteredError:
            continue
        raise SystemExit(f"OUI {OUI[kind]} for '{kind}' is now registered; pick another")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=REPO / "examples" / "attached_demo",
                    help="Output folder (replaced). Default: examples/attached_demo")
    args = ap.parse_args()

    check_ouis()
    stores = [store_0142(), store_0217(), store_0388()]
    mark_enriched(stores)

    if args.out.exists():
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True)
    for s in stores:
        for host, d in s.devices.items():
            folder = args.out / host
            folder.mkdir()
            (folder / "device.json").write_text(json.dumps(d.to_dict(), indent=2) + "\n")
            for fname, text in s.files[host].items():
                (folder / fname).write_text(text)
    # map.json from the real engine: full node metadata for the viewer's
    # detail modal (MAC Table tab included), and the FQDN-advertised
    # neighbors exercise its neighbor-name aliasing.
    devices = [d for s in stores for d in s.devices.values()]
    topo = DiscoveryEngine(verbose=False)._generate_topology_map(devices)
    (args.out / "map.json").write_text(json.dumps(topo, indent=2, default=str) + "\n")

    # Pin vendor names to netaddr's bundled registry (an empty --oui-dir) so the
    # committed demo regenerates identically whether or not oui-update has run.
    with tempfile.TemporaryDirectory() as no_oui:
        result = collect_attached(str(args.out), oui_dir=Path(no_oui))
    # Committed copy: show a repo-relative source, not the build machine's path
    try:
        result.discovery_path = str(args.out.resolve().relative_to(REPO))
    except ValueError:
        pass
    html_path, csv_path = args.out / "attached_devices.html", args.out / "attached_devices.csv"
    html_path.write_text(render_html(result), encoding="utf-8")
    write_csv(result, csv_path)
    result.html_path, result.csv_path = str(html_path), str(csv_path)
    print(f"Demo map: {args.out}")
    print(f"  {len(result.switches_with_tables)} switches, {result.unique_macs} endpoint MACs, "
          f"{len(result.multi_mac_ports())} multi-MAC ports")
    for name, n in result.category_counts():
        print(f"  {name:<44} {n}")
    print(f"HTML: {result.html_path}")
    print(f"CSV:  {result.csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
