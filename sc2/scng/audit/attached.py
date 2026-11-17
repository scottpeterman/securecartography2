"""
SCNG Attached Devices - what is plugged into the network, by switch port.

Path: scng/audit/attached.py

Reads a discovery output folder after `audit collect` or `audit enrich` has
written mac_table.txt beside each switch's device.json, and joins:

  MAC -> switch/port/VLAN   from each switch's forwarding table
  MAC -> IP                 from every device's ARP table in the map
  MAC -> vendor             IEEE OUI registry (netaddr, bundled, offline)
  vendor -> category        keyword rules (cameras, gaming, POS, ...)

Infrastructure ports are dropped: any port whose CDP/LLDP/routing neighbor is
a device in this map, plus the port-channel it belongs to (membership read
from config.txt). Neighbors that are not in the map (phones, APs, unmanaged
gear) keep their port and are noted on the row. Ports carrying several MACs
with no known neighbor are flagged - at the edge that is usually a hub,
unmanaged switch or consumer router someone plugged in.

Outputs a self-contained HTML report (light theme) and a CSV.

Usage:
    from sc2.scng.audit.attached import build_attached_report
    result = build_attached_report("./network_maps/")
"""

import csv
import html
import json
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .mactable import (
    ARP_TABLE_FILE,
    MAC_TABLE_FILE,
    MAC_TABLE_COMMANDS,
    bundle_members,
    is_locally_administered,
    normalize_ifname,
    normalize_mac,
    parse_arp_table,
    parse_mac_table,
)

from .oui import OuiRegistry, describe as describe_oui

try:
    import netaddr
    HAS_NETADDR = True
except ImportError:
    HAS_NETADDR = False


# =============================================================================
# Vendor categories
# =============================================================================

# (lowercase substring of the IEEE organization name, category). First match
# wins, so specific names come before broad ones. Extend or override with a
# JSON file of {"substring": "Category"} via categories_file.
CATEGORY_RULES: List[Tuple[str, str]] = [
    ("roku", "Streaming / TV"),
    ("vizio", "Streaming / TV"),
    ("amazon technologies", "Consumer smart home"),
    ("google", "Consumer smart home"),
    ("sonos", "Audio"),
    ("sony interactive", "Gaming"),
    ("nintendo", "Gaming"),
    ("valve corporation", "Gaming"),
    ("axis communications", "Camera"),
    ("hikvision", "Camera"),
    ("dahua", "Camera"),
    ("hanwha", "Camera"),
    ("avigilon", "Camera"),
    ("verkada", "Camera"),
    ("mobotix", "Camera"),
    ("vivotek", "Camera"),
    ("uniview", "Camera"),
    ("ingenico", "Payment / POS"),
    ("verifone", "Payment / POS"),
    ("pax technology", "Payment / POS"),
    ("square, inc", "Payment / POS"),
    ("zebra technologies", "Handheld / label printer"),
    ("honeywell", "Handheld / scanner"),
    ("datalogic", "Handheld / scanner"),
    ("brother industries", "Printer"),
    ("seiko epson", "Printer"),
    ("xerox", "Printer"),
    ("lexmark", "Printer"),
    ("canon inc", "Printer"),
    ("kyocera", "Printer"),
    ("ricoh", "Printer"),
    ("polycom", "VoIP phone"),
    ("yealink", "VoIP phone"),
    ("avaya", "VoIP phone"),
    ("mitel", "VoIP phone"),
    ("grandstream", "VoIP phone"),
    ("snom", "VoIP phone"),
    ("ubiquiti", "Consumer / prosumer network gear"),
    ("netgear", "Consumer network gear"),
    ("tp-link", "Consumer network gear"),
    ("d-link", "Consumer network gear"),
    ("linksys", "Consumer network gear"),
    ("belkin", "Consumer network gear"),
    ("asustek", "Consumer network gear"),
    ("raspberry pi", "Single-board computer"),
    ("espressif", "IoT module"),
    ("tuya", "IoT module"),
    ("apple", "Apple"),
    ("samsung", "Consumer electronics"),
    ("lg electronics", "Consumer electronics"),
    ("vmware", "Virtual machine"),
    ("microsoft", "Microsoft (PC / Surface / Xbox / Hyper-V)"),
    ("dell", "PC / server"),
    ("lenovo", "PC / server"),
    # Data center
    ("super micro", "Server"),
    ("supermicro", "Server"),
    ("hewlett packard enterprise", "Server"),
    ("quanta", "Server"),
    ("inventec", "Server"),
    ("wiwynn", "Server"),
    ("giga-byte", "Server"),
    ("hgst", "Storage"),
    ("western digital", "Storage"),
    ("netapp", "Storage"),
    ("pure storage", "Storage"),
    ("mellanox", "Server NIC"),
    ("nvidia", "Server NIC"),
    ("broadcom", "Server NIC"),
    ("emulex", "Server NIC"),
    ("qlogic", "Server NIC"),
    ("chelsio", "Server NIC"),
    ("arista network", "Network gear"),   # IEEE has both "Networks" and "Network, Inc."
    ("juniper networks", "Network gear"),
    ("cisco", "Network gear"),            # after linksys: "Cisco-Linksys" stays consumer
    ("extreme networks", "Network gear"),
    ("nokia", "Network gear"),
    ("celestica", "Network gear"),       # white-box switch ODM
    ("routerboard", "Consumer / prosumer network gear"),   # MikroTik
    ("palo alto networks", "Firewall"),
    ("fortinet", "Firewall"),
    ("opengear", "Console server"),
    ("avocent", "Console server"),
    ("american power conversion", "PDU / UPS"),
    ("apc by schneider", "PDU / UPS"),
    ("schneider electric", "PDU / UPS"),
    ("raritan", "PDU / UPS"),
    ("server technology", "PDU / UPS"),
    ("vertiv", "PDU / UPS"),
    ("intel corporate", "PC / server NIC"),
    ("realtek", "PC / server NIC"),
]

# Locally administered prefixes with a known owner: hypervisors and container
# runtimes set the same U/L bit a phone's private MAC does.
KNOWN_LOCAL_PREFIXES: List[Tuple[str, str, str]] = [
    ("52:54:00", "QEMU/KVM virtual NIC", "Virtual machine"),
    ("02:42:", "Docker container", "Container"),
    ("0a:58:", "Kubernetes pod (OVN)", "Container"),
]

UNKNOWN_VENDOR = "Unknown vendor"
# Locally administered (U/L bit set): assigned by software, not burned in -
# a phone's private Wi-Fi MAC, a pod's veth, a Linux bridge or bond. No OUI,
# so no vendor to look up.
SOFTWARE_DEFINED = "Software-defined MAC"


class VendorLookup:
    """
    Vendor + category per MAC. Vendor comes from the local IEEE copy
    (oui-update) by longest prefix, then netaddr's bundled snapshot.
    """

    def __init__(self, categories_file: Optional[Path] = None, oui_dir: Optional[Path] = None):
        self.registry = OuiRegistry(oui_dir)
        self.source, self.stale = describe_oui(self.registry, HAS_NETADDR)
        self.rules: List[Tuple[str, str]] = []
        if categories_file:
            with open(categories_file, encoding="utf-8") as f:
                extra = json.load(f)
            self.rules.extend((k.lower(), v) for k, v in extra.items())
        self.rules.extend(CATEGORY_RULES)
        self._cache: Dict[str, Tuple[str, str]] = {}

    def lookup(self, mac: str) -> Tuple[str, str]:
        """mac (aa:bb:cc:dd:ee:ff) -> (vendor, category)."""
        if is_locally_administered(mac):
            for prefix, vendor, category in KNOWN_LOCAL_PREFIXES:
                if mac.startswith(prefix):
                    return vendor, category
            return "Locally administered (no OUI)", SOFTWARE_DEFINED
        # Cache by the longest registry prefix (MA-S is 36 bits)
        oui = mac[:13]
        if oui in self._cache:
            return self._cache[oui]
        vendor = self.registry.lookup(mac) or ""
        if not vendor and HAS_NETADDR:
            try:
                vendor = netaddr.EUI(mac).oui.registration().org.strip()
            except Exception:
                vendor = ""
        if not vendor:
            result = ("", UNKNOWN_VENDOR)
        else:
            low = vendor.lower()
            category = next((cat for key, cat in self.rules if key in low), "Other")
            result = (vendor, category)
        self._cache[oui] = result
        return result


# =============================================================================
# Models
# =============================================================================

@dataclass
class AttachedEntry:
    switch: str
    switch_ip: str
    port: str
    vlan: str
    mac: str
    vendor: str
    category: str
    ip: str = ""
    arp_source: str = ""
    entry_type: str = ""
    port_mac_count: int = 1
    neighbor: str = ""          # CDP/LLDP neighbor on the port not in the map
    flags: List[str] = field(default_factory=list)


@dataclass
class AttachedResult:
    discovery_path: str
    generated_at: str
    entries: List[AttachedEntry] = field(default_factory=list)
    switches_with_tables: List[str] = field(default_factory=list)
    switches_missing_tables: List[str] = field(default_factory=list)
    infra_ports_excluded: int = 0
    infra_macs_excluded: int = 0
    vendor_db: bool = HAS_NETADDR
    vendor_source: str = ""
    vendor_stale: bool = False
    html_path: Optional[str] = None
    csv_path: Optional[str] = None

    @property
    def unique_macs(self) -> int:
        return len({e.mac for e in self.entries})

    @property
    def edge_ports(self) -> int:
        return len({(e.switch, e.port) for e in self.entries})

    def category_counts(self) -> List[Tuple[str, int]]:
        counts: Dict[str, Set[str]] = {}
        for e in self.entries:
            counts.setdefault(e.category, set()).add(e.mac)
        return sorted(((k, len(v)) for k, v in counts.items()), key=lambda kv: (-kv[1], kv[0]))

    def uncategorized_vendors(self, limit: int = 15) -> List[Tuple[str, int]]:
        """Vendors landing in 'Other', most MACs first - candidates for rules."""
        counts: Dict[str, Set[str]] = {}
        for e in self.entries:
            if e.category == "Other":
                counts.setdefault(e.vendor, set()).add(e.mac)
        ranked = sorted(((v, len(m)) for v, m in counts.items()), key=lambda kv: (-kv[1], kv[0]))
        return ranked[:limit]

    def multi_mac_ports(self) -> List[Tuple[str, str, int]]:
        ports = {(e.switch, e.port): e.port_mac_count for e in self.entries
                 if "multi-mac" in e.flags}
        return sorted(((s, p, n) for (s, p), n in ports.items()), key=lambda t: -t[2])


# =============================================================================
# Map loading
# =============================================================================

def _short(name: Optional[str]) -> str:
    """Hostname key: lowercase, CDP '(serial)' suffix and domain stripped."""
    if not name:
        return ""
    s = name.strip().lower()
    s = re.sub(r"\(.*\)$", "", s)
    return s.split(".")[0]


def _port_sort_key(port: str):
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", port)]


@dataclass
class _MapIndex:
    devices: Dict[str, dict] = field(default_factory=dict)      # folder -> device.json
    folders: Dict[str, Path] = field(default_factory=dict)
    names: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)
    own_macs: Dict[str, str] = field(default_factory=dict)      # mac -> hostname
    arp: Dict[str, Tuple[str, str]] = field(default_factory=dict)  # mac -> (ip, source)


def _load_map(root: Path) -> _MapIndex:
    idx = _MapIndex()
    for path in sorted(root.glob("*/device.json")):
        try:
            with open(path, encoding="utf-8") as f:
                dev = json.load(f)
        except Exception:
            continue
        if not isinstance(dev, dict):
            continue
        folder = path.parent
        name = dev.get("sys_name") or dev.get("hostname") or folder.name
        idx.devices[folder.name] = dev
        idx.folders[folder.name] = folder

        for n in (dev.get("sys_name"), dev.get("hostname"), dev.get("fqdn"), folder.name):
            if n:
                idx.names.add(_short(n))
        if dev.get("ip_address"):
            idx.ips.add(dev["ip_address"])
        for a in dev.get("ip_addresses") or []:
            if isinstance(a, dict) and a.get("ip"):
                idx.ips.add(a["ip"])
        for iface in dev.get("interfaces") or []:
            if not isinstance(iface, dict):
                continue
            if iface.get("ip_address"):
                idx.ips.add(iface["ip_address"])
            mac = normalize_mac(iface.get("mac_address") or "")
            if mac:
                idx.own_macs.setdefault(mac, name)

        for mac, ip in (dev.get("arp_table") or {}).items():
            m = normalize_mac(mac)
            if m and ip and m not in idx.arp:
                idx.arp[m] = (ip, name)
        # SSH-collected ARP (collect/enrich), also present when only
        # `audit collect` ran and device.json was never updated.
        arp_file = folder / ARP_TABLE_FILE
        if arp_file.exists():
            text = arp_file.read_text(encoding="utf-8", errors="replace")
            for m, ip in parse_arp_table(text).items():
                if m not in idx.arp:
                    idx.arp[m] = (ip, name)
    return idx


def _is_mapped_neighbor(n: dict, idx: _MapIndex) -> bool:
    if n.get("remote_ip") and n["remote_ip"] in idx.ips:
        return True
    return bool(n.get("remote_device")) and _short(n["remote_device"]) in idx.names


def _neighbor_label(n: dict) -> str:
    proto = (n.get("protocol") or "").upper()
    name = n.get("remote_device") or n.get("chassis_id") or "?"
    platform = n.get("remote_platform") or ""
    return f"{proto}: {name}" + (f" ({platform})" if platform else "")


def _port_roles(dev: dict, folder: Path, idx: _MapIndex) -> Tuple[Set[str], Dict[str, List[str]]]:
    """
    (infrastructure ports, {port: neighbor labels outside the map}) for one
    switch, as normalized interface keys. Infrastructure: a CDP/LLDP/routing
    neighbor that is a device in the map, plus the bundle it is a member of
    (membership from config.txt).
    """
    config_file = folder / "config.txt"
    members = bundle_members(
        config_file.read_text(encoding="utf-8", errors="replace")
    ) if config_file.exists() else {}

    infra: Set[str] = set()
    foreign: Dict[str, List[str]] = {}
    for n in dev.get("neighbors") or []:
        if not isinstance(n, dict) or not n.get("local_interface"):
            continue
        port_key = normalize_ifname(n["local_interface"])
        if _is_mapped_neighbor(n, idx):
            infra.add(port_key)
            if port_key in members:
                infra.add(members[port_key])
        else:
            foreign.setdefault(port_key, []).append(_neighbor_label(n))
    return infra, foreign


def switch_mac_rows(
    discovery_path: str,
    device_dir: str,
    vendors: Optional["VendorLookup"] = None,
    idx: Optional[_MapIndex] = None,
) -> Dict[str, object]:
    """
    One switch's full MAC table, annotated - for the map viewer's MAC Table
    tab. Unlike the attached report nothing is dropped: uplinks and the MACs
    of mapped devices are marked instead, since on a single switch you want
    to see everything the port learned.

    Returns {"rows": [...], "path": str} where each row has port, vlan, mac,
    type, vendor, category, ip, arp_source, port_macs, uplink (bool) and note.
    Pass idx/vendors to reuse a loaded map across calls.
    """
    root = Path(discovery_path)
    folder = root / device_dir
    mac_file = folder / MAC_TABLE_FILE
    if not mac_file.is_file():
        raise FileNotFoundError(f"{MAC_TABLE_FILE} not found in {folder}")
    idx = idx or _load_map(root)
    vendors = vendors or VendorLookup()
    dev = idx.devices.get(device_dir)
    if dev is None:
        with open(folder / "device.json", encoding="utf-8") as f:
            dev = json.load(f)

    entries = parse_mac_table(mac_file.read_text(encoding="utf-8", errors="replace"))
    infra, foreign = _port_roles(dev, folder, idx)
    port_macs: Dict[str, Set[str]] = {}
    for e in entries:
        port_macs.setdefault(normalize_ifname(e.port), set()).add(e.mac)

    rows = []
    for e in entries:
        key = normalize_ifname(e.port)
        vendor, category = vendors.lookup(e.mac)
        ip, source = idx.arp.get(e.mac, ("", ""))
        notes = []
        if e.mac in idx.own_macs:
            notes.append(f"mapped device {idx.own_macs[e.mac]}")
        if foreign.get(key):
            notes.append("; ".join(foreign[key]))
        rows.append({
            "port": e.port, "vlan": e.vlan, "mac": e.mac, "type": e.entry_type,
            "vendor": vendor, "category": category, "ip": ip, "arp_source": source,
            "port_macs": len(port_macs[key]), "uplink": key in infra,
            "note": "; ".join(notes),
        })
    rows.sort(key=lambda r: (r["uplink"], _port_sort_key(r["port"]), r["vlan"], r["mac"]))
    return {"rows": rows, "path": str(mac_file)}


# =============================================================================
# Build
# =============================================================================

def collect_attached(
    discovery_path: str,
    multi_mac_threshold: int = 4,
    categories_file: Optional[Path] = None,
    oui_dir: Optional[Path] = None,
) -> AttachedResult:
    """Join MAC tables, ARP and OUI data across a discovery folder."""
    root = Path(discovery_path)
    if not root.is_dir():
        raise ValueError(f"Discovery path not found: {root}")

    idx = _load_map(root)
    vendors = VendorLookup(categories_file, oui_dir)
    result = AttachedResult(
        discovery_path=str(root.resolve()),
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
        vendor_db=vendors.registry.loaded or HAS_NETADDR,
        vendor_source=vendors.source,
        vendor_stale=vendors.stale,
    )

    for folder_name, dev in idx.devices.items():
        folder = idx.folders[folder_name]
        switch = dev.get("sys_name") or dev.get("hostname") or folder_name
        mac_file = folder / MAC_TABLE_FILE
        vendor_key = (dev.get("vendor") or "").lower()

        if not mac_file.exists():
            # Enrich already asked and the CLI rejected every MAC table
            # command: a router, not a missing switch.
            ssh = (dev.get("enrichment") or {}).get("ssh") or {}
            tried = ssh.get("status") == "ok" and "mac_table_file" in ssh
            if (vendor_key in MAC_TABLE_COMMANDS and dev.get("discovery_success", True)
                    and not tried):
                result.switches_missing_tables.append(switch)
            continue

        entries = parse_mac_table(mac_file.read_text(encoding="utf-8", errors="replace"))
        result.switches_with_tables.append(switch)

        infra, foreign = _port_roles(dev, folder, idx)

        # Count MACs per edge port first, for the multi-MAC flag
        edge: List[Tuple[str, object]] = []
        excluded_ports: Set[str] = set()
        for e in entries:
            key = normalize_ifname(e.port)
            if key in infra:
                excluded_ports.add(key)
                continue
            if e.mac in idx.own_macs:
                result.infra_macs_excluded += 1
                continue
            edge.append((key, e))
        result.infra_ports_excluded += len(excluded_ports)

        # Unique MACs per port: a server on a trunk shows once per VLAN, and
        # counting rows would flag it as an unmanaged switch.
        port_macs: Dict[str, Set[str]] = {}
        for key, e in edge:
            port_macs.setdefault(key, set()).add(e.mac)
        per_port = {k: len(v) for k, v in port_macs.items()}

        for key, e in edge:
            vendor, category = vendors.lookup(e.mac)
            ip, source = idx.arp.get(e.mac, ("", ""))
            flags: List[str] = []
            count = per_port[key]
            neighbor = "; ".join(foreign.get(key, []))
            if count >= multi_mac_threshold and not neighbor:
                flags.append("multi-mac")
            if category == SOFTWARE_DEFINED:
                flags.append("software-mac")
            if category == UNKNOWN_VENDOR:
                flags.append("unknown-vendor")
            result.entries.append(AttachedEntry(
                switch=switch,
                switch_ip=dev.get("ip_address") or "",
                port=e.port,
                vlan=e.vlan,
                mac=e.mac,
                vendor=vendor,
                category=category,
                ip=ip,
                arp_source=source,
                entry_type=e.entry_type,
                port_mac_count=count,
                neighbor=neighbor,
                flags=flags,
            ))

    result.entries.sort(key=lambda e: (e.switch.lower(), _port_sort_key(e.port), e.mac))
    result.switches_with_tables.sort(key=str.lower)
    result.switches_missing_tables.sort(key=str.lower)
    return result


# =============================================================================
# Output
# =============================================================================

CSV_FIELDS = ["switch", "switch_ip", "port", "vlan", "mac", "vendor", "category",
              "ip", "arp_source", "entry_type", "port_mac_count", "neighbor", "flags"]


def write_csv(result: AttachedResult, path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        for e in result.entries:
            row = asdict(e)
            row["flags"] = ",".join(e.flags)
            w.writerow(row)


_FLAG_LABELS = {
    "multi-mac": ("Multi-MAC port", "warn"),
    "software-mac": ("Software-defined", "info"),
    "unknown-vendor": ("Unknown OUI", "muted"),
}

_CSS = """
:root{--bg:#f5f7fa;--panel:#fff;--line:#dde3ea;--text:#1f2933;--muted:#616e7c;
--accent:#1f5fa8;--warn-bg:#fff4e0;--warn:#a35a00;--info-bg:#e8f1fb;--info:#1f5fa8;
--muted-bg:#eef1f4}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.45 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{background:var(--panel);border-bottom:1px solid var(--line);padding:18px 28px}
header h1{margin:0;font-size:20px;font-weight:600}
header .sub{color:var(--muted);font-size:12px;margin-top:4px}
main{padding:20px 28px;max-width:1500px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:20px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px 14px}
.tile .n{font-size:24px;font-weight:600}
.tile .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
section{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:14px 16px;margin-bottom:20px}
section h2{margin:0 0 10px;font-size:15px;font-weight:600}
.note{color:var(--muted);font-size:12px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:20px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600;background:#fafbfc;position:sticky;top:0}
#devices th{cursor:pointer;user-select:none}
#devices th:hover{color:var(--accent)}
td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;white-space:nowrap}
tr:hover td{background:#f8fafc}
.badge{display:inline-block;font-size:11px;padding:1px 6px;border-radius:3px;margin:0 3px 2px 0;white-space:nowrap}
.warn{background:var(--warn-bg);color:var(--warn)}
.info{background:var(--info-bg);color:var(--info)}
.muted{background:var(--muted-bg);color:var(--muted)}
.bar{height:6px;background:var(--info-bg);border-radius:3px;overflow:hidden;min-width:60px}
.bar span{display:block;height:100%;background:var(--accent)}
.controls{display:flex;gap:10px;margin-bottom:10px;flex-wrap:wrap}
.controls input,.controls select{padding:6px 8px;border:1px solid var(--line);border-radius:4px;font:inherit;background:#fff}
.controls input{flex:1;min-width:220px}
#count{color:var(--muted);font-size:12px;align-self:center}
"""

_JS = """
(function(){
const tbl=document.getElementById('devices'),body=tbl.tBodies[0];
const rows=Array.from(body.rows),q=document.getElementById('q'),
cat=document.getElementById('cat'),flag=document.getElementById('flag'),count=document.getElementById('count');
function apply(){const t=q.value.toLowerCase(),c=cat.value,f=flag.value;let n=0;
rows.forEach(r=>{const ok=(!t||r.textContent.toLowerCase().includes(t))&&(!c||r.dataset.cat===c)&&(!f||r.dataset.flags.split(',').includes(f));
r.style.display=ok?'':'none';if(ok)n++;});count.textContent=n+' of '+rows.length+' rows';}
[q,cat,flag].forEach(e=>e.addEventListener('input',apply));
let dir={};Array.from(tbl.tHead.rows[0].cells).forEach((th,i)=>th.addEventListener('click',()=>{
dir[i]=!dir[i];const k=r=>r.cells[i].dataset.sort||r.cells[i].textContent.trim().toLowerCase();
rows.sort((a,b)=>{const x=k(a),y=k(b);return (x<y?-1:x>y?1:0)*(dir[i]?1:-1);});
rows.forEach(r=>body.appendChild(r));}));
apply();})();
"""


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _sort_key_port(port: str) -> str:
    return "".join(f"{int(t):06d}" if t.isdigit() else t.lower() for t in re.split(r"(\d+)", port))


def render_html(result: AttachedResult) -> str:
    title = f"Attached Devices - {Path(result.discovery_path).name}"
    cats = result.category_counts()
    total = result.unique_macs or 1
    software = len({e.mac for e in result.entries if "software-mac" in e.flags})
    unknown = len({e.mac for e in result.entries if "unknown-vendor" in e.flags})
    multi = result.multi_mac_ports()
    with_ip = len({e.mac for e in result.entries if e.ip})

    out: List[str] = []
    out.append(f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
               f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
               f"<title>{_e(title)}</title><style>{_CSS}</style></head><body>")
    out.append(f"<header><h1>{_e(title)}</h1><div class='sub'>Source: {_e(result.discovery_path)}"
               f" &middot; Generated {_e(result.generated_at)} &middot; Secure Cartography 2</div></header><main>")

    tiles = [
        (result.unique_macs, "Endpoint MACs"),
        (result.edge_ports, "Edge ports in use"),
        (len(result.switches_with_tables), "Switches with MAC tables"),
        (with_ip, "Endpoints with IP (ARP)"),
        (unknown, "Unknown vendor"),
        (software, "Software-defined MACs"),
        (len(multi), "Multi-MAC edge ports"),
    ]
    out.append("<div class='tiles'>" + "".join(
        f"<div class='tile'><div class='n'>{n}</div><div class='l'>{_e(l)}</div></div>" for n, l in tiles
    ) + "</div>")

    if not result.vendor_db:
        out.append("<section><h2>Vendor lookup unavailable</h2><p class='note'>No IEEE registry "
                   "copy and netaddr is not installed, so every MAC shows as unknown vendor. Run "
                   "<code>python -m sc2.scng.audit oui-update</code> and re-run.</p></section>")

    # Categories + multi-MAC ports
    out.append("<div class='cols'>")
    out.append("<section><h2>By category</h2><table><thead><tr><th>Category</th><th>MACs</th><th></th></tr></thead><tbody>")
    for name, n in cats:
        pct = round(100 * n / total)
        out.append(f"<tr><td>{_e(name)}</td><td>{n}</td><td><div class='bar'><span style='width:{pct}%'></span></div></td></tr>")
    if not cats:
        out.append("<tr><td colspan='3' class='note'>No endpoint MACs found.</td></tr>")
    out.append("</tbody></table>")
    if software:
        out.append("<p class='note'>Software-defined MAC: a locally administered address, "
                   "assigned by software rather than burned in - a phone's private Wi-Fi MAC, "
                   "a container or pod interface, a VM or Linux bridge/bond. It carries no "
                   "vendor prefix. Known hypervisor and container ranges are named instead.</p>")
    out.append("</section>")

    out.append("<section><h2>Multi-MAC edge ports</h2><p class='note'>Several MACs on one port with no "
               "CDP/LLDP neighbor: usually a hub, unmanaged switch, consumer router, or an uplink to "
               "gear outside this map.</p><table><thead><tr><th>Switch</th><th>Port</th><th>MACs</th></tr></thead><tbody>")
    for s, p, n in multi:
        out.append(f"<tr><td>{_e(s)}</td><td class='mono'>{_e(p)}</td><td>{n}</td></tr>")
    if not multi:
        out.append("<tr><td colspan='3' class='note'>None.</td></tr>")
    out.append("</tbody></table></section></div>")

    other = result.uncategorized_vendors()
    if other:
        out.append("<section><h2>Uncategorized vendors</h2><p class='note'>Most common vendors "
                   "in 'Other'. Give them a category with <code>--categories rules.json</code> "
                   "(<code>{\"vendor substring\": \"Category\"}</code>).</p><table><thead><tr>"
                   "<th>Vendor</th><th>MACs</th></tr></thead><tbody>")
        for vendor, n in other:
            out.append(f"<tr><td>{_e(vendor)}</td><td>{n}</td></tr>")
        out.append("</tbody></table></section>")

    if result.switches_missing_tables:
        out.append("<section><h2>Switches without a MAC table</h2><p class='note'>Discovered on a "
                   "switching platform but no mac_table.txt in the folder. Run "
                   "<code>python -m sc2.scng.audit enrich</code> (or <code>collect</code>) to gather "
                   "them. Their endpoints are missing from this report.</p><p>"
                   + ", ".join(_e(s) for s in result.switches_missing_tables) + "</p></section>")

    # Main table
    out.append("<section><h2>Attached devices</h2><div class='controls'>"
               "<input id='q' type='search' placeholder='Filter: switch, port, MAC, vendor, IP...'>"
               "<select id='cat'><option value=''>All categories</option>"
               + "".join(f"<option>{_e(c)}</option>" for c, _ in cats) +
               "</select><select id='flag'><option value=''>All rows</option>"
               + "".join(f"<option value='{k}'>{_e(v[0])}</option>" for k, v in _FLAG_LABELS.items()) +
               "</select><span id='count'></span></div>")
    out.append("<table id='devices'><thead><tr><th>Switch</th><th>Port</th><th>VLAN</th><th>MAC</th>"
               "<th>Vendor</th><th>Category</th><th>IP</th><th>Port MACs</th><th>Notes</th></tr></thead><tbody>")
    for e in result.entries:
        badges = "".join(
            f"<span class='badge {_FLAG_LABELS[f][1]}'>{_e(_FLAG_LABELS[f][0])}</span>"
            for f in e.flags if f in _FLAG_LABELS
        )
        note = badges + (f"<div class='note'>{_e(e.neighbor)}</div>" if e.neighbor else "")
        ip_cell = _e(e.ip) + (f"<div class='note'>via {_e(e.arp_source)}</div>" if e.ip else "")
        ip_sort = ".".join(f"{int(o):03d}" for o in e.ip.split(".")) if e.ip.count(".") == 3 else "~"
        vlan_sort = f"{int(e.vlan):05d}" if e.vlan.isdigit() else e.vlan.lower()
        out.append(
            f"<tr data-cat='{_e(e.category)}' data-flags='{_e(','.join(e.flags))}'>"
            f"<td>{_e(e.switch)}</td>"
            f"<td class='mono' data-sort='{_e(_sort_key_port(e.port))}'>{_e(e.port)}</td>"
            f"<td data-sort='{_e(vlan_sort)}'>{_e(e.vlan)}</td>"
            f"<td class='mono'>{_e(e.mac)}</td>"
            f"<td>{_e(e.vendor) or '<span class=note>-</span>'}</td>"
            f"<td>{_e(e.category)}</td>"
            f"<td class='mono' data-sort='{_e(ip_sort)}'>{ip_cell}</td>"
            f"<td data-sort='{e.port_mac_count:05d}'>{e.port_mac_count}</td>"
            f"<td>{note}</td></tr>"
        )
    out.append("</tbody></table></section>")
    out.append(f"<p class='note'>{result.infra_ports_excluded} infrastructure ports (links to devices in "
               f"this map and their port-channels) and {result.infra_macs_excluded} "
               f"{'MAC entry' if result.infra_macs_excluded == 1 else 'MAC entries'} belonging to "
               f"mapped devices were excluded. Vendor names: {_e(result.vendor_source)}.</p>")
    out.append(f"</main><script>{_JS}</script></body></html>")
    return "".join(out)


def build_attached_report(
    discovery_path: str,
    output_html: Optional[str] = None,
    output_csv: Optional[str] = None,
    multi_mac_threshold: int = 4,
    categories_file: Optional[str] = None,
    oui_dir: Optional[str] = None,
) -> AttachedResult:
    """Collect, then write the HTML report and CSV. Returns the result."""
    result = collect_attached(
        discovery_path,
        multi_mac_threshold=multi_mac_threshold,
        categories_file=Path(categories_file) if categories_file else None,
        oui_dir=Path(oui_dir) if oui_dir else None,
    )
    root = Path(discovery_path)
    html_path = Path(output_html) if output_html else root / "attached_devices.html"
    csv_path = Path(output_csv) if output_csv else html_path.with_suffix(".csv")
    html_path.write_text(render_html(result), encoding="utf-8")
    write_csv(result, csv_path)
    result.html_path = str(html_path)
    result.csv_path = str(csv_path)
    return result
