"""
SCNG MAC Table - collection commands and parsing for switch forwarding tables.

Path: scng/audit/mactable.py

The audit collector writes the raw `show mac address-table` (or the Junos
`show ethernet-switching table`) output to mac_table.txt beside device.json.
This module turns that text into normalized entries, and provides the
interface-name normalization the attached-devices report uses to match
MAC table ports against CDP/LLDP local interfaces.

Parsing is column-agnostic on purpose: every supported format puts the MAC
in one token, the VLAN in the token before it (or the first numeric token
after it on old IOS), and the port as the first interface-shaped token after
it. That covers IOS/IOS-XE (all four header styles), NX-OS, EOS, and Junos
ELS and non-ELS without per-format templates.
"""

import re
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional


# =============================================================================
# Commands
# =============================================================================

# Tried in order; the first that does not return a CLI error wins.
MAC_TABLE_COMMANDS: Dict[str, List[str]] = {
    "cisco": ["show mac address-table", "show mac-address-table"],
    "arista": ["show mac address-table"],
    "juniper": ["show ethernet-switching table | no-more"],
}

MAC_TABLE_FILE = "mac_table.txt"

_CLI_ERROR_RE = re.compile(
    r"(% ?Invalid input|% ?Incomplete command|% ?Unrecognized command|"
    r"syntax error|unknown command|Invalid command|is not supported)",
    re.IGNORECASE,
)


def is_cli_error(output: str) -> bool:
    """True when the output is a CLI rejection rather than a table."""
    return bool(output) and bool(_CLI_ERROR_RE.search(output[:400]))


# =============================================================================
# MAC handling
# =============================================================================

_MAC_TOKEN_RE = re.compile(
    r"^(?:[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
    r"|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"
    r"|[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})$"
)


def normalize_mac(mac: str) -> Optional[str]:
    """Any common MAC notation -> 'aa:bb:cc:dd:ee:ff', or None."""
    if not mac:
        return None
    hexdigits = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(hexdigits) != 12:
        return None
    hexdigits = hexdigits.lower()
    return ":".join(hexdigits[i:i + 2] for i in range(0, 12, 2))


def is_multicast(mac: str) -> bool:
    """I/G bit set (includes broadcast)."""
    return bool(int(mac[:2], 16) & 0x01)


def is_locally_administered(mac: str) -> bool:
    """U/L bit set: a software-assigned (private, virtual) MAC with no vendor OUI."""
    return bool(int(mac[:2], 16) & 0x02)


# =============================================================================
# Interface names
# =============================================================================

# Interface-shaped token: letters (dash allowed), digits, then /:. groups.
# Matches Gi1/0/5, Eth1/5, Et5, Ethernet49/1, Po10, Port-channel10,
# ge-0/0/5.0, ae0.0. Rejects CPU, Router, sup-eth1(R), vtep.32769, 0:01:22.
_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z\-]*\d+(?:[/:.]\d+)*$")

# Ports that are never endpoint attachments.
_SKIP_PORT_PREFIXES = ("vx", "vtep", "irb", "vlan", "cpu", "router", "switch",
                       "sup", "drop", "peer-link", "vpc", "esi", "nve", "tunnel")

_PREFIX_MAP = {
    "fastethernet": "fa", "fa": "fa",
    "gigabitethernet": "gi", "gig": "gi", "gi": "gi",
    "twogigabitethernet": "tw", "tw": "tw",
    "fivegigabitethernet": "fi", "fi": "fi",
    "tengigabitethernet": "te", "tengige": "te", "ten": "te", "te": "te",
    "twentyfivegige": "twe", "twentyfivegigabitethernet": "twe", "twe": "twe",
    "fortygigabitethernet": "fo", "fortygige": "fo", "fo": "fo",
    "hundredgige": "hu", "hundredgigabitethernet": "hu", "hu": "hu",
    "ethernet": "et", "eth": "et", "et": "et",
    "port-channel": "po", "portchannel": "po", "po": "po",
}


def normalize_ifname(name: str) -> str:
    """
    Canonical key for comparing interface names across sources.

    'GigabitEthernet1/0/5', 'Gig 1/0/5' and 'Gi1/0/5' -> 'gi1/0/5';
    'Ethernet5' and 'Et5' -> 'et5'; 'ge-0/0/5.0' -> 'ge-0/0/5'.
    """
    if not name:
        return ""
    s = name.strip().lower().replace(" ", "")
    s = re.sub(r"\.\d+$", "", s)            # Junos unit / subinterface
    m = re.match(r"^([a-z][a-z\-]*?)(\d.*)$", s)
    if not m:
        return s
    prefix, rest = m.group(1), m.group(2)
    if prefix.endswith("-"):                # Junos ge-/xe-/et-/mge- keep as-is
        return s
    return _PREFIX_MAP.get(prefix, prefix) + rest


def is_endpoint_port(port: str) -> bool:
    low = port.lower()
    return not low.startswith(_SKIP_PORT_PREFIXES)


# =============================================================================
# Parsing
# =============================================================================

@dataclass
class MacEntry:
    mac: str                 # aa:bb:cc:dd:ee:ff
    vlan: str                # VLAN id, or Junos VLAN name
    port: str                # as the device printed it (Gi1/0/5, ge-0/0/5.0)
    entry_type: str = ""     # dynamic / static / D / Learn ...

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def parse_mac_table(output: str) -> List[MacEntry]:
    """
    Parse MAC table text from IOS/IOS-XE, NX-OS, EOS or Junos.

    Multicast, broadcast and non-port entries (CPU, Router, sup-eth, VXLAN
    tunnels, IRB) are dropped. A MAC listed against several ports (some IOS
    formats wrap the port list) is recorded against its first port.
    """
    entries: List[MacEntry] = []
    seen = set()
    if not output:
        return entries

    for raw in output.splitlines():
        tokens = raw.replace(",", " ").split()
        if len(tokens) < 2:
            continue
        idx = next((i for i, t in enumerate(tokens) if _MAC_TOKEN_RE.match(t)), None)
        if idx is None:
            continue
        mac = normalize_mac(tokens[idx])
        if not mac or is_multicast(mac):
            continue

        after = tokens[idx + 1:]
        port = next((t for t in after if _IFACE_RE.match(t)), None)
        if not port or not is_endpoint_port(port):
            continue

        # VLAN: the token before the MAC, skipping NX-OS/IOS flag columns;
        # old IOS (MAC first) carries it after the type column instead.
        vlan = ""
        before = [t for t in tokens[:idx] if t not in ("*", "+", "G", "O", "R", "S", "D", "~")]
        if before:
            vlan = before[-1]
        else:
            vlan = next((t for t in after if t.isdigit()), "")
        if vlan.lower() == "all":
            continue

        entry_type = ""
        for t in after:
            if t == port:
                break
            if not t.isdigit() and not _IFACE_RE.match(t):
                entry_type = t
                break

        key = (mac, vlan, port)
        if key in seen:
            continue
        seen.add(key)
        entries.append(MacEntry(mac=mac, vlan=vlan, port=port, entry_type=entry_type))

    return entries


# =============================================================================
# Port-channel membership (from config.txt)
# =============================================================================

_IOS_IF_RE = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)
_IOS_CG_RE = re.compile(r"^\s+channel-group\s+(\d+)", re.IGNORECASE)
_JUNOS_IF_RE = re.compile(r"^    ((?:ge|xe|et|mge|fe)-\d+/\d+/\d+)\s*\{")
_JUNOS_AE_RE = re.compile(r"802\.3ad\s+(ae\d+)\s*;")


def bundle_members(config: str) -> Dict[str, str]:
    """
    Map normalized member interface -> normalized bundle interface.

    IOS/NX-OS/EOS: 'channel-group N' under an interface stanza -> poN.
    Junos (hierarchical `show configuration`): '802.3ad aeN;' under a
    physical interface -> aeN.
    """
    members: Dict[str, str] = {}
    if not config:
        return members
    current: Optional[str] = None
    for line in config.splitlines():
        m = _IOS_IF_RE.match(line)
        if m:
            current = m.group(1)
            continue
        m = _JUNOS_IF_RE.match(line)
        if m:
            current = m.group(1)
            continue
        if current is None:
            continue
        m = _IOS_CG_RE.match(line)
        if m:
            members[normalize_ifname(current)] = "po" + m.group(1)
            continue
        m = _JUNOS_AE_RE.search(line)
        if m:
            members[normalize_ifname(current)] = m.group(1).lower()
    return members


# =============================================================================
# ARP tables (SSH)
# =============================================================================

# Tried in order; the first command whose output parses to at least one
# entry wins. IOS rejects (or misreads) `vrf all`, so it falls through to the
# plain form; NX-OS and EOS see every VRF with it.
ARP_TABLE_COMMANDS: Dict[str, List[str]] = {
    "cisco": ["show ip arp vrf all", "show ip arp"],
    "arista": ["show ip arp vrf all", "show ip arp"],
    "juniper": ["show arp no-resolve | no-more"],
}

ARP_TABLE_FILE = "arp_table.txt"

_IPV4_RE = re.compile(
    r"^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$"
)


def parse_arp_table(output: str) -> Dict[str, str]:
    """
    Parse ARP output from IOS/IOS-XE, NX-OS, EOS or Junos into MAC -> IP.

    Column-agnostic: any line holding one IPv4 token and one MAC token is an
    entry, whichever comes first (Junos lists the MAC first). Incomplete,
    multicast and broadcast entries are dropped. A MAC answering for several
    IPs (a router's subinterfaces, VRRP) keeps its first IP.
    """
    table: Dict[str, str] = {}
    if not output:
        return table
    for raw in output.splitlines():
        ip = mac = None
        for tok in raw.replace(",", " ").split():
            if ip is None and _IPV4_RE.match(tok):
                ip = tok
            elif mac is None and _MAC_TOKEN_RE.match(tok):
                mac = normalize_mac(tok)
        if not ip or not mac or is_multicast(mac) or mac == "00:00:00:00:00:00":
            continue
        table.setdefault(mac, ip)
    return table
