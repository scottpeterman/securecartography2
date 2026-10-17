"""
SCNG Routing-Neighbor Discovery.

Path: scng/discovery/routing.py

Fills the gaps CDP/LLDP leave in a mixed-vendor network. A Cisco router that
speaks only CDP and an Arista that speaks only LLDP share a link neither
protocol can see; if they run BGP, OSPF or EIGRP across it, the routing
neighbor table can.

What it collects (opt-in; DiscoveryEngine(routing_neighbors=True)):

    - interface IPv4 addresses with prefix length (to place a peer on a link)
    - BGP peers, OSPF neighbors, EIGRP neighbors (IPv4, default VRF)

It deliberately does NOT read the RIB. On a full-table edge that is ~1M
routes per device, and the next-hops it yields are a noisier version of the
neighbor tables.

Two collection paths share one normalized schema:

    SNMP  IP-MIB ipAddrTable, OSPF-MIB ospfNbrTable, BGP4-MIB bgpPeerTable
          (standard MIBs - same layout on every vendor that implements them)
    SSH   per-platform show commands, parsed by exact-name TextFSM templates
          from tfsm_templates.db (no fuzzy template selection), plus two
          regex parsers for Junos output that has no usable template

A routing peer becomes a map edge only when:

    1. the session/adjacency is up
    2. the peer IP falls inside one of our connected subnets (so the link is
       known - multihop/loopback BGP sessions are kept as data, not edges)
    3. that local interface has no CDP/LLDP neighbor already

Remote device and remote interface are resolved after collection, by exact
IP match against every discovered device's interface addresses
(resolve_routing_neighbors), so it works on the live per-depth preview and
on `rebuild` from saved device.json files alike.
"""

from __future__ import annotations

import io
import ipaddress
import logging
import re
import sqlite3
import threading
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import textfsm

from .models import DeviceVendor, Neighbor, NeighborProtocol

logger = logging.getLogger(__name__)


ROUTING_PROTOCOLS = (NeighborProtocol.OSPF, NeighborProtocol.EIGRP, NeighborProtocol.BGP)

# One edge per local interface: when a link carries more than one protocol,
# the IGP adjacency wins (it names the interface itself; BGP is inferred).
_PROTOCOL_PREFERENCE = {
    NeighborProtocol.OSPF: 0,
    NeighborProtocol.EIGRP: 1,
    NeighborProtocol.BGP: 2,
}

# Junos internal / host-path interfaces. Their addresses (128.0.0.x,
# 10.0.0.x on em1, 127.x) repeat on every Junos box and would collide
# in the cross-device IP index.
_JUNOS_INTERNAL_IF = re.compile(r'^(bme\d|em1|jsrv|pp0|lo0\.163\d\d|lsi|pimd|pime|tap|dsc|gre|ipip|mtun|irb\.32767)', re.I)


# =============================================================================
# Normalized records
# =============================================================================

@dataclass
class IpInterfaceAddress:
    """An IPv4 address configured on a device interface."""
    interface: str
    ip: str
    prefix_len: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'IpInterfaceAddress':
        return cls(
            interface=data.get('interface', ''),
            ip=data.get('ip', ''),
            prefix_len=data.get('prefix_len'),
        )

    def network(self) -> Optional[ipaddress.IPv4Network]:
        if self.prefix_len is None:
            return None
        try:
            return ipaddress.IPv4Interface(f"{self.ip}/{self.prefix_len}").network
        except ValueError:
            return None


@dataclass
class RoutingPeer:
    """One routing-protocol neighbor/peer, vendor neutral."""
    protocol: str                          # 'bgp' | 'ospf' | 'eigrp'
    peer_ip: str
    local_interface: Optional[str] = None  # given by OSPF/EIGRP; inferred for BGP
    router_id: Optional[str] = None        # OSPF neighbor ID / BGP identifier
    remote_as: Optional[str] = None
    state: Optional[str] = None
    established: bool = False
    vrf: Optional[str] = None
    source: str = "ssh"                    # 'ssh' | 'snmp'

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'RoutingPeer':
        known = {k: data.get(k) for k in cls.__dataclass_fields__ if k in data}
        return cls(**known)


# =============================================================================
# Helpers
# =============================================================================

def _is_v4(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _first(value: Any) -> str:
    """TextFSM List values come back as lists; scalar values as str."""
    if isinstance(value, list):
        return value[0] if value else ""
    return value or ""


def _as_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return value
    return [value] if value else []


def _is_default_vrf(vrf: Optional[str]) -> bool:
    return not vrf or vrf.lower() in ('default', 'global', 'master')


def _usable_address(ip: str, interface: str) -> bool:
    if not _is_v4(ip):
        return False
    addr = ipaddress.IPv4Address(ip)
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return False
    if _JUNOS_INTERNAL_IF.match(interface or ""):
        return False
    return True


def _bgp_established(state_field: str) -> bool:
    """
    Cisco/NX-OS put the prefix count in State/PfxRcd once Established, the
    FSM state name otherwise. Arista uses 'Estab'/'Established'.
    """
    s = (state_field or "").strip()
    if not s:
        return False
    if s.isdigit():
        return True
    return s.lower().startswith('estab')


def _ospf_up(state: str) -> bool:
    s = (state or "").lower()
    return s.startswith('full') or s.startswith('2way') or s.startswith('2-way')


# =============================================================================
# Exact-name template store
# =============================================================================

class TemplateStore:
    """
    Loads TextFSM templates from tfsm_templates.db by exact name.

    tfsm_fire's filter is a fuzzy AND of substrings - 'cisco_ios_show_ip_interface'
    can select cisco_ios_show_interfaces. Routing tables are parsed with the
    one template written for the command, so selection is deterministic.
    """

    _lock = threading.Lock()
    _cache: Dict[Tuple[str, str], Optional[str]] = {}

    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            db_path = Path(__file__).resolve().parent.parent / "utils" / "tfsm_templates.db"
        self.db_path = Path(db_path)

    def get(self, name: str) -> Optional[str]:
        key = (str(self.db_path), name)
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        content = None
        try:
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
            try:
                row = conn.execute(
                    "SELECT textfsm_content FROM templates WHERE cli_command = ?", (name,)
                ).fetchone()
                content = row[0] if row else None
            finally:
                conn.close()
        except sqlite3.Error as e:
            logger.warning("Template DB read failed for %s: %s", name, e)
        with self._lock:
            self._cache[key] = content
        return content

    def parse(self, name: str, output: str) -> List[Dict[str, Any]]:
        content = self.get(name)
        if not content:
            logger.warning("Template %s not found in %s", name, self.db_path)
            return []
        try:
            fsm = textfsm.TextFSM(io.StringIO(content))
            return fsm.ParseTextToDicts(output)
        except textfsm.TextFSMError as e:
            logger.debug("Template %s rejected output: %s", name, e)
            return []


# =============================================================================
# Junos regex parsers (no usable template in the DB)
# =============================================================================

_JUNOS_TERSE_IF = re.compile(r'^(?P<ifname>[a-z]+[\w\-/:.]*\d)\s+(?:up|down)\s+(?:up|down)(?P<rest>.*)$')
_JUNOS_TERSE_INET = re.compile(r'\binet\s+(?P<addr>\d+\.\d+\.\d+\.\d+)(?:/(?P<plen>\d+))?')
_JUNOS_TERSE_CONT = re.compile(r'^\s+(?:inet\s+)?(?P<addr>\d+\.\d+\.\d+\.\d+)(?:/(?P<plen>\d+))?\s*(?:-->|$)')
_JUNOS_TERSE_OTHER_FAMILY = re.compile(r'^\s+(inet6|iso|mpls|eth-switch|vpls|tnp|ccc|bridge|multiservice|aenet)\b')


def parse_junos_interfaces_terse(output: str) -> List[IpInterfaceAddress]:
    """
    Parse `show interfaces terse`.

        Interface               Admin Link Proto    Local                 Remote
        ge-0/0/0.0              up    up   inet     192.168.250.14/30
        lo0.0                   up    up   inet     192.168.255.3       --> 0/0
                                           inet6    fe80::...
        xe-0/0/1.0              up    up   inet     10.0.0.1/31
                                                    10.0.0.3/31

    Secondary inet addresses continue on following lines under the same
    logical interface. Addresses printed without a prefix (lo0 host routes)
    are kept with prefix 32.
    """
    results: List[IpInterfaceAddress] = []
    current_if: Optional[str] = None
    family_inet = False

    for line in output.splitlines():
        if not line.strip():
            continue
        m = _JUNOS_TERSE_IF.match(line)
        if m:
            current_if = m.group('ifname')
            rest = m.group('rest')
            fam = _JUNOS_TERSE_INET.search(rest)
            family_inet = bool(fam) or bool(re.search(r'\binet\b(?!6)', rest))
            if fam:
                _add_terse(results, current_if, fam.group('addr'), fam.group('plen'))
            continue
        if current_if is None:
            continue
        if _JUNOS_TERSE_OTHER_FAMILY.match(line):
            family_inet = False
            continue
        if re.match(r'^\s+inet\s', line):
            family_inet = True
        if family_inet:
            c = _JUNOS_TERSE_CONT.match(line)
            if c:
                _add_terse(results, current_if, c.group('addr'), c.group('plen'))
    return results


def _add_terse(results: List[IpInterfaceAddress], ifname: str, addr: str, plen: Optional[str]) -> None:
    if not _usable_address(addr, ifname):
        return
    results.append(IpInterfaceAddress(ifname, addr, int(plen) if plen else 32))


_JUNOS_BGP_PEER = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+)(?:\+\d+)?\s+(?P<asn>\d+(?:\.\d+)?)'
    r'\s+\d+\s+\d+\s+\d+\s+\d+\s+(?P<rest>.+)$'
)
_JUNOS_BGP_NOT_UP = {'active', 'connect', 'idle', 'opensent', 'openconfirm'}


def parse_junos_bgp_summary(output: str) -> List[RoutingPeer]:
    """
    Parse `show bgp summary` (IPv4 peers).

        Peer            AS  InPkt  OutPkt  OutQ  Flaps Last Up/Dwn State|#Active/Received/Accepted/Damped...
        192.168.250.13  65000  63    55     0     0        22:56 34/37/37/0  0/0/0/0
        10.9.9.9        65001   0     0     0     2     1d 2:03:04 Active

    Last Up/Dwn can be one token ("22:56") or two ("1d 2:03:04"), so the
    State column is not at a fixed token position. Established peers show
    RIB counts or "Establ"; anything naming an FSM state (Active, Connect,
    Idle, OpenSent, OpenConfirm) is down.
    """
    peers: List[RoutingPeer] = []
    for line in output.splitlines():
        m = _JUNOS_BGP_PEER.match(line.strip())
        if not m:
            continue
        tokens = m.group('rest').split()
        down = next((t for t in tokens if t.lower() in _JUNOS_BGP_NOT_UP), None)
        state = down or ('Establ' if 'Establ' in tokens else (tokens[-1] if tokens else ''))
        peers.append(RoutingPeer(
            protocol=NeighborProtocol.BGP.value,
            peer_ip=m.group('ip'),
            remote_as=m.group('asn'),
            state=state,
            established=down is None,
        ))
    return peers


# =============================================================================
# BGP router-id over SSH
# =============================================================================
# The summary tables (show ip bgp summary / show bgp summary) carry no peer
# router-id; SNMP's bgpPeerIdentifier does. Without it, a CDP/LLDP neighbor
# that advertises an unreachable link address has no loopback to fall back to
# on the SSH path. The neighbor detail commands carry it, filtered on-box to
# two lines per peer.

_IPV4 = r'(\d+\.\d+\.\d+\.\d+)'
_RID_NEIGHBOR = re.compile(r'BGP neighbor is ' + _IPV4)              # IOS, NX-OS, EOS
_RID_REMOTE = re.compile(r'remote router ID ' + _IPV4)
_RID_JUNOS_PEER = re.compile(r'^\s*Peer:\s+' + _IPV4)               # "Peer: 10.0.0.1+179 AS ..."
_RID_JUNOS_ID = re.compile(r'Peer ID:\s+' + _IPV4)


def parse_bgp_router_ids(output: str) -> Dict[str, str]:
    """
    peer IP -> remote BGP router-id, from neighbor detail output.

    Handles both families, filtered or not:
        BGP neighbor is 192.168.251.2,  remote AS 65101, external link
          BGP version 4, remote router ID 192.168.255.111
        Peer: 192.168.250.13+179 AS 65000 Local: 192.168.250.14+51234 AS 65300
          Peer ID: 192.168.255.1      Local ID: 192.168.255.50
    A router-id of 0.0.0.0 (session not established) is dropped.
    """
    rids: Dict[str, str] = {}
    current: Optional[str] = None
    for line in output.splitlines():
        m = _RID_NEIGHBOR.search(line) or _RID_JUNOS_PEER.search(line)
        if m:
            current = m.group(1)
            continue
        m = _RID_REMOTE.search(line) or _RID_JUNOS_ID.search(line)
        if m and current:
            if m.group(1) != '0.0.0.0':
                rids[current] = m.group(1)
            current = None
    return rids


# =============================================================================
# SSH: per-platform commands and normalizers
# =============================================================================

@dataclass
class _Spec:
    command: str
    template: Optional[str] = None                      # exact template name
    parser: Optional[Callable[[str], list]] = None      # or a direct parser


ROUTING_COMMANDS: Dict[str, Dict[str, _Spec]] = {
    'cisco_ios': {
        'ip': _Spec('show ip interface', 'cisco_ios_show_ip_interface'),
        'bgp': _Spec('show ip bgp summary', 'cisco_ios_show_ip_bgp_summary'),
        'ospf': _Spec('show ip ospf neighbor', 'cisco_ios_show_ip_ospf_neighbor'),
        'eigrp': _Spec('show ip eigrp neighbors', 'cisco_ios_show_ip_eigrp_neighbors'),
        'bgp_rid': _Spec('show ip bgp neighbors | include neighbor.is|router.ID', parser=parse_bgp_router_ids),
    },
    'cisco_nxos': {
        'ip': _Spec('show ip interface', 'cisco_nxos_show_ip_interface'),
        'bgp': _Spec('show ip bgp summary', 'cisco_nxos_show_ip_bgp_summary'),
        'ospf': _Spec('show ip ospf neighbors', 'cisco_nxos_show_ip_ospf_neighbor'),
        'eigrp': _Spec('show ip eigrp neighbors', 'cisco_nxos_show_ip_eigrp_neighbors'),
        'bgp_rid': _Spec('show ip bgp neighbors', parser=parse_bgp_router_ids),
    },
    'arista_eos': {
        'ip': _Spec('show ip interface brief', 'arista_eos_show_ip_interface_brief'),
        'bgp': _Spec('show ip bgp summary', 'arista_eos_show_ip_bgp_summary'),
        'ospf': _Spec('show ip ospf neighbor', 'arista_eos_show_ip_ospf_neighbor'),
        'bgp_rid': _Spec('show ip bgp neighbors | include neighbor.is|router.ID', parser=parse_bgp_router_ids),
    },
    'juniper_junos': {
        'ip': _Spec('show interfaces terse | no-more', parser=parse_junos_interfaces_terse),
        'bgp': _Spec('show bgp summary | no-more', parser=parse_junos_bgp_summary),
        'ospf': _Spec('show ospf neighbor | no-more', 'juniper_junos_show_ospf_neighbor'),
        'bgp_rid': _Spec('show bgp neighbor | match "Peer:|Peer ID:" | no-more', parser=parse_bgp_router_ids),
    },
}


def platform_key(vendor: Optional[DeviceVendor], show_version: str = "") -> Optional[str]:
    """Map a detected vendor (+ show version text) to a ROUTING_COMMANDS key."""
    if vendor == DeviceVendor.CISCO:
        text = (show_version or "").lower()
        if 'nx-os' in text or 'nexus' in text:
            return 'cisco_nxos'
        return 'cisco_ios'
    if vendor == DeviceVendor.ARISTA:
        return 'arista_eos'
    if vendor == DeviceVendor.JUNIPER:
        return 'juniper_junos'
    return None


def _norm_ip_records(platform: str, records: List[Dict[str, Any]]) -> List[IpInterfaceAddress]:
    out: List[IpInterfaceAddress] = []
    for r in records:
        ifname = _first(r.get('INTERFACE'))
        if not ifname:
            continue
        if platform == 'cisco_ios':
            if not _is_default_vrf(_first(r.get('VRF'))):
                continue
            ips = _as_list(r.get('IP_ADDRESS'))
            plens = _as_list(r.get('PREFIX_LENGTH'))
            for i, ip in enumerate(ips):
                plen = plens[i] if i < len(plens) and plens[i] else None
                if _usable_address(ip, ifname):
                    out.append(IpInterfaceAddress(ifname, ip, int(plen) if plen else None))
        elif platform == 'cisco_nxos':
            if not _is_default_vrf(_first(r.get('VRF_NAME'))):
                continue
            pairs = [(_first(r.get('PRIMARY_IP_ADDRESS')), _first(r.get('PRIMARY_IP_SUBNET')))]
            pairs += list(zip(_as_list(r.get('SECONDARY_IP_ADDRESS')), _as_list(r.get('SECONDARY_IP_SUBNET'))))
            for ip, subnet in pairs:
                plen = subnet.split('/', 1)[1] if subnet and '/' in subnet else None
                if _usable_address(ip, ifname):
                    out.append(IpInterfaceAddress(ifname, ip, int(plen) if plen and plen.isdigit() else None))
        elif platform == 'arista_eos':
            cidr = _first(r.get('IP_ADDRESS'))
            if '/' not in cidr:
                continue
            ip, plen = cidr.split('/', 1)
            if _usable_address(ip, ifname) and plen.isdigit():
                out.append(IpInterfaceAddress(ifname, ip, int(plen)))
    return out


def _norm_bgp_records(platform: str, records: List[Dict[str, Any]]) -> List[RoutingPeer]:
    out: List[RoutingPeer] = []
    for r in records:
        if platform == 'cisco_ios':
            ip, asn, state = r.get('BGP_NEIGHBOR'), r.get('NEIGHBOR_AS'), r.get('STATE_OR_PREFIXES_RECEIVED')
            vrf = None
        else:  # cisco_nxos, arista_eos
            ip, asn = r.get('BGP_NEIGH'), r.get('NEIGH_AS')
            state = r.get('STATE') or r.get('STATE_PFXRCD')
            vrf = r.get('VRF')
        ip = _first(ip)
        if not _is_v4(ip) or not _is_default_vrf(vrf):
            continue
        state = _first(state)
        out.append(RoutingPeer(
            protocol=NeighborProtocol.BGP.value, peer_ip=ip, remote_as=_first(asn) or None,
            state=state, established=_bgp_established(state.split()[0] if state else ""),
            vrf=vrf or None,
        ))
    return out


def _norm_ospf_records(records: List[Dict[str, Any]]) -> List[RoutingPeer]:
    out: List[RoutingPeer] = []
    for r in records:
        ip = _first(r.get('IP_ADDRESS'))
        vrf = _first(r.get('VRF'))
        if not _is_v4(ip) or not _is_default_vrf(vrf):
            continue
        state = _first(r.get('STATE'))
        out.append(RoutingPeer(
            protocol=NeighborProtocol.OSPF.value, peer_ip=ip,
            local_interface=_first(r.get('INTERFACE')) or None,
            router_id=_first(r.get('NEIGHBOR_ID')) or None,
            state=state, established=_ospf_up(state), vrf=vrf or None,
        ))
    return out


def _norm_eigrp_records(records: List[Dict[str, Any]]) -> List[RoutingPeer]:
    out: List[RoutingPeer] = []
    for r in records:
        ip = _first(r.get('IP_ADDRESS'))
        vrf = _first(r.get('VRF'))
        if not _is_v4(ip) or not _is_default_vrf(vrf):
            continue
        out.append(RoutingPeer(
            protocol=NeighborProtocol.EIGRP.value, peer_ip=ip,
            local_interface=_first(r.get('INTERFACE')) or None,
            remote_as=_first(r.get('AS')) or None,
            state='up', established=True, vrf=vrf or None,
        ))
    return out


_CLI_ERROR = re.compile(
    r'(%\s*(invalid|incomplete|ambiguous|unknown|unrecognized)|syntax error|'
    r'not running|not active|no router process|% bgp not active|is not enabled|'
    r'paginated output discarded)', re.I,
)


def collect_routing_ssh(
    exec_fn: Callable[[str], str],
    platform: str,
    templates: Optional[TemplateStore] = None,
    raw_output: Optional[Dict[str, str]] = None,
    clean_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[List[IpInterfaceAddress], List[RoutingPeer]]:
    """
    Run the platform's routing commands through exec_fn and normalize.

    exec_fn(command) -> raw output, as the SSH collector's _exec. A protocol
    that isn't configured returns an error or empty table and contributes
    nothing; it never fails the device.
    """
    specs = ROUTING_COMMANDS.get(platform)
    if not specs:
        return [], []
    templates = templates or TemplateStore()
    if clean_fn is None:
        from .ssh.parsers import OutputCleaner
        clean_fn = OutputCleaner.clean

    addrs: List[IpInterfaceAddress] = []
    peers: List[RoutingPeer] = []

    for table, spec in specs.items():
        if table == 'bgp_rid' and not any(p.protocol == NeighborProtocol.BGP.value for p in peers):
            continue  # no BGP here: don't spend a command on it
        try:
            output = exec_fn(spec.command) or ""
        except Exception as e:
            logger.debug("%s: '%s' failed: %s", platform, spec.command, e)
            continue
        if raw_output is not None:
            raw_output[f"routing_{table}"] = output
        if not output.strip() or _CLI_ERROR.search(output[:400]):
            continue
        text = clean_fn(output)
        if spec.parser:
            parsed = spec.parser(text)
            if table == 'bgp_rid':
                for p in peers:
                    if p.protocol == NeighborProtocol.BGP.value and not p.router_id:
                        p.router_id = parsed.get(p.peer_ip)
                continue
            if table == 'ip':
                addrs.extend(parsed)
            else:
                peers.extend(parsed)
            continue
        records = templates.parse(spec.template, text)
        if table == 'ip':
            addrs.extend(_norm_ip_records(platform, records))
        elif table == 'bgp':
            peers.extend(_norm_bgp_records(platform, records))
        elif table == 'ospf':
            peers.extend(_norm_ospf_records(records))
        elif table == 'eigrp':
            peers.extend(_norm_eigrp_records(records))

    return addrs, peers


# =============================================================================
# SNMP collection
# =============================================================================

IP_AD_ENT_IFINDEX = '1.3.6.1.2.1.4.20.1.2'
IP_AD_ENT_NETMASK = '1.3.6.1.2.1.4.20.1.3'
OSPF_NBR_RTR_ID = '1.3.6.1.2.1.14.10.1.3'
OSPF_NBR_STATE = '1.3.6.1.2.1.14.10.1.6'
BGP_PEER_IDENTIFIER = '1.3.6.1.2.1.15.3.1.1'
BGP_PEER_STATE = '1.3.6.1.2.1.15.3.1.2'
BGP_PEER_REMOTE_AS = '1.3.6.1.2.1.15.3.1.9'

_OSPF_STATE = {1: 'down', 2: 'attempt', 3: 'init', 4: '2way', 5: 'exchangeStart',
               6: 'exchange', 7: 'loading', 8: 'full'}
_BGP_STATE = {1: 'idle', 2: 'connect', 3: 'active', 4: 'opensent', 5: 'openconfirm',
              6: 'established'}


def _index_ip(oid: str, base: str, trailing: int = 0) -> Optional[str]:
    """IPv4 address embedded in an OID index after `base` (minus `trailing` sub-ids)."""
    suffix = oid[len(base):].lstrip('.').split('.')
    if trailing:
        suffix = suffix[:-trailing]
    if len(suffix) != 4:
        return None
    ip = '.'.join(suffix)
    return ip if _is_v4(ip) else None


async def get_routing_snmp(
    target: str,
    auth: Any,
    interfaces_by_index: Dict[int, Any],
    engine: Any = None,
    timeout: float = 5.0,
    verbose: bool = False,
) -> Tuple[List[IpInterfaceAddress], List[RoutingPeer]]:
    """
    Walk ipAddrTable, ospfNbrTable and bgpPeerTable.

    interfaces_by_index: ifIndex -> Interface (from get_interface_table) to
    name the interface each address sits on.
    """
    from .snmp.walker import SNMPWalker
    from .snmp.parsers import decode_ip, decode_int

    walker = SNMPWalker(engine=engine, auth=auth, default_timeout=timeout, verbose=verbose)

    def ifname(idx: Optional[int]) -> str:
        iface = interfaces_by_index.get(idx) if idx is not None else None
        return getattr(iface, 'name', None) or (f"ifIndex_{idx}" if idx is not None else "")

    # --- interface addresses ---
    addrs: List[IpInterfaceAddress] = []
    if_rows = await walker.walk(target, IP_AD_ENT_IFINDEX, auth)
    mask_rows = await walker.walk(target, IP_AD_ENT_NETMASK, auth)
    masks: Dict[str, int] = {}
    for oid, value in mask_rows:
        ip = _index_ip(oid, IP_AD_ENT_NETMASK)
        mask = decode_ip(value)
        if ip and _is_v4(mask):
            masks[ip] = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    for oid, value in if_rows:
        ip = _index_ip(oid, IP_AD_ENT_IFINDEX)
        name = ifname(decode_int(value))
        if ip and _usable_address(ip, name):
            addrs.append(IpInterfaceAddress(name, ip, masks.get(ip)))

    peers: List[RoutingPeer] = []

    # --- OSPF: index = ospfNbrIpAddr.ospfNbrAddressLessIndex ---
    rtr_ids: Dict[str, str] = {}
    for oid, value in await walker.walk(target, OSPF_NBR_RTR_ID, auth):
        ip = _index_ip(oid, OSPF_NBR_RTR_ID, trailing=1)
        if ip:
            rtr_ids[ip] = decode_ip(value)
    for oid, value in await walker.walk(target, OSPF_NBR_STATE, auth):
        ip = _index_ip(oid, OSPF_NBR_STATE, trailing=1)
        if not ip:
            continue
        state = _OSPF_STATE.get(decode_int(value) or 0, 'unknown')
        peers.append(RoutingPeer(
            protocol=NeighborProtocol.OSPF.value, peer_ip=ip,
            router_id=rtr_ids.get(ip), state=state,
            established=state in ('full', '2way'), source='snmp',
        ))

    # --- BGP: index = bgpPeerRemoteAddr ---
    idents: Dict[str, str] = {}
    for oid, value in await walker.walk(target, BGP_PEER_IDENTIFIER, auth):
        ip = _index_ip(oid, BGP_PEER_IDENTIFIER)
        if ip:
            idents[ip] = decode_ip(value)
    remote_as: Dict[str, str] = {}
    for oid, value in await walker.walk(target, BGP_PEER_REMOTE_AS, auth):
        ip = _index_ip(oid, BGP_PEER_REMOTE_AS)
        asn = decode_int(value)
        if ip and asn is not None:
            remote_as[ip] = str(asn)
    for oid, value in await walker.walk(target, BGP_PEER_STATE, auth):
        ip = _index_ip(oid, BGP_PEER_STATE)
        if not ip:
            continue
        state = _BGP_STATE.get(decode_int(value) or 0, 'unknown')
        rid = idents.get(ip)
        peers.append(RoutingPeer(
            protocol=NeighborProtocol.BGP.value, peer_ip=ip,
            router_id=rid if rid and rid != '0.0.0.0' else None,
            remote_as=remote_as.get(ip), state=state,
            established=state == 'established', source='snmp',
        ))

    if verbose:
        print(f"  [routing] {target}: {len(addrs)} addresses, {len(peers)} routing peers (SNMP)")
    return addrs, peers


# =============================================================================
# Peers -> neighbors
# =============================================================================

def connected_interface(peer_ip: str, addrs: Iterable[IpInterfaceAddress]) -> Optional[str]:
    """Local interface whose connected subnet contains peer_ip (longest prefix)."""
    try:
        target = ipaddress.IPv4Address(peer_ip)
    except ValueError:
        return None
    best: Optional[Tuple[int, str]] = None
    for a in addrs:
        net = a.network()
        if net is None or net.prefixlen >= 32 or a.ip == peer_ip:
            continue
        if target in net and (best is None or net.prefixlen > best[0]):
            best = (net.prefixlen, a.interface)
    return best[1] if best else None


def build_routing_neighbors(
    existing: Iterable[Neighbor],
    peers: Iterable[RoutingPeer],
    addrs: List[IpInterfaceAddress],
    normalize: Callable[[str], str],
) -> List[Neighbor]:
    """
    Turn routing peers into Neighbor records for links CDP/LLDP did not cover.

    remote_device/remote_interface are left empty here; they are filled by
    resolve_routing_neighbors() once the peer is (or isn't) discovered.
    """
    covered = {
        normalize(n.local_interface)
        for n in existing
        if n.protocol in (NeighborProtocol.CDP, NeighborProtocol.LLDP) and n.local_interface
    }
    chosen: Dict[str, Tuple[int, Neighbor]] = {}

    for p in peers:
        if not p.established or not _is_v4(p.peer_ip):
            continue
        local = connected_interface(p.peer_ip, addrs)
        if p.local_interface and (local is None or p.protocol != NeighborProtocol.BGP.value):
            # IGPs name the interface; trust it over the subnet match
            local = p.local_interface
        if not local:
            continue  # multihop / loopback session: no link to draw
        key = normalize(local)
        if key in covered:
            continue
        proto = NeighborProtocol(p.protocol)
        desc = proto.value.upper() + (f" AS{p.remote_as}" if p.remote_as else "")
        n = Neighbor(
            local_interface=local,
            remote_device="",
            remote_interface="",
            remote_ip=p.peer_ip,
            remote_description=desc,
            protocol=proto,
            remote_router_id=p.router_id,
        )
        rank = _PROTOCOL_PREFERENCE[proto]
        if key not in chosen or rank < chosen[key][0]:
            chosen[key] = (rank, n)

    return [n for _, n in chosen.values()]


def fill_neighbor_addresses(
    neighbors: Iterable[Neighbor],
    peers: Iterable[RoutingPeer],
    addrs: List[IpInterfaceAddress],
    normalize: Callable[[str], str],
) -> int:
    """
    Give address-less CDP/LLDP neighbors the address of the routing peer on
    the same local interface. Returns how many were filled.

    Some LLDP sources carry no management address at all - Junos 14.x rejects
    `show lldp neighbors detail` and the summary has no address column - so
    the neighbor can only be dialed by name. The routing table usually holds
    the peer on that link: its link address, and its router-id for the
    loopback fallback. Filled only when exactly one established peer sits on
    the interface, so a shared segment never guesses.
    """
    by_if: Dict[str, List[RoutingPeer]] = {}
    for p in peers:
        if not p.established or not _is_v4(p.peer_ip):
            continue
        local = connected_interface(p.peer_ip, addrs) or p.local_interface
        if local:
            by_if.setdefault(normalize(local), []).append(p)

    filled = 0
    for n in neighbors:
        if n.remote_ip or n.protocol not in (NeighborProtocol.CDP, NeighborProtocol.LLDP):
            continue
        cands = by_if.get(normalize(n.local_interface or ""), [])
        ips = {p.peer_ip for p in cands}
        if len(ips) != 1:
            continue
        n.remote_ip = ips.pop()
        n.remote_router_id = next((p.router_id for p in cands if p.router_id), None)
        filled += 1
    return filled


# =============================================================================
# Post-collection resolution
# =============================================================================

def build_ip_index(devices: Iterable[Any]) -> Dict[str, List[Tuple[Any, Optional[str]]]]:
    """IPv4 -> [(device, interface)] across all devices. Duplicates kept."""
    index: Dict[str, List[Tuple[Any, Optional[str]]]] = {}
    for d in devices:
        seen = set()
        for a in getattr(d, 'ip_addresses', None) or []:
            index.setdefault(a.ip, []).append((d, a.interface))
            seen.add(a.ip)
        if d.ip_address and _is_v4(d.ip_address) and d.ip_address not in seen:
            index.setdefault(d.ip_address, []).append((d, None))
    return index


def resolve_routing_neighbors(
    devices: List[Any],
    canonical: Callable[[Any], str],
) -> None:
    """
    Fill remote_device/remote_interface on routing neighbors, in place.

    Idempotent: recomputed from remote_ip / remote_router_id every call, so
    each live-preview pass picks up peers discovered at later depths.

    An IP owned by more than one device (anycast gateways, overlapping VRF
    space) is ambiguous and not used to name the peer.
    """
    index = build_ip_index(devices)

    def owner(ip: Optional[str], me: Any) -> Optional[Tuple[Any, Optional[str]]]:
        if not ip:
            return None
        hits = [(d, i) for d, i in index.get(ip, []) if d is not me]
        if len({id(d) for d, _ in hits}) != 1:
            return None
        # prefer an entry that names the interface
        hits.sort(key=lambda h: h[1] is None)
        return hits[0]

    for d in devices:
        for n in d.neighbors:
            if n.protocol not in ROUTING_PROTOCOLS:
                continue
            hit = owner(n.remote_ip, d)
            if hit:
                peer, iface = hit
                n.remote_device = canonical(peer)
                n.remote_interface = iface or n.remote_ip
                continue
            hit = owner(getattr(n, 'remote_router_id', None), d)
            if hit:
                # Reached by router-id (loopback); the link-side address
                # is not on that device's address list, so name the port by IP.
                n.remote_device = canonical(hit[0])
                n.remote_interface = n.remote_ip
                continue
            n.remote_device = n.remote_ip
            n.remote_interface = n.remote_ip
