# Secure Cartography 2

**Network Discovery and Topology Mapping**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![PyQt6](https://img.shields.io/badge/GUI-PyQt6-green.svg)](https://www.riverbankcomputing.com/software/pyqt/)
[![PyPI](https://img.shields.io/pypi/v/seccart2)](https://pypi.org/project/seccart2/)

Secure Cartography crawls your network via SNMP and SSH, maps the topology from CDP/LLDP neighbors and, optionally, BGP/OSPF/EIGRP neighbor tables, and inventories what is attached to every switch port — vendor, IP, and the name it advertises — all from a single desktop application with zero server infrastructure. Built by a network engineer, for network engineers. It is a point-in-time discovery tool, not a monitor; see [Limits](#limits).

![Crawl in progress](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/main_crawling_light.png)

---

## What It Does

**Discover** → **Inventory** → **Visualize** → **Arrange** → **Export**

1. **Discover** your network from a seed IP using SNMP (v2c/v3) with SSH fallback — CDP and LLDP neighbor crawling across Cisco, Arista, Juniper, and more, plus routing-table neighbors for the links CDP/LLDP can't see
2. **Inventory** what is plugged in: a second pass collects config, inventory, MAC and ARP tables over SSH, and the attached-devices report lists every endpoint by switch port with vendor, category and IP
3. **Visualize** the topology in an interactive Cytoscape.js viewer with vendor coloring and platform icons
4. **Arrange** nodes interactively and save your layout — positions persist across sessions
5. **Export** to Draw.io (position-matched to your viewer layout), yEd GraphML, PNG, CSV, or JSON

No database. No web server. No Docker. Just `pip install seccart2` and go.

---

## Highlights

| Feature | Description |
|---------|-------------|
| **Layout persistence** | Save/restore node positions in `.layout.json` sidecar files — arrangements survive across sessions |
| **Position-matched Draw.io export** | Draw.io output mirrors your interactive viewer layout instead of computing its own |
| **Focus maps** | Select a node, open a 1-hop neighborhood view for troubleshooting adjacencies |
| **NX-OS platform detection** | tfsm_fire parses `show version` into clean platform strings like "Cisco Nexus9000 C9504 9.3(11)" |
| **LLDP port resolution** | Cascading fallback resolves garbage port IDs from Juniper, Linux, and Arista |
| **sysName dedup** | Multi-homed devices discovered via different IPs no longer produce duplicate nodes |
| **Ghost node filter** | NX-OS command artifacts eliminated from topology |
| **Hosts file support** | `--hosts-file` enables discovery in environments without DNS |
| **Attached devices** | Endpoints by switch port with IEEE vendor, category and IP — cameras, POS, consoles, rogue switches and APs, servers and VMs |
| **MAC Table tab** | Any switch's full MAC table in the map viewer, annotated with vendor, IP and uplinks |
| **Balloon layout** | yEd-style radial tree for large discoveries |
| **Routing-neighbor discovery** | Mixed-vendor links with no common L2 protocol (CDP-only Cisco ↔ LLDP-only Arista/Juniper) are found from BGP/OSPF/EIGRP neighbor tables and drawn dashed |
| **Unreachable-address fallback** | A neighbor advertising a link address you can't reach is retried via the hosts file, then its routing router-id (usually the loopback), then DNS |

---

## Features

### Discovery Engine
- **SNMP-first discovery** with automatic SSH fallback
- **CDP and LLDP** neighbor detection across vendors
- **Platform detection via tfsm_fire** — structured parsing of `show version` output instead of regex on raw text
- **Two-pass LLDP resolution** — correctly handles lldpLocPortNum vs ifIndex
- **LLDP remote port resolution** — cascading fallback for Juniper/Linux garbage port IDs
- **Link merging** — a link is drawn when either side reports it; devices that could not be logged into still appear, as leaves, from what their neighbors advertised
- **Neighbor-name aliasing** — a device its neighbors know by another name (`c324.iad1` vs sysName `c324`) is merged into one node by management IP, or by an unambiguous bare name
- **Concurrent crawling** — discover 20+ devices simultaneously
- **Post-discovery sysName dedup** — multi-homed devices produce one node, not duplicates
- **Ghost node filtering** — NX-OS command artifacts eliminated from topology
- **Depth-limited recursion** — control how far the crawler goes
- **Exclusion patterns** — substrings matched against what a neighbor advertises (name, platform, LLDP/CDP description) before dialing, and against the device's own sysDescr, hostname and sysName after login; matches are neither crawled nor drawn
- **Description-named neighbors** — NIC firmware LLDP agents that advertise a model string as their name (Broadcom) are keyed by chassis ID, so separate NICs stay separate nodes
- **No-DNS mode** — use IPs directly from neighbor tables (home lab friendly)
- **Hosts file resolution** — `--hosts-file` for environments without DNS
- **Routing-neighbor discovery** (opt-in) — reads interface addresses and BGP/OSPF/EIGRP neighbor tables over SSH (IOS, NX-OS, EOS, Junos) or SNMP (IP-MIB, OSPF-MIB, BGP4-MIB) and crawls peers on links with no CDP/LLDP neighbor; see [Routing Neighbors](#routing-neighbors)

### Topology Viewer & Map Management
- **Embedded Cytoscape.js viewer** — interactive network visualization with pan, zoom, drag
- **Vendor-specific styling** — Cisco (blue), Arista (green), Juniper (orange) with platform icons
- **Layout persistence** — save node positions to `.layout.json` sidecar files, auto-restored on reopen
- **Focus maps** — select nodes and open a 1-hop neighborhood viewer for troubleshooting
- **Ten layout algorithms** — Dagre, fCoSE, Cola, breadthfirst, concentric, a yEd-style balloon tree, and more
- **Connected-only filtering** — hide orphan and leaf nodes for infrastructure-only views
- **Undiscovered peer nodes** — referenced but unreachable devices shown with dashed borders, with the platform, IP and raw strings their neighbors advertised, and whether login failed or the device was never dialed
- **Device detail modal** — overview, hardware, interfaces, neighbors, ARP, and from the second pass inventory, config and the MAC table, loaded on demand
- **Map doctor** — `python tools/map_doctor.py <folder>` explains any discovered device that sits alone on the map
- **Theme-aware** — visualization follows the Dark/Light theme
- **Node editing** — double-click to update device details, poll via SNMP

### Draw.io Export
One-click export to Draw.io format for professional network documentation:

- **Position-matched layout** — Draw.io output mirrors your interactive viewer arrangement
- **Cisco mxgraph stencils** — native Draw.io shapes for switches, routers, firewalls
- **Vendor coloring** — automatic fill colors (Cisco blue, Juniper orange, Arista green)
- **Interface labels** — port-to-port connections preserved on edges
- **Hierarchical fallback** — tree layout when no viewer positions are available
- **Universal compatibility** — open in Draw.io desktop, web (diagrams.net), or VS Code extension

### Additional Export Formats
| Format | Use Case |
|--------|----------|
| **yEd (GraphML)** | Professional diagrams with automatic layouts and port labels |
| **PNG** | Quick image export for reports and presentations |
| **CSV** | Device inventory for spreadsheets and downstream tooling |
| **JSON** | Raw topology data for custom processing |

### Scale
Secure Cartography handles production-sized networks — the topology viewer, Draw.io, and yEd exports all work at 300+ node scale with hundreds of connections.

### Credential Management
- **Encrypted SQLite vault** — AES-256-GCM encryption at rest
- **Multiple credential types** — SSH (password + key), SNMPv2c, SNMPv3
- **Priority ordering** — try credentials in sequence until one works
- **Credential discovery** — auto-detect which credentials work on which devices

### Interactive Device Polling
Poll individual devices directly from the Map Viewer for on-demand identification and inventory — no full discovery required.

- **SNMP fingerprinting** — identifies vendor, model, OS version via Rapid7 Recog patterns
- **Interface inventory** — collects ifTable with MAC addresses and OUI vendor lookup
- **ARP table collection** — neighbor IP/MAC mappings with vendor identification
- **Two operating modes**:
  - **Local mode** — direct SNMP using pysnmp-lextudio (works on Windows/Linux/Mac)
  - **Proxy mode** — for targets only reachable from a jump host ([SNMP Proxy](https://github.com/scottpeterman/securecartography2/blob/main/snmp_proxy/README.md))
- **Export to Excel** — multi-sheet workbook with Summary, Interfaces, and ARP data

### Themed GUI
- **Two themes** — Dark (default) and Light, neutral palettes with a single blue accent
- **Real-time progress** — live counters, depth tracking, log output
- **Responsive design** — UI remains interactive during discovery
- **Click-to-inspect** — node details (hostname, IP, platform) on selection

### Supported Platforms
| Vendor | SNMP | SSH |
|--------|------|-----|
| Cisco IOS/IOS-XE | ✓ | ✓ |
| Cisco NX-OS | ✓ | ✓ |
| Arista EOS | ✓ | ✓ |
| Juniper JUNOS | ✓ | ✓ |

Others will appear via SNMP sysDescr fingerprinting; vendor-specific testing has focused on the above.

---

## Screenshots

All screenshots come from a synthetic two-datacenter network, generated by
`tools/demo_screenshots.py`, so no real network data appears in them. Rerun it
after UI changes: `python tools/demo_screenshots.py --out screenshots` (light
theme by default; `--theme both` for dark as well). With the draw.io desktop
CLI on PATH it also renders the Draw.io export to `drawio_export.png`.



**Complete** - 6 levels, 72 devices, failures and not-dialed neighbors accounted for; Routing Neighbors on

![Crawl complete](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/main_complete_light.png)

**Map viewer** - hierarchical layout, discovered devices only; parallel uplinks carry one stacked port label per member

![Map viewer](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/map_viewer_light.png)

**Routing neighbors** - Focus Map of the WAN and internet edge: Cisco ASR (CDP only) peering eBGP with Juniper MX (LLDP only), and an OSPF-only DC interconnect. Dashed links were learned from routing tables; the two transit providers appear as external BGP peers

![Routing neighbors](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/routing_links_light.png)

**Device detail** - system, hardware, interfaces, neighbors and ARP from the crawl

![Device detail](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/device_card_light.png)

**Neighbors** - per-port CDP/LLDP detail behind each map edge, filterable

![Device neighbors](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/device_neighbors_light.png)

**Jump hosts** - route SSH through a bastion, with a live rule test

![Jump hosts](https://raw.githubusercontent.com/scottpeterman/securecartography2/refs/heads/main/screenshots/jump_hosts_light.png)

---

## Limits

Secure Cartography is accurate about what it saw, when it looked. Know where that stops:

- **Point in time.** A crawl is a snapshot of neighbors, MAC and ARP tables as they were during the run. Nothing is watched afterward; compare runs to see change.
- **Endpoint inventory needs SSH.** MAC tables and the SSH ARP table come from the CLI second pass (Full Collection / `audit enrich`). Devices reached only over SNMP are mapped but contribute no MAC table, and SNMP does not traverse jump hosts.
- **Parser coverage.** MAC and ARP tables are parsed for Cisco IOS/IOS-XE/NX-OS, Arista EOS and Juniper (ELS and non-ELS). Arista and Junos, including QFX5100 on 14.1X53, have been run against production networks; IOS and NX-OS against their documented output formats. Other vendors still map, but contribute no endpoints.
- **An endpoint gets an IP only if a device in the map holds its ARP entry.** Behind a gateway that was not discovered or collected — an OOB network's router, a carrier CPE — endpoints appear without an IP.
- **Exclusion can only use what was advertised.** A neighbor that advertises just a name is dialed; if its own sysDescr then matches it is dropped, but if login fails it stays on the map as a failed node. Old Junos that rejects `show lldp neighbors detail` reports names only, so this happens more behind it.
- **One-sided links are trusted.** A link is drawn when either end reports it, so a neighbor that misreports its port or name shows that way.
- **Vendor names are only as current as the OUI data.** The default is the snapshot bundled with `netaddr`; run `python -m sc2.scng.audit oui-update` for the current IEEE registries. Software-defined (locally administered) MACs — private phone MACs, pods, VM and bridge interfaces — carry no vendor at all; known KVM, Docker and OVN ranges are named.
- **Categories and flags are heuristics.** Categories are keyword rules on the vendor name (extend them with `--categories`). The multi-MAC flag marks ports with several MACs and no CDP/LLDP neighbor; a hypervisor without LLDP trips it as readily as an unmanaged switch does.
- **Platform testing** has focused on Cisco, Arista and Juniper; others are identified through SNMP sysDescr fingerprinting.

---

## Installation

### Prerequisites
- Python 3.10 or higher
- pip

### From PyPI
```bash
pip install seccart2

# Optional: PDF audit reports
pip install "seccart2[audit]"
```

### From Source
```bash
git clone https://github.com/scottpeterman/securecartography2.git
cd securecartography2
pip install -e .
```

### Entry Points
| Command | Equivalent |
|---------|------------|
| `seccart2` | `python -m sc2` (or `python -m sc2.ui`) |
| `seccart2-creds` | `python -m sc2.scng.creds` |
| `seccart2-discover` | `python -m sc2.scng.discovery` |
| `seccart2-audit` | `python -m sc2.scng.audit` |

---

## Quick Start

### 1. Initialize the Credential Vault
```bash
# Create vault and set master password
python -m sc2.scng.creds init

# Add SNMP credential
python -m sc2.scng.creds add snmpv2c snmp-readonly --community public

# Add SSH credential  
python -m sc2.scng.creds add ssh network-admin --username admin

# List credentials
python -m sc2.scng.creds list
```

### 2. Test Connectivity
```bash
# Quick SNMP test (no vault needed)
python -m sc2.scng.discovery test 192.168.1.1 --community public

# Test with vault credentials
python -m sc2.scng.discovery device 192.168.1.1
```

### 3. Run Discovery
```bash
# Basic crawl
python -m sc2.scng.discovery crawl 192.168.1.1 -d 3

# With options
python -m sc2.scng.discovery crawl 192.168.1.1 10.0.0.1 -d 5 --domain corp.example.com --exclude "phone,wireless,linux" --output ./network_maps

# Mixed-vendor network: also crawl BGP/OSPF/EIGRP peers
python -m sc2.scng.discovery crawl 192.168.1.1 -d 5 --routing-neighbors --hosts-file ./hosts.txt --output ./network_maps
```

### 4. Launch GUI
```bash
python -m sc2.ui
```

### Jump Host Workflow
When your desktop doesn't have SNMP access:

1. SSH to a jump host with network access
2. Run discovery via CLI: `python -m sc2.scng.discovery crawl ...`
3. Copy the output directory back to your desktop
4. Open `map.json` in the GUI map viewer

### Routing Neighbors

CDP and LLDP only see a link when both ends speak the same protocol. In a
mixed-vendor network that leaves gaps: a Cisco router running CDP only and an
Arista or Juniper running LLDP only share a link neither table shows. If they
run BGP, OSPF or EIGRP across it, the routing neighbor table can.

Turn on **Routing Neighbors** in the GUI, or pass `--routing-neighbors`:

- Each device's interface addresses and BGP/OSPF/EIGRP neighbors are read (SSH: IOS, NX-OS, EOS, Junos; SNMP: IP-MIB, OSPF-MIB, BGP4-MIB - EIGRP is SSH only)
- An established peer on a connected subnet, on an interface with no CDP/LLDP neighbor, becomes a link and is crawled
- The far end is named by matching the peer address against every discovered device's interfaces, so both ports appear on the link
- Links learned this way are drawn **dashed**; `map.json` records each connection's source in `protocols`
- The route table (RIB) is never read - neighbor tables are small; a full table is not

**Loopback-managed networks.** Link addresses are often unreachable from the
discovery host. When a neighbor's advertised address fails, SC2 retries its
name in the hosts file, then the peer's routing router-id (normally the
loopback), then DNS. `tools/sessions_to_hosts.py` builds a hosts file from an
existing sessions YAML.

Not covered: IS-IS, static-only links, IPv6 and non-default VRFs.

---

## Architecture

```
sc2/
├── scng/                      # Discovery engine
│   ├── creds/                 # Credential vault
│   │   ├── vault.py           # Encrypted SQLite storage
│   │   ├── models.py          # SSH, SNMPv2c, SNMPv3 dataclasses
│   │   ├── resolver.py        # Credential testing & discovery
│   │   └── cli.py             # Credential management CLI
│   │
│   ├── discovery/             # Discovery engine
│   │   ├── engine.py          # Async orchestration, crawl logic
│   │   ├── models.py          # Device, Neighbor, Interface
│   │   ├── cli.py             # Discovery CLI
│   │   │
│   │   ├── snmp/              # SNMP collection
│   │   │   ├── walker.py      # Async GETBULK table walks
│   │   │   └── collectors/    # system, interfaces, lldp, cdp, arp
│   │   │
│   │   └── ssh/               # SSH fallback
│   │       ├── client.py      # Paramiko wrapper
│   │       ├── collector.py   # Vendor detection, command execution
│   │       └── parsers.py     # TextFSM integration
│   │
│   └── utils/
│       └── tfsm_fire.py       # TextFSM auto-template selection
│
├── export/                    # Export modules
│   ├── graphml_exporter.py    # yEd GraphML export
│   └── drawio_exporter.py     # Draw.io export with vendor styling
│
└── ui/                        # PyQt6 GUI
    ├── themes.py              # Theme system (Dark/Light)
    ├── login.py               # Vault unlock dialog
    ├── main_window.py         # Main application window
    ├── help_dialog.py         # Help system (GUI/CLI docs)
    │
    ├── assets/
    │   └── icons_lib/
    │       └── platform_icon_drawio.json  # Draw.io icon mappings
    │
    └── widgets/               # Custom themed widgets
        ├── panel.py               # Base panel with title bar
        ├── connection_panel.py    # Seeds, domains, excludes
        ├── credentials_panel.py   # Credential management UI
        ├── discovery_options.py   # Depth, concurrency, toggles
        ├── output_panel.py        # Output directory config
        ├── progress_panel.py      # Stats, progress bar
        ├── discovery_log.py       # Styled log output
        ├── discovery_controller.py # Discovery↔UI bridge with throttled events
        ├── topology_preview_panel.py  # Preview container (singleton)
        ├── topology_viewer.py     # QWebEngineView + Cytoscape.js bridge
        ├── topology_viewer.html   # Cytoscape.js visualization
        ├── map_viewer_dialog.py   # Full-screen topology viewer
        ├── tag_input.py           # Tag/chip input widget
        ├── toggle_switch.py       # iOS-style toggle
        └── stat_box.py            # Counter display boxes
```

---

## Topology Viewer

The Map Viewer is the centerpiece of the documentation workflow. Arrange your topology interactively, save the layout, and export to Draw.io — the output mirrors what you see on screen.

```
Discovery → map.json → Interactive Viewer → Save Layout → Draw.io Export (position-matched)
                                          → Focus Map (1-hop neighborhood)
                                          → PNG / CSV / GraphML / JSON
```

See the [Features](#topology-viewer--map-management) section above for full details.

---

## CLI Reference

Secure Cartography provides two CLI modules that can be used independently of the GUI:

- `sc2.scng.creds` - Credential vault management
- `sc2.scng.discovery` - Network discovery engine

Both CLIs support `--help` on all commands and subcommands.

---

### Credential Management (`sc2.scng.creds`)

```
usage: scng-creds [-h] [--vault-path VAULT_PATH] [--password PASSWORD]
                  {init,unlock,add,list,show,remove,set-default,test,discover,change-password,deps} ...
```

#### Global Options

| Option | Description |
|--------|-------------|
| `-v, --vault-path` | Path to vault database (default: `~/.seccart2/credentials.db`) |
| `-p, --password` | Vault password (or set `SCNG_VAULT_PASSWORD` env var) |

#### Commands

##### `init` - Initialize a new vault
```bash
python -m sc2.scng.creds init
python -m sc2.scng.creds init --vault-path /path/to/custom.db
```

##### `add` - Add credentials
```bash
# SSH with password (prompts for password)
python -m sc2.scng.creds add ssh admin-cred --username admin --password

# SSH with key file
python -m sc2.scng.creds add ssh key-cred --username automation --key-file ~/.ssh/id_rsa

# SNMPv2c
python -m sc2.scng.creds add snmpv2c readonly --community public

# SNMPv3 (authPriv)
python -m sc2.scng.creds add snmpv3 snmpv3-cred --username snmpuser --auth-protocol sha256 --auth-password authpass123 --priv-protocol aes --priv-password privpass123
```

`--priv-protocol` takes `des`, `aes` (AES-128), `aes192` or `aes256`. AES-128 needs no key
extension and interoperates everywhere. For AES-192/256, SC2 uses the Reeder (Cisco-style)
key extension; agents that use the Blumenthal variant may reject it.

##### `list` - List all credentials
```bash
python -m sc2.scng.creds list
```
Output shows credential name, type, priority, and default status.

##### `show` - Show credential details
```bash
python -m sc2.scng.creds show admin-cred
python -m sc2.scng.creds show admin-cred --reveal  # Show passwords/communities
```

##### `remove` - Delete a credential
```bash
python -m sc2.scng.creds remove old-credential
```

##### `set-default` - Set credential as default for its type
```bash
python -m sc2.scng.creds set-default admin-cred
```

##### `test` - Test credential against a host
```bash
python -m sc2.scng.creds test admin-cred 192.168.1.1
python -m sc2.scng.creds test readonly 10.0.0.1
```

##### `discover` - Find which credentials work on a host
```bash
python -m sc2.scng.creds discover 192.168.1.1
```
Tests all credentials and reports which ones succeed.

##### `change-password` - Change vault master password
```bash
python -m sc2.scng.creds change-password
```

##### `deps` - Check required dependencies
```bash
python -m sc2.scng.creds deps
```

---

### Network Discovery (`sc2.scng.discovery`)

```
usage: scng.discovery [-h] {test,device,crawl} ...
```

#### Commands

##### `test` - Quick SNMP connectivity test (no vault required)
```bash
python -m sc2.scng.discovery test 192.168.1.1 --community public
python -m sc2.scng.discovery test 192.168.1.1 --community public --verbose
```

##### `device` - Discover a single device
```bash
python -m sc2.scng.discovery device 192.168.1.1
python -m sc2.scng.discovery device core-switch.example.com --output ./results
```

##### `crawl` - Recursive network discovery
```
usage: scng.discovery crawl [-h] [-d DEPTH] [--domain DOMAINS] [--exclude EXCLUDE_PATTERNS]
                            [-o OUTPUT] [-v] [--routing-neighbors] [--no-dns]
                            [--device-deadline DEVICE_DEADLINE] [-c CONCURRENCY] [-t TIMEOUT]
                            [--no-color] [--timestamps] [--json-events] [--emulate LOOKUP_JSON]
                            [--jump-config PATH] [--hosts-file FILE]
                            seeds [seeds ...]
```

| Option | Description |
|--------|-------------|
| `seeds` | One or more seed IP addresses or hostnames |
| `-d, --depth` | Maximum discovery depth (default: 3) |
| `--domain` | Domain suffix for hostname resolution (repeatable) |
| `--exclude` | Exclusion patterns for devices to skip (repeatable, comma-separated) |
| `-o, --output` | Output directory for results |
| `-v, --verbose` | Enable debug output |
| `--routing-neighbors` | Also read BGP/OSPF/EIGRP neighbor tables and crawl peers on links with no CDP/LLDP neighbor (a few extra commands/walks per device) |
| `--no-dns` | Disable DNS lookups; use IPs from LLDP/CDP directly |
| `--device-deadline` | Absolute seconds per device, all attempts included (default: 300, 0 = no limit) |
| `--hosts-file` | Hosts-format file (`IP name [name...]`) checked before DNS, and when an advertised address fails |
| `--jump-config` | Jump-host YAML (default: `~/.seccart2/jump_hosts.yaml` if present); SSH only |
| `-c, --concurrency` | Maximum parallel discoveries (default: 20) |
| `-t, --timeout` | SNMP timeout in seconds (default: 5) |
| `--no-color` | Disable colored terminal output |
| `--timestamps` | Show timestamps in log output |
| `--json-events` | Output events as JSON lines (for GUI/automation integration) |

#### Crawl Examples

```bash
# Basic crawl from single seed
python -m sc2.scng.discovery crawl 192.168.1.1

# Multiple seeds with depth limit
python -m sc2.scng.discovery crawl 10.1.1.1 10.2.1.1 --depth 5

# With domain suffix for DNS resolution
python -m sc2.scng.discovery crawl core-sw01 --domain corp.example.com --domain example.com

# Exclude devices by pattern (matches hostname, sys_name, or sysDescr)
python -m sc2.scng.discovery crawl 192.168.1.1 --exclude "linux,vmware,phone"

# Multiple exclude flags also work
python -m sc2.scng.discovery crawl 192.168.1.1 --exclude "linux" --exclude "phone" --exclude "wireless"

# Home lab mode (no DNS, faster)
python -m sc2.scng.discovery crawl 192.168.1.1 --no-dns

# High concurrency for large networks
python -m sc2.scng.discovery crawl 10.0.0.1 -c 50 -d 10 -o ./enterprise_map

# Mixed-vendor network with loopback management
python -m sc2.scng.discovery crawl 10.0.0.1 -d 6 --routing-neighbors --hosts-file ./hosts.txt -o ./wan_map

# Full production example
python -m sc2.scng.discovery crawl core-rtr-01.dc1.example.com core-rtr-01.dc2.example.com --depth 8 --domain dc1.example.com --domain dc2.example.com --exclude "linux,esxi,vcenter,phone,wireless,ups" --concurrency 30 --timeout 10 --output ./network_discovery_$(date +%Y%m%d) --verbose
```

#### Exclusion Patterns

The `--exclude` option filters devices from propagating the crawl. Patterns are:

- **Case-insensitive** substring matches
- **Comma-separated** for multiple patterns in one flag
- Matched against **three fields**: `sysDescr`, `hostname`, and `sys_name`

This means exclusions work for both SNMP-discovered devices (via sysDescr) and SSH-discovered devices (via hostname).

| Pattern | Matches |
|---------|---------|
| `linux` | Any device with "linux" in sysDescr, hostname, or sys_name |
| `rtr-lab,sw-test` | Devices with "rtr-lab" OR "sw-test" in any field |
| `phone,wireless,ap-` | Common patterns to skip IP phones and APs |

**Note:** Excluded devices are still discovered (credentials tested, data collected), but their neighbors are not queued for further discovery. This prevents the crawl from expanding through non-network infrastructure.

### Attached Devices (`sc2.scng.audit attached`)

What is plugged into the network, by switch port. `audit collect` and `audit enrich` now also save each switch's forwarding table to `mac_table.txt` beside `device.json` (Cisco IOS/IOS-XE/NX-OS, Arista EOS, Juniper ELS and non-ELS; routers that reject the command are skipped), and every device's ARP table to `arp_table.txt` (`show ip arp vrf all`, falling back to `show ip arp`; Junos `show arp no-resolve`). SSH ARP rides the jump host, which SNMP cannot, and `enrich` merges it into `device.json` alongside any SNMP entries. The report joins the MAC tables with all ARP data and the IEEE OUI registry:

```bash
python -m sc2.scng.audit enrich ./network_maps/
python -m sc2.scng.audit attached ./network_maps/
```

- Ports linking to devices in the map (CDP/LLDP/routing neighbors), and the port-channels they belong to, are excluded, so uplinks don't flood the report
- Neighbors outside the map (IP phones, APs) keep their port and are noted on the row
- Edge ports with several MACs and no neighbor are flagged: usually a hub, unmanaged switch or consumer router
- Vendors are categorized (camera, gaming, streaming, POS, printer, VoIP, consumer network gear, ...); software-defined (locally administered) MACs - private phone MACs, pods, VM and bridge interfaces - are bucketed separately, with KVM, Docker and OVN ranges named
- Writes `attached_devices.html` (filterable, sortable) and `attached_devices.csv` into the map folder

Options: `-o` HTML path, `--csv` CSV path, `--multi-mac N` flag threshold (default 4), `--categories rules.json` for your own `{"vendor substring": "Category"}` rules, checked before the built-ins, `--oui-dir` for a registry copy somewhere other than the default.

**Vendor data.** Out of the box, vendors come from the registry snapshot bundled with `netaddr`, which is frozen at its release, so recently assigned prefixes show as unknown. Pull the current IEEE MA-L, MA-M and MA-S registries once (and again whenever you like):

```bash
python -m sc2.scng.audit oui-update
```

They land in `~/.seccart2/oui/` (follows `SECCART2_HOME`), lookups use them first by longest prefix and fall back to `netaddr`, and the report footer says which source and how old. Nothing is fetched at report time.

TLS is always verified. Behind a TLS-inspecting corporate proxy the download trusts the OS certificate store (macOS Keychain, Windows store) via `truststore`, the same way pip does; `--ca-bundle corp-root.pem` or `SSL_CERT_FILE` override that. Where the site is blocked outright, download the three CSVs in a browser and install them with `python -m sc2.scng.audit oui-update --from ~/Downloads/oui.csv ~/Downloads/mam.csv ~/Downloads/oui36.csv` (file names don't matter; the registry type is read from the rows).

**Sample report:** [`examples/attached_demo/`](examples/attached_demo/) is a synthetic three-store retail chain (Cisco IOS-XE, Juniper EX/SRX, Arista) with the report already rendered: POS, cameras, phones with PCs behind them, a Roku, game consoles, two unmanaged switch/router finds, a rogue AP, software-defined MACs and an unregistered OUI. Regenerate it with `python tools/make_attached_demo.py`, or run the report yourself with `python -m sc2.scng.audit attached examples/attached_demo`.

![Attached devices report](screenshots/attached_devices.png)

---

## Output Format

Discovery creates per-device folders with JSON data:

```
discovery_output/
├── core-switch-01/
│   ├── device.json      # System info, interfaces, neighbors, ARP, enrichment record
│   ├── cdp.json         # CDP neighbors
│   ├── lldp.json        # LLDP neighbors
│   ├── config.txt       # Second pass (Full Collection / audit enrich)
│   ├── inventory.txt    #   "
│   ├── mac_table.txt    #   " switches only
│   └── arp_table.txt    #   "
├── dist-switch-01/
│   └── ...
├── devices.csv          # Device inventory
├── discovery_summary.json
├── topology.graphml     # yEd-compatible graph
├── map.json             # Topology (nodes, links, what neighbors advertised)
├── crawl_options.json   # Exclude patterns and excluded devices, re-applied by rebuild
├── attached_devices.html  # audit attached report
└── attached_devices.csv
```

### map.json (Topology)
```json
{
  "core-switch-01": {
    "node_details": {
      "ip": "10.1.1.1",
      "platform": "Arista vEOS-lab EOS 4.33.1F"
    },
    "peers": {
      "dist-switch-01": {
        "ip": "10.1.1.2",
        "connections": [
          ["Eth1/1", "Gi0/1"],
          ["Eth1/2", "Gi0/2"]
        ]
      }
    }
  }
}
```

### devices.csv
```csv
hostname,ip,platform,vendor,model,serial
core-switch-01,10.1.1.1,Cisco IOS IOS 15.2(4.0.55)E,cisco,WS-C3850-24T,FCW2134L0NK
dist-switch-01,10.1.1.2,Arista vEOS-lab EOS 4.33.1F,arista,vEOS,SN-VEOS-01
```

---

## GUI Theme System

Two built-in themes, both defined as `ThemeColors` palettes in `sc2/ui/themes.py`:

| Theme | Window | Panel | Accent |
|-------|--------|-------|--------|
| **Dark** (default) | `#16181d` | `#1c1f26` | `#3b82f6` |
| **Light** | `#f5f6f8` | `#ffffff` | `#2563eb` |

A saved theme name the app no longer ships (e.g. from an older `~/.seccart2/settings.json`) falls back to Dark.

See [README_Style_Guide.md](https://github.com/scottpeterman/securecartography2/blob/main/README_Style_Guide.md) for widget styling details.

---

## Documentation

| Document | Description |
|----------|-------------|
| [README_Creds.md](https://github.com/scottpeterman/securecartography2/blob/main/README_Creds.md) | Credential vault API and CLI |
| [README_scng.md](https://github.com/scottpeterman/securecartography2/blob/main/README_scng.md) | Discovery engine architecture |
| [README_SNMP_Discovery.md](https://github.com/scottpeterman/securecartography2/blob/main/README_SNMP_Discovery.md) | SNMP collection details |
| [README_SSH_Discovery.md](https://github.com/scottpeterman/securecartography2/blob/main/README_SSH_Discovery.md) | SSH fallback module |
| [README_Progress_events.md](https://github.com/scottpeterman/securecartography2/blob/main/README_Progress_events.md) | GUI progress event reference |
| [README_Style_Guide.md](https://github.com/scottpeterman/securecartography2/blob/main/README_Style_Guide.md) | PyQt6 widget theming guide |
| [snmp_proxy/README.md](https://github.com/scottpeterman/securecartography2/blob/main/snmp_proxy/README.md) | SNMP proxy deployment for remote polling |

---

## Development Status

### ✅ Implemented
- SNMP discovery (v2c, v3) with SSH fallback
- Async crawl engine with concurrent workers and progress events
- Credential vault with AES-256-GCM encryption
- CDP and LLDP neighbor detection; one-sided links accepted, failed devices kept as leaves
- LLDP remote port resolution (Juniper/Linux/Arista)
- Platform detection via tfsm_fire structured parsing
- Post-discovery sysName dedup for multi-homed devices
- Ghost node filtering for NX-OS artifacts
- CLI for credentials and discovery with hosts file support
- Themed GUI (Dark/Light) with real-time progress
- Interactive Cytoscape.js topology viewer with ten layout algorithms, including a balloon tree
- Layout persistence with sidecar .layout.json files
- Focus maps with 1-hop neighborhood expansion
- Position-matched Draw.io export with Cisco stencils and vendor coloring
- Export to yEd GraphML, PNG, CSV, JSON
- Interactive SNMP device polling with Rapid7 Recog fingerprinting
- OUI vendor lookup for MAC addresses
- MAC and ARP table collection over SSH (works through jump hosts) and the attached-devices report (endpoints by switch port, vendor, category, IP)
- Local IEEE OUI registry (`oui-update`) with longest-prefix lookup; verifies TLS against the OS trust store behind inspecting proxies
- MAC Table tab in the device detail modal
- Exclusion applied to the map as well as the crawl; neighbor-name aliasing; description-named NIC handling
- Map doctor (`tools/map_doctor.py`) for isolated nodes

### 📋 Planned
- MAC tables over SNMP (BRIDGE-MIB / Q-BRIDGE-MIB) for SNMP-only switches
- Per-interface LLDP detail on old Junos, so exclusion sees descriptions there
- Credential auto-discovery integration
- Settings persistence
- Topology diff (compare discoveries over time)

---
## Technical Notes

### Threading Architecture
The GUI uses a careful threading model to prevent UI lockups:

- **Discovery runs in QThread** - async engine wrapped in worker thread
- **Events throttled at source** - high-frequency events (stats, topology) rate-limited before emission
- **QueuedConnection for all signals** - ensures slots execute on main thread
- **WebView isolation** - no webview updates during active discovery; topology loads once at completion

### Topology Data Transfer
Python→JavaScript communication uses base64 encoding:
```python
# Python side
b64_data = base64.b64encode(json.dumps(topology).encode()).decode()
self._run_js(f"TopologyViewer.loadTopologyB64('{b64_data}')")
```
```javascript
// JavaScript side  
loadTopologyB64(b64String) {
    const jsonString = atob(b64String);
    this.loadTopology(jsonString);
}
```
This avoids JSON escaping issues with complex network data containing special characters.

---

## Security Considerations

- **Master password** is never stored; derived key is held in memory only while vault is unlocked
- **Credentials are encrypted** with AES-256-GCM before storage
- **Salt** is randomly generated per installation
- **No credentials in logs** - discovery output never includes passwords/communities
- **Vault auto-locks** when application exits

---

## Performance

Typical discovery rates:
- Single device (SNMP): 2-5 seconds
- Single device (SSH fallback): 5-15 seconds
- 100 devices: 3-8 minutes with 20 concurrent workers
- 750+ devices: ~4-5 hours (production tested, 88%+ success rate)

GUI remains responsive during discovery due to throttled event architecture.

---

## License

This project is licensed under the **GNU General Public License v3.0** (GPL-3.0-only) - see [LICENSE](https://github.com/scottpeterman/securecartography2/blob/main/LICENSE). The GPL is required because Secure Cartography links PyQt6, which Riverbank distributes under GPLv3.


---

## Author

**Scott Peterman** - Network Engineer

- GitHub: [@scottpeterman](https://github.com/scottpeterman)
- Homepage: [scottpeterman](https://scottpeterman.github.io/)

*Built by a network engineer who got tired of manually drawing topology diagrams.*

- Special thanks to the projects that made this possible - paramiko, textfsm, NTC, cytoscape and Qt
---

## Acknowledgments

- Network visualization powered by [Cytoscape.js](https://js.cytoscape.org/)
- SNMP operations via [pysnmp-lextudio](https://github.com/lextudio/pysnmp)
- SSH via an in-tree client (from reachssh) on [Paramiko](https://www.paramiko.org/)
- CLI parsing with [TextFSM](https://github.com/google/textfsm)
- GUI powered by [PyQt6](https://www.riverbankcomputing.com/software/pyqt/)
- Encryption via [cryptography](https://cryptography.io/)
- Device fingerprinting via [Rapid7 Recog](https://github.com/rapid7/recog)
- OUI database from [Wireshark](https://www.wireshark.org/)
- Draw.io stencils from [mxgraph Cisco library](https://github.com/jgraph/mxgraph)