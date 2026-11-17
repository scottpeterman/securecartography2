#!/usr/bin/env python3
"""
tools/map_doctor.py - explain why discovered devices sit alone on the map.

    python tools/map_doctor.py ~/network_maps_fra3

Reads map.json plus each device folder's device.json. For every discovered
device with no edges, reports the evidence for the usual causes:

  alias      map.json has a node under another name with the same IP or the
             same short hostname - neighbors know this device by a different
             name, so its edges went to that alias (try the Domain suffix
             option, e.g. kentik.com, so both names collapse to one)
  no-port    neighbor entries exist but the local or remote port is empty, and
             the map builder skips port-less entries
  no-nbrs    the device answered but reported no CDP/LLDP neighbors
  unknown    neighbors with ports exist but none reached map.json

Read-only: nothing in the folder is changed.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Set


def short(name: str) -> str:
    return (name or "").strip().lower().split(".")[0]


def load(folder: Path):
    topo = json.loads((folder / "map.json").read_text(encoding="utf-8"))
    devices: Dict[str, dict] = {}
    for p in sorted(folder.glob("*/device.json")):
        try:
            devices[p.parent.name] = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
    return topo, devices


def node_degree(topo: dict) -> Dict[str, int]:
    deg: Dict[str, int] = {k: 0 for k in topo}
    for name, node in topo.items():
        for peer, entry in ((node or {}).get("peers") or {}).items():
            n = len((entry or {}).get("connections") or []) or 1
            deg[name] = deg.get(name, 0) + n
            deg[peer] = deg.get(peer, 0) + n
    return deg


def diagnose(folder: Path) -> List[dict]:
    topo, devices = load(folder)
    deg = node_degree(topo)

    # Every name the map uses (nodes and peer keys) with the IPs seen for it
    name_ips: Dict[str, Set[str]] = {}
    for name, node in topo.items():
        ip = ((node or {}).get("node_details") or {}).get("ip")
        name_ips.setdefault(name, set()).update({ip} if ip else set())
        for peer, entry in ((node or {}).get("peers") or {}).items():
            pip = (entry or {}).get("ip")
            name_ips.setdefault(peer, set()).update({pip} if pip else set())

    findings = []
    for name, d in deg.items():
        if d or name not in topo:
            continue
        dev = next((v for v in devices.values()
                    if name in (v.get("sys_name"), v.get("hostname"), v.get("ip_address"))), None)
        names = {name}
        ip = ((topo[name] or {}).get("node_details") or {}).get("ip")
        if dev:
            names |= {n for n in (dev.get("sys_name"), dev.get("hostname"), dev.get("fqdn")) if n}
            ip = ip or dev.get("ip_address")
        shorts = {short(n) for n in names}

        aliases = sorted(
            other for other, ips in name_ips.items()
            if other != name and deg.get(other, 0) > 0
            and ((ip and ip in ips) or short(other) in shorts)
        )
        nbrs = (dev or {}).get("neighbors") or []
        portless = [n for n in nbrs if not (n.get("local_interface") and n.get("remote_interface"))]

        causes = []
        if aliases:
            causes.append("alias")
        if nbrs and len(portless) == len(nbrs):
            causes.append("no-port")
        if dev is not None and not nbrs:
            causes.append("no-nbrs")
        findings.append({
            "node": name, "ip": ip, "neighbors": len(nbrs), "portless": len(portless),
            "aliases": aliases, "causes": causes or ["unknown"],
        })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Explain isolated nodes in a seccart2 map folder.")
    ap.add_argument("folder", type=Path)
    args = ap.parse_args()
    if not (args.folder / "map.json").exists():
        print(f"ERROR: no map.json in {args.folder}")
        return 1

    findings = diagnose(args.folder)
    if not findings:
        print("No isolated discovered devices.")
        return 0

    print(f"{len(findings)} discovered device(s) with no edges:\n")
    for f in findings:
        print(f"  {f['node']}  ({f['ip'] or 'no ip'})  -> {', '.join(f['causes'])}")
        if f["aliases"]:
            print(f"      neighbors know it as: {', '.join(f['aliases'])}")
        if f["causes"] == ["unknown"]:
            print(f"      {f['neighbors']} neighbor entries with ports, none reached map.json - "
                  f"re-run the crawl with verbose output and look for this device's links")
        if "no-port" in f["causes"]:
            print(f"      {f['portless']} of {f['neighbors']} neighbor entries have no port name")
    counts: Dict[str, int] = {}
    for f in findings:
        for c in f["causes"]:
            counts[c] = counts.get(c, 0) + 1
    print("\n  " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    if counts.get("alias"):
        print("  alias: set Domain suffix(es) in the crawl options (the common part of the "
              "names above) and re-crawl, so both names collapse to one node.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
