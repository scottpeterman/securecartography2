#!/usr/bin/env python3
"""
sessions_to_hosts.py - turn a sessions YAML into a hosts file for SC2.

Use with `seccart2-discover crawl --hosts-file`: when a CDP/LLDP neighbor
advertises an address that is not reachable from the discovery host (often a
link address), the crawl retries the neighbor's name through this file -
typically the management loopback.

  python tools/sessions_to_hosts.py lab_sessions.yaml -o lab_hosts.txt
  python tools/sessions_to_hosts.py lab_sessions.yaml -o lab_hosts.txt --domain lab.local

Input: folder_name / sessions / display_name + host. Output lines:

  192.168.255.61  spine3-1  spine3-1.lab.local   # Lab-Site3-Juniper
"""

import argparse
import ipaddress
import sys
from pathlib import Path

import yaml


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('sessions', type=Path)
    ap.add_argument('-o', '--output', type=Path, help='hosts file to write (default: stdout)')
    ap.add_argument('--domain', action='append', default=[],
                    help='also emit name.<domain> (repeatable)')
    args = ap.parse_args()

    lines = []
    skipped = 0
    for folder in yaml.safe_load(args.sessions.read_text()) or []:
        for s in folder.get('sessions') or []:
            name, host = str(s.get('display_name', '')).strip(), str(s.get('host', '')).strip()
            try:
                ipaddress.ip_address(host)
            except ValueError:
                skipped += 1  # hostnames aren't hosts-file targets
                continue
            names = [name] + [f"{name}.{d.strip('.')}" for d in args.domain]
            lines.append(f"{host:<16} {'  '.join(names)}   # {folder.get('folder_name', '')}")

    text = '\n'.join(lines) + '\n'
    if args.output:
        args.output.write_text(text)
        print(f"{len(lines)} entries -> {args.output}" + (f" ({skipped} non-IP hosts skipped)" if skipped else ""))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
