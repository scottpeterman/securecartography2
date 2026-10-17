#!/usr/bin/env python3
"""
lab_capture.py - capture raw SSH + SNMP output from a lab for SC2 fixtures.

Reads a sessions YAML (folder_name / sessions / display_name, host, Vendor),
and for every device:

  SSH   runs the same commands the crawl runs: show version, CDP/LLDP
        neighbors, and the routing-neighbor commands from
        sc2.scng.discovery.routing.ROUTING_COMMANDS
  SNMP  walks system, ifName, CDP/LLDP remote tables, ipAddrTable,
        ospfNbrTable and bgpPeerTable (v2c)

then parses both with SC2's routing-neighbor code and TCP/22-probes every
routing peer's link address (management here is loopbacks; this shows
whether dialing a link IP can work from this host).

Output (zip of the directory at the end):

  <out>/<device>/<device>_<platform>.txt   combined capture, "prompt#command" + output
  <out>/<device>/cmd_<slug>.txt            one file per command
  <out>/<device>/snmp_walk.json            OID -> {type, value, hex}
  <out>/<device>/parsed.json               normalized addresses + peers, SSH and SNMP
  <out>/reachability.json                  peer link IP -> TCP/22 reachable
  <out>/summary.txt

Usage (one line each):

  python tools/lab_capture.py sessions.yaml --user admin --community public
  python tools/lab_capture.py sessions.yaml --user admin --ask-password --community public
  python tools/lab_capture.py sessions.yaml --user admin --key-file ~/.ssh/id_ed25519 --password-env LAB_PW --community public

SSH auth: a key (--key-file, else ~/.ssh/id_ed25519 or ~/.ssh/id_rsa if
present) is tried first; a password (--ask-password / --password-env) is
the fallback. The SSH agent is never used.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import re
import socket
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from sc2.scng.discovery.routing import (  # noqa: E402
    ROUTING_COMMANDS,
    TemplateStore,
    collect_routing_ssh,
    get_routing_snmp,
)
from sc2.scng.discovery.ssh.client import SSHClient, SSHClientConfig  # noqa: E402


# platform key -> neighbor/system commands captured alongside the routing ones
BASE_COMMANDS: Dict[str, List[str]] = {
    'cisco_ios': ['show version', 'show cdp neighbors detail', 'show lldp neighbors detail'],
    'cisco_nxos': ['show version', 'show cdp neighbors detail', 'show lldp neighbors detail'],
    'arista_eos': ['show version', 'show lldp neighbors detail'],
    'juniper_junos': ['show version | no-more', 'show lldp neighbors | no-more',
                      'show lldp neighbors detail | no-more'],
}

VENDOR_PLATFORM = {'cisco': 'cisco_ios', 'nxos': 'cisco_nxos', 'arista': 'arista_eos',
                   'juniper': 'juniper_junos'}

SNMP_TREES = {
    'sysDescr': '1.3.6.1.2.1.1.1',
    'sysObjectID': '1.3.6.1.2.1.1.2',
    'sysName': '1.3.6.1.2.1.1.5',
    'ifName': '1.3.6.1.2.1.31.1.1.1.1',
    'ipAdEntIfIndex': '1.3.6.1.2.1.4.20.1.2',
    'ipAdEntNetMask': '1.3.6.1.2.1.4.20.1.3',
    'ospfNbrTable': '1.3.6.1.2.1.14.10.1',
    'bgpPeerTable': '1.3.6.1.2.1.15.3.1',
    'lldpRemSysName': '1.0.8802.1.1.2.1.4.1.1.9',
    'lldpRemPortId': '1.0.8802.1.1.2.1.4.1.1.7',
    'lldpRemManAddrIfId': '1.0.8802.1.1.2.1.4.2.1.4',
    'cdpCacheDeviceId': '1.3.6.1.4.1.9.9.23.1.2.1.1.6',
    'cdpCacheDevicePort': '1.3.6.1.4.1.9.9.23.1.2.1.1.7',
    'cdpCacheAddress': '1.3.6.1.4.1.9.9.23.1.2.1.1.4',
}


# =============================================================================
# Inventory
# =============================================================================

def load_sessions(path: Path) -> List[Dict[str, str]]:
    data = yaml.safe_load(path.read_text()) or []
    devices = []
    for folder in data:
        for s in folder.get('sessions') or []:
            vendor = str(s.get('Vendor', '')).lower()
            model = str(s.get('Model', '')).lower()
            platform = 'cisco_nxos' if vendor == 'cisco' and 'nexus' in model else VENDOR_PLATFORM.get(vendor)
            devices.append({
                'name': s['display_name'],
                'host': str(s['host']),
                'port': int(s.get('port') or 22),
                'vendor': vendor,
                'platform': platform,
                'folder': folder.get('folder_name', ''),
            })
    return devices


def slug(cmd: str) -> str:
    return re.sub(r'[^a-z0-9]+', '_', cmd.lower()).strip('_')


# =============================================================================
# SSH
# =============================================================================

def _strip_echo(output: str, cmd: str, prompt: str) -> str:
    lines = (output or '').replace('\r', '').split('\n')
    if lines and cmd in lines[0]:
        lines = lines[1:]
    while lines and (not lines[-1].strip() or lines[-1].strip() == prompt.strip()):
        lines.pop()
    return '\n'.join(lines)


def capture_ssh(dev: Dict[str, Any], args, out: Path) -> Dict[str, Any]:
    """
    SSH capture for one device. With --ssh-debug, paramiko's negotiation and
    auth log goes to <dev>/paramiko.log. Paramiko negotiates in its own
    Transport thread, so records cannot be tied to a device by thread;
    --ssh-debug therefore runs devices one at a time.
    """
    handler = None
    if args.ssh_debug:
        (out / dev['name']).mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(out / dev['name'] / 'paramiko.log', mode='w')
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s'))
        plog = logging.getLogger('paramiko')
        plog.setLevel(logging.DEBUG)
        plog.addHandler(handler)
    try:
        return _capture_ssh(dev, args, out)
    finally:
        if handler:
            logging.getLogger('paramiko').removeHandler(handler)
            handler.close()


class _Entered:
    """Context manager over an SSHClient whose __enter__ already ran (connected)."""

    def __init__(self, client):
        self.client = client

    def __enter__(self):
        return self.client

    def __exit__(self, *exc):
        return self.client.__exit__(*exc)


def _capture_ssh(dev: Dict[str, Any], args, out: Path) -> Dict[str, Any]:
    result: Dict[str, Any] = {'ok': False, 'error': None, 'prompt': None, 'commands': {}}
    platform = dev['platform']
    if not platform:
        result['error'] = f"unsupported vendor '{dev['vendor']}'"
        return result

    commands = BASE_COMMANDS[platform] + [spec.command for spec in ROUTING_COMMANDS[platform].values()]
    ddir = out / dev['name']
    ddir.mkdir(parents=True, exist_ok=True)
    combined: List[str] = []

    # Key and password are separate connections, never one config with both:
    # older IOS (15.x 7200, IOSvL2) drops the TCP session on a pubkey attempt
    # it can't handle, so a password offered on the same transport is never
    # reached ("Authentication failed: transport shut down or saw EOF").
    attempts = []
    if args.key_file:
        attempts.append(('key', dict(key_file=args.key_file)))
    if args.password:
        attempts.append(('password', dict(password=args.password)))

    client = None
    errors = []
    for method, auth in attempts:
        cfg = SSHClientConfig(
            host=dev['host'], port=dev['port'], username=args.user,
            timeout=args.timeout, expect_prompt_timeout=int(args.cmd_timeout * 1000),
            **auth,
        )
        try:
            client = SSHClient(cfg)
            client.__enter__()
            result['auth'] = method
            break
        except Exception as e:
            errors.append(f"{method}: {type(e).__name__}: {e}")
            client = None
    if client is None:
        result['error'] = '; '.join(errors) or 'no auth method'
        return result

    try:
        with _Entered(client) as client:
            prompt = client.find_prompt()
            client.set_expect_prompt(prompt)
            client.disable_pagination()
            result['prompt'] = prompt
            p = prompt.strip()
            for cmd in commands:
                t0 = time.time()
                try:
                    raw = client.execute_command(cmd)
                except Exception as e:  # keep going; record the failure
                    raw = f"% capture error: {e}"
                body = _strip_echo(raw, cmd, prompt)
                (ddir / f"cmd_{slug(cmd)}.txt").write_text(f"{p}{cmd}\n{body}\n")
                combined.append(f"{p}{cmd}\n{body}")
                result['commands'][cmd] = {'lines': body.count('\n') + 1 if body else 0,
                                           'seconds': round(time.time() - t0, 2)}
        combined.append(p)
        (ddir / f"{dev['name']}_{platform}.txt").write_text('\n'.join(combined) + '\n')
        result['ok'] = True
    except Exception as e:
        result['error'] = f"{type(e).__name__}: {e}"
    return result


def parse_ssh_capture(dev: Dict[str, Any], out: Path) -> Dict[str, Any]:
    """Re-run the captured outputs through SC2's routing parser."""
    platform = dev['platform']
    ddir = out / dev['name']
    by_cmd = {}
    for spec in ROUTING_COMMANDS.get(platform, {}).values():
        f = ddir / f"cmd_{slug(spec.command)}.txt"
        if f.exists():
            by_cmd[spec.command] = f.read_text()
    if not by_cmd:
        return {'addresses': [], 'peers': []}
    addrs, peers = collect_routing_ssh(lambda c: by_cmd.get(c, ''), platform, TemplateStore())
    return {'addresses': [a.to_dict() for a in addrs], 'peers': [p.to_dict() for p in peers]}


# =============================================================================
# SNMP
# =============================================================================

def _serialize(value: Any) -> Dict[str, Any]:
    entry: Dict[str, Any] = {'type': type(value).__name__}
    try:
        entry['value'] = value.prettyPrint()
    except Exception:
        entry['value'] = str(value)
    if hasattr(value, 'asOctets'):
        try:
            entry['hex'] = value.asOctets().hex()
        except Exception:
            pass
    return entry


async def capture_snmp(dev: Dict[str, Any], args, out: Path, engine) -> Dict[str, Any]:
    from pysnmp.hlapi.v3arch.asyncio import CommunityData
    from sc2.scng.discovery.snmp import get_interface_table
    from sc2.scng.discovery.snmp.walker import SNMPWalker

    auth = CommunityData(args.community, mpModel=1)
    walker = SNMPWalker(engine=engine, auth=auth, default_timeout=args.snmp_timeout)
    result: Dict[str, Any] = {'ok': False, 'error': None, 'trees': {}}
    walked: Dict[str, Dict[str, Any]] = {}
    try:
        for label, oid in SNMP_TREES.items():
            rows = await walker.walk(dev['host'], oid, auth)
            result['trees'][label] = len(rows)
            if label == 'sysDescr' and not rows:
                break  # agent not answering: don't burn a timeout per tree
            for o, v in rows:
                walked[o] = _serialize(v)
        ddir = out / dev['name']
        ddir.mkdir(parents=True, exist_ok=True)
        (ddir / 'snmp_walk.json').write_text(json.dumps(walked, indent=1))
        if not walked:
            result['error'] = 'no SNMP response (community, ACL, or agent off)'
            return result

        ifaces = await get_interface_table(dev['host'], auth, engine, timeout=args.snmp_timeout)
        addrs, peers = await get_routing_snmp(dev['host'], auth, ifaces, engine, timeout=args.snmp_timeout)
        result['parsed'] = {'addresses': [a.to_dict() for a in addrs], 'peers': [p.to_dict() for p in peers]}
        result['ok'] = True
    except Exception as e:
        result['error'] = f"{type(e).__name__}: {e}"
    return result


async def capture_snmp_all(devices, args, out: Path) -> Dict[str, Dict[str, Any]]:
    from pysnmp.hlapi.v3arch.asyncio import SnmpEngine
    engine = SnmpEngine()
    sem = asyncio.Semaphore(args.concurrency)

    async def one(dev):
        async with sem:
            r = await capture_snmp(dev, args, out, engine)
        trees = ' '.join(f"{k}={v}" for k, v in r['trees'].items()
                         if k in ('ipAdEntIfIndex', 'ospfNbrTable', 'bgpPeerTable', 'lldpRemSysName', 'cdpCacheDeviceId'))
        print(f"  snmp {dev['name']:<14} {dev['host']:<16} "
              f"{'ok' if r['ok'] else 'FAIL ' + str(r['error'])}  {trees}", flush=True)
        return dev['name'], r

    return dict(await asyncio.gather(*(one(d) for d in devices)))


# =============================================================================
# Reachability
# =============================================================================

def tcp_probe(ip: str, port: int = 22, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


# =============================================================================
# Main
# =============================================================================

def default_key() -> Optional[str]:
    for name in ('id_ed25519', 'id_rsa', 'id_ecdsa'):
        p = Path.home() / '.ssh' / name
        if p.exists():
            return str(p)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('sessions', type=Path, help='sessions YAML')
    ap.add_argument('--user', required=True, help='SSH username')
    ap.add_argument('--key-file', default=None, help='SSH private key (default: ~/.ssh/id_ed25519 or id_rsa)')
    ap.add_argument('--ask-password', action='store_true', help='prompt for an SSH password (fallback after key)')
    ap.add_argument('--password-env', default=None, metavar='VAR', help='read the SSH password from this env var')
    ap.add_argument('--community', default=None, help='SNMP v2c community (omit to skip SNMP)')
    ap.add_argument('--no-ssh', action='store_true', help='skip SSH capture')
    ap.add_argument('--only', nargs='+', metavar='NAME', help='limit to these display_names')
    ap.add_argument('-o', '--output', type=Path, default=None, help='output dir (default ./lab_capture_<ts>)')
    ap.add_argument('-c', '--concurrency', type=int, default=6)
    ap.add_argument('--timeout', type=int, default=15, help='SSH connect timeout (s)')
    ap.add_argument('--cmd-timeout', type=float, default=10.0, help='per-command output timeout (s)')
    ap.add_argument('--snmp-timeout', type=float, default=4.0)
    ap.add_argument('--ssh-debug', action='store_true',
                    help='write paramiko negotiation/auth DEBUG log to <device>/paramiko.log')
    args = ap.parse_args()

    args.key_file = os.path.expanduser(args.key_file) if args.key_file else default_key()
    args.password = None
    if args.password_env:
        args.password = os.environ.get(args.password_env)
        if not args.password:
            print(f"ERROR: env var {args.password_env} is empty")
            return 2
    elif args.ask_password:
        args.password = getpass.getpass(f"SSH password for {args.user}: ")
    if not args.no_ssh and not (args.key_file or args.password):
        print("ERROR: no SSH key found and no password given (--key-file / --ask-password / --password-env)")
        return 2

    devices = load_sessions(args.sessions)
    if args.only:
        wanted = set(args.only)
        devices = [d for d in devices if d['name'] in wanted]
    if not devices:
        print("ERROR: no devices in inventory")
        return 2
    if args.ssh_debug:
        args.concurrency = 1  # paramiko logs from its own threads; one device at a time

    out = args.output or Path(f"./lab_capture_{datetime.now():%Y%m%d_%H%M%S}")
    out.mkdir(parents=True, exist_ok=True)
    print(f"{len(devices)} devices -> {out.resolve()}")
    print(f"SSH: {'off' if args.no_ssh else ('key ' + args.key_file if args.key_file else 'password')}"
          f"{' + password fallback' if args.key_file and args.password else ''}; "
          f"SNMP: {'v2c' if args.community else 'off'}")

    report: Dict[str, Dict[str, Any]] = {d['name']: {'host': d['host'], 'platform': d['platform']} for d in devices}

    # --- SSH (threads) ---
    if not args.no_ssh:
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            futures = {d['name']: pool.submit(capture_ssh, d, args, out) for d in devices}
            for d in devices:
                r = futures[d['name']].result()
                report[d['name']]['ssh'] = r
                if r['ok']:
                    report[d['name']]['ssh_parsed'] = parse_ssh_capture(d, out)
                status = f"ok ({r.get('auth')})" if r['ok'] else f"FAIL {r['error']}"
                print(f"  ssh  {d['name']:<14} {d['host']:<16} {status}")

    # --- SNMP (asyncio) ---
    if args.community:
        snmp = asyncio.run(capture_snmp_all(devices, args, out))
        for d in devices:
            r = snmp[d['name']]
            report[d['name']]['snmp'] = r

    # --- parsed.json per device ---
    for d in devices:
        rep = report[d['name']]
        parsed = {'ssh': rep.get('ssh_parsed'), 'snmp': (rep.get('snmp') or {}).get('parsed')}
        (out / d['name']).mkdir(exist_ok=True)
        (out / d['name'] / 'parsed.json').write_text(json.dumps(parsed, indent=2))

    # --- reachability of routing peer link addresses ---
    peer_ips = set()
    for rep in report.values():
        for src in ('ssh_parsed',):
            for p in (rep.get(src) or {}).get('peers', []):
                peer_ips.add(p['peer_ip'])
        for p in ((rep.get('snmp') or {}).get('parsed') or {}).get('peers', []):
            peer_ips.add(p['peer_ip'])
    with ThreadPoolExecutor(max_workers=16) as pool:
        reach = dict(zip(sorted(peer_ips), pool.map(tcp_probe, sorted(peer_ips))))
    (out / 'reachability.json').write_text(json.dumps(reach, indent=2))

    # --- summary ---
    lines = [f"lab_capture {datetime.now():%Y-%m-%d %H:%M:%S}", ""]
    for d in devices:
        rep = report[d['name']]
        sp = rep.get('ssh_parsed') or {}
        np_ = ((rep.get('snmp') or {}).get('parsed')) or {}
        lines.append(
            f"{d['name']:<14} {d['platform'] or '?':<14} "
            f"ssh={'off' if args.no_ssh else ('ok' if (rep.get('ssh') or {}).get('ok') else 'fail')} "
            f"addrs={len(sp.get('addresses', []))} peers={len(sp.get('peers', []))} | "
            f"snmp={'ok' if (rep.get('snmp') or {}).get('ok') else ('off' if not args.community else 'fail')} "
            f"addrs={len(np_.get('addresses', []))} peers={len(np_.get('peers', []))}"
        )
    lines += ["", "Routing peer link addresses reachable on TCP/22 from this host:"]
    lines += [f"  {ip:<16} {'yes' if ok else 'no'}" for ip, ok in reach.items()]
    (out / 'summary.txt').write_text('\n'.join(lines) + '\n')
    (out / 'report.json').write_text(json.dumps(report, indent=2, default=str))
    print('\n' + '\n'.join(lines))

    zpath = out.with_suffix('.zip')
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
        for f in sorted(out.rglob('*')):
            if f.is_file():
                z.write(f, f.relative_to(out.parent))
    print(f"\nZip: {zpath.resolve()}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
