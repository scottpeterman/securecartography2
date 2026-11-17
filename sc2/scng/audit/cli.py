#!/usr/bin/env python3
"""
SecureCartography NG - Audit CLI.

Command-line interface for config and inventory collection from discovery output.

Usage:
    # Audit all devices in discovery output
    python -m sc2.scng.audit collect ./network_maps/

    # Audit specific devices
    python -m sc2.scng.audit collect ./network_maps/ --devices core-rtr-01.dc1,core-rtr-02.dc1

    # Audit only Juniper devices
    python -m sc2.scng.audit collect ./network_maps/ --vendor juniper

    # Use specific credential
    python -m sc2.scng.audit collect ./network_maps/ --credential prod-ssh

    # Generate PDF report from audit data
    python -m sc2.scng.audit report ./network_maps/ -o audit_report.pdf

    # Full second-pass collection (SSH config/inventory + missing SNMP tables),
    # written back into device.json and map.json for the map viewer
    python -m sc2.scng.audit enrich ./network_maps/

    # What is plugged in, by switch port (MAC table + ARP + OUI vendor)
    python -m sc2.scng.audit attached ./network_maps/

    # Verbose mode
    python -m sc2.scng.audit collect ./network_maps/ -v
"""

import argparse
import sys
from pathlib import Path

from .collector import AuditCollector, DeviceAuditResult


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser."""
    parser = argparse.ArgumentParser(
        prog='scng.audit',
        description='SCNG Audit Collector - Config and inventory collection',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Audit all devices in discovery output
  python -m sc2.scng.audit collect ./network_maps/

  # Audit specific devices
  python -m sc2.scng.audit collect ./network_maps/ --devices core-rtr-01.dc1,core-rtr-02.dc1

  # Audit only Juniper devices  
  python -m sc2.scng.audit collect ./network_maps/ --vendor juniper

  # Use specific credential
  python -m sc2.scng.audit collect ./network_maps/ --credential prod-ssh

  # Generate PDF report from audit data
  python -m sc2.scng.audit report ./network_maps/ -o audit_report.pdf

  # Full second-pass collection for the map viewer
  python -m sc2.scng.audit enrich ./network_maps/ -c 10

  # Attached-devices report (HTML + CSV) from collected MAC tables
  python -m sc2.scng.audit attached ./network_maps/

  # Verbose output
  python -m sc2.scng.audit collect ./network_maps/ -v
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='Commands')

    # collect command
    collect_parser = subparsers.add_parser(
        'collect',
        help='Collect configs and inventory from discovery output'
    )
    collect_parser.add_argument(
        'discovery_path',
        help='Path to discovery output folder'
    )
    collect_parser.add_argument(
        '--devices',
        help='Comma-separated list of device hostnames to audit'
    )
    collect_parser.add_argument(
        '--vendor',
        help='Filter by vendor (cisco, juniper, arista, etc.)'
    )
    collect_parser.add_argument(
        '--credential',
        help='Specific credential name to use'
    )
    collect_parser.add_argument(
        '-t', '--timeout',
        type=int,
        default=30,
        help='SSH connection timeout in seconds (default: 30)'
    )
    collect_parser.add_argument(
        '--no-legacy',
        action='store_true',
        dest='no_legacy',
        help='Disable legacy SSH algorithm support'
    )
    collect_parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    collect_parser.add_argument(
        '--no-color',
        action='store_true',
        dest='no_color',
        help='Disable colored output'
    )

    # report command
    report_parser = subparsers.add_parser(
        'report',
        help='Generate PDF report from audit/discovery data'
    )
    report_parser.add_argument(
        'audit_path',
        help='Path to audit/discovery output folder'
    )
    report_parser.add_argument(
        '-o', '--output',
        help='Output PDF file path (default: audit_report_<timestamp>.pdf)'
    )
    report_parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    # enrich command
    enrich_parser = subparsers.add_parser(
        'enrich',
        help='Second-pass full collection into device.json and map.json',
        description='Revisit every discovered device: SSH config + inventory '
                    '(audit commands) and any SNMP tables the crawl did not '
                    'collect. Results are stored in each device.json and the '
                    "map.json node metadata, shown in the map viewer's node detail."
    )
    enrich_parser.add_argument(
        'discovery_path',
        help='Path to discovery output folder'
    )
    enrich_parser.add_argument(
        '--devices',
        help='Comma-separated device folder names to enrich (default: all)'
    )
    enrich_parser.add_argument(
        '-c', '--concurrency',
        type=int,
        default=10,
        help='Devices processed at once (default: 10)'
    )
    enrich_parser.add_argument(
        '-t', '--timeout',
        type=int,
        default=30,
        help='SSH connect and command idle timeout in seconds (default: 30)'
    )
    enrich_parser.add_argument(
        '--snmp-timeout',
        type=float,
        default=5.0,
        dest='snmp_timeout',
        help='SNMP request timeout in seconds (default: 5)'
    )
    enrich_parser.add_argument(
        '--no-ssh',
        action='store_true',
        dest='no_ssh',
        help='Skip SSH config/inventory collection'
    )
    enrich_parser.add_argument(
        '--no-snmp',
        action='store_true',
        dest='no_snmp',
        help='Skip SNMP gap-fill collection'
    )
    enrich_parser.add_argument(
        '--jump-config',
        type=Path,
        dest='jump_config',
        default=None,
        help='Jump-host YAML config (default: ~/.seccart2/jump_hosts.yaml if present)'
    )
    enrich_parser.add_argument(
        '--no-legacy',
        action='store_true',
        dest='no_legacy',
        help='Disable legacy SSH algorithm support'
    )
    enrich_parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    # attached command
    attached_parser = subparsers.add_parser(
        'attached',
        help='Attached-devices report: endpoints by switch port with vendor and IP',
        description='Join the mac_table.txt files written by collect/enrich with '
                    'ARP data and IEEE OUI vendors. Ports linking to devices in the '
                    'map are excluded. Writes an HTML report and a CSV.'
    )
    attached_parser.add_argument(
        'discovery_path',
        help='Path to discovery output folder'
    )
    attached_parser.add_argument(
        '-o', '--output',
        help='Output HTML path (default: <discovery_path>/attached_devices.html)'
    )
    attached_parser.add_argument(
        '--csv',
        help='Output CSV path (default: next to the HTML, .csv)'
    )
    attached_parser.add_argument(
        '--multi-mac',
        type=int,
        default=4,
        dest='multi_mac',
        help='Flag edge ports with at least this many MACs and no neighbor (default: 4)'
    )
    attached_parser.add_argument(
        '--categories',
        help='JSON file of {"vendor substring": "Category"} rules, checked before the built-ins'
    )
    attached_parser.add_argument(
        '--oui-dir',
        dest='oui_dir',
        help='Folder holding the IEEE CSVs from oui-update (default: ~/.seccart2/oui)'
    )

    # oui-update command
    oui_parser = subparsers.add_parser(
        'oui-update',
        help='Download the current IEEE MAC vendor registries for offline lookups',
        description='Fetches the IEEE MA-L, MA-M and MA-S CSVs into ~/.seccart2/oui '
                    '(or --dest). Lookups use them first and fall back to netaddr.'
    )
    oui_parser.add_argument(
        '--dest',
        help='Destination folder (default: ~/.seccart2/oui)'
    )
    oui_parser.add_argument(
        '--ca-bundle',
        dest='ca_bundle',
        help='PEM CA bundle to verify against (default: SSL_CERT_FILE, then the OS trust store)'
    )
    oui_parser.add_argument(
        '--from',
        dest='from_files',
        nargs='+',
        type=Path,
        metavar='CSV',
        help='Install IEEE CSVs you downloaded yourself instead of fetching them'
    )
    enrich_parser.add_argument(
        '--no-color',
        action='store_true',
        dest='no_color',
        help='Disable colored output'
    )

    return parser


def _open_vault():
    """Open and unlock the credential vault; returns vault or None."""
    CredentialVault = None
    try:
        from scng.creds import CredentialVault
    except ImportError:
        try:
            from sc2.scng.creds import CredentialVault
        except ImportError:
            try:
                from ..creds import CredentialVault
            except ImportError:
                pass

    if CredentialVault is None:
        print("ERROR: scng.creds module not available")
        return None

    vault = CredentialVault()
    if not vault.is_initialized:
        print("ERROR: Vault not initialized")
        print("Run: python -m scng.creds init")
        return None

    import getpass
    try:
        password = getpass.getpass("Vault password: ")
        vault.unlock(password)
    except Exception as e:
        print(f"ERROR: Failed to unlock vault: {e}")
        return None
    return vault


def _enrich_line(event: dict, color: bool) -> str:
    """One progress line per device for the enrich command."""
    def mark(ok):
        if ok is None:
            return "-"
        if color:
            return "\033[32m✓\033[0m" if ok else "\033[31m✗\033[0m"
        return "✓" if ok else "✗"

    ssh, snmp = event.get("ssh") or {}, event.get("snmp") or {}
    s_status, n_status = ssh.get("status"), snmp.get("status")

    ssh_txt = {"ok": None, "disabled": "off"}.get(s_status, s_status or "")
    if s_status == "ok":
        parts = [p for p, f in (("config", ssh.get("config_file")),
                                ("inventory", ssh.get("inventory_file"))) if f]
        ssh_txt = "+".join(parts)
        if ssh.get("jump_via"):
            ssh_txt += " via jump"

    if n_status == "ok":
        snmp_txt = "+".join(snmp.get("collected") or [])
    else:
        snmp_txt = {"not-needed": "complete", "skipped-jump": "skipped (jump)",
                    "disabled": "off"}.get(n_status, n_status or "")

    s_ok = None if s_status == "disabled" else s_status == "ok"
    n_ok = None if n_status in ("disabled", "not-needed", "skipped-jump") else n_status == "ok"
    return (f"  [{event.get('index')}/{event.get('total')}] {event.get('name')}: "
            f"ssh {mark(s_ok)} {ssh_txt}   snmp {mark(n_ok)} {snmp_txt}")


def cmd_enrich(args) -> int:
    """Handle 'enrich' command."""
    import asyncio
    from .enrich import DiscoveryEnricher

    discovery_path = Path(args.discovery_path)
    if not discovery_path.is_dir():
        print(f"ERROR: Discovery path not found: {discovery_path}")
        return 1

    vault = _open_vault()
    if vault is None:
        return 1

    devices = [d.strip() for d in args.devices.split(",")] if args.devices else None
    use_color = not args.no_color

    def on_event(ev: dict):
        t = ev.get("type")
        if t == "started":
            print(f"\nEnrich: {ev.get('path')}  ({ev.get('total')} devices)\n")
        elif t == "device":
            print(_enrich_line(ev, use_color))
        elif t == "log":
            print(f"  {ev.get('message')}")

    enricher = DiscoveryEnricher(
        vault,
        concurrency=args.concurrency,
        ssh_timeout=args.timeout,
        snmp_timeout=args.snmp_timeout,
        legacy_mode=not args.no_legacy,
        jump_config=args.jump_config,
        do_ssh=not args.no_ssh,
        do_snmp=not args.no_snmp,
        verbose=args.verbose,
        callback=on_event,
    )

    try:
        summary = asyncio.run(enricher.run(discovery_path, devices=devices))
    except KeyboardInterrupt:
        print("\nEnrich cancelled")
        return 130
    except Exception as e:
        print(f"ERROR: Enrich failed: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1
    finally:
        vault.lock()

    print(f"\n{'=' * 60}")
    print("ENRICH COMPLETE")
    print(f"{'=' * 60}")
    print(f"Devices:          {summary.devices_total}")
    print(f"SSH collected:    {summary.ssh_ok}   failed: {summary.ssh_failed}")
    print(f"SNMP gap-filled:  {summary.snmp_ok}   failed: {summary.snmp_failed}   "
          f"skipped: {summary.snmp_skipped}")
    print(f"Map nodes updated: {summary.map_nodes_updated}")
    print(f"Duration:         {summary.duration_seconds:.1f}s")
    for err in summary.errors:
        print(f"  ! {err}")

    return 0 if (summary.ssh_ok or summary.snmp_ok) else 1


def print_progress(completed: int, total: int, result: DeviceAuditResult, color: bool = True):
    """Progress callback for audit collection."""
    if result.success:
        status = "\033[32m✓\033[0m" if color else "✓"
    else:
        status = "\033[31m✗\033[0m" if color else "✗"

    config = "config" if result.config_collected else ""
    inventory = "inventory" if result.inventory_collected else ""
    collected = ", ".join(filter(None, [config, inventory])) or "nothing"

    print(f"  [{completed}/{total}] {status} {result.hostname}: {collected}")


def cmd_collect(args) -> int:
    """Handle 'collect' command."""
    # Import vault - try multiple paths for different package structures
    CredentialVault = None
    try:
        from scng.creds import CredentialVault
    except ImportError:
        try:
            from sc2.scng.creds import CredentialVault
        except ImportError:
            try:
                from ..creds import CredentialVault
            except ImportError:
                pass

    if CredentialVault is None:
        print("ERROR: scng.creds module not available")
        print("Make sure the creds module is installed")
        return 1

    # Validate discovery path
    discovery_path = Path(args.discovery_path)
    if not discovery_path.exists():
        print(f"ERROR: Discovery path not found: {discovery_path}")
        return 1

    # Open vault
    vault = CredentialVault()

    if not vault.is_initialized:
        print("ERROR: Vault not initialized")
        print("Run: python -m scng.creds init")
        return 1

    # Prompt for password
    import getpass
    try:
        password = getpass.getpass("Vault password: ")
        vault.unlock(password)
    except Exception as e:
        print(f"ERROR: Failed to unlock vault: {e}")
        return 1

    # Parse device list
    devices = None
    if args.devices:
        devices = [d.strip() for d in args.devices.split(",")]

    # Print configuration
    print(f"\nAudit: {discovery_path}")
    if devices:
        print(f"Devices: {', '.join(devices)}")
    if args.vendor:
        print(f"Vendor: {args.vendor}")
    print()

    # Create collector
    collector = AuditCollector(
        vault=vault,
        timeout=args.timeout,
        legacy_mode=not args.no_legacy,
    )

    # Progress callback with color support
    use_color = not args.no_color
    progress_cb = lambda c, t, r: print_progress(c, t, r, color=use_color)

    # Run audit
    try:
        result = collector.collect(
            discovery_path=str(discovery_path),
            devices=devices,
            vendor_filter=args.vendor,
            credential_name=args.credential,
            debug=args.verbose,
            progress_callback=progress_cb,
        )
    except KeyboardInterrupt:
        print("\nAudit cancelled")
        return 130
    except Exception as e:
        print(f"ERROR: Audit failed: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1
    finally:
        vault.lock()

    # Print summary
    print(f"\n{'=' * 60}")
    print(f"AUDIT COMPLETE")
    print(f"{'=' * 60}")
    print(f"Devices total:   {result.devices_total}")
    print(f"Devices audited: {result.devices_audited}")
    print(f"Devices failed:  {result.devices_failed}")
    print(f"Duration:        {result.duration_seconds:.1f}s")

    # Show failures if any
    failures = [r for r in result.device_results if not r.success]
    if failures:
        print(f"\nFailed:")
        for r in failures:
            errors = "; ".join(r.errors) if r.errors else "Unknown error"
            # Truncate long errors
            if len(errors) > 60:
                errors = errors[:57] + "..."
            print(f"  {r.hostname}: {errors}")

    return 0 if result.devices_audited > 0 else 1


def cmd_report(args) -> int:
    """Handle 'report' command."""
    from .report import generate_report

    # Validate audit path
    audit_path = Path(args.audit_path)
    if not audit_path.exists():
        print(f"ERROR: Audit path not found: {audit_path}")
        return 1

    print(f"\nGenerating audit report...")
    print(f"Source: {audit_path}")

    try:
        output_path = generate_report(
            audit_path=str(audit_path),
            output_path=args.output,
            verbose=args.verbose,
        )

        print(f"\n{'=' * 60}")
        print(f"REPORT GENERATED")
        print(f"{'=' * 60}")
        print(f"Output: {output_path}")

        return 0

    except ImportError as e:
        print(f"ERROR: Missing dependency: {e}")
        print("Install with: pip install reportlab")
        return 1
    except Exception as e:
        print(f"ERROR: Report generation failed: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


def cmd_oui_update(args) -> int:
    """Handle 'oui-update' command."""
    from .oui import (DEFAULT_OUI_DIR, IEEE_SOURCES, import_oui_files,
                      ssl_context, update_oui_db)

    dest = Path(args.dest) if args.dest else DEFAULT_OUI_DIR
    try:
        if args.from_files:
            print(f"Installing {len(args.from_files)} file(s) into {dest} ...")
            counts = import_oui_files(args.from_files, dest)
        else:
            _, trust = ssl_context(args.ca_bundle)
            print(f"Downloading IEEE registries to {dest} (TLS trust: {trust}) ...")
            counts = update_oui_db(dest, ca_bundle=args.ca_bundle)
    except Exception as e:
        print(f"ERROR: OUI update failed: {e}")
        print("Existing files (if any) were left in place.")
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            print("\nA TLS-inspecting proxy is likely re-signing the connection. Either:")
            print("  pip install truststore          (trust the OS store, as pip does)")
            print("  --ca-bundle /path/to/corp-root.pem")
            print("or download these in a browser and install with --from:")
            for url in IEEE_SOURCES.values():
                print(f"  {url}")
        return 1
    for name, n in counts.items():
        print(f"  {name:<10} {n:>7,} assignments")
    return 0


def cmd_attached(args) -> int:
    """Handle 'attached' command."""
    from .attached import build_attached_report

    path = Path(args.discovery_path)
    if not path.exists():
        print(f"ERROR: Discovery path not found: {path}")
        return 1

    try:
        result = build_attached_report(
            discovery_path=str(path),
            output_html=args.output,
            output_csv=args.csv,
            multi_mac_threshold=args.multi_mac,
            categories_file=args.categories,
            oui_dir=args.oui_dir,
        )
    except Exception as e:
        print(f"ERROR: Attached-devices report failed: {e}")
        return 1

    print(f"\n{'=' * 60}")
    print("ATTACHED DEVICES")
    print(f"{'=' * 60}")
    print(f"Switches with MAC tables: {len(result.switches_with_tables)}")
    print(f"Endpoint MACs:            {result.unique_macs}")
    print(f"Edge ports in use:        {result.edge_ports}")
    print(f"Multi-MAC edge ports:     {len(result.multi_mac_ports())}")
    for name, n in result.category_counts()[:10]:
        print(f"  {name:<40} {n}")
    other = result.uncategorized_vendors(8)
    if other:
        print("\nTop vendors in 'Other' (add rules with --categories):")
        for vendor, n in other:
            print(f"  {vendor[:40]:<40} {n}")
    if result.switches_missing_tables:
        print(f"\nNo MAC table collected for {len(result.switches_missing_tables)} switch(es); "
              f"run 'enrich' to gather them:")
        print("  " + ", ".join(result.switches_missing_tables))
    print(f"\nVendors: {result.vendor_source}")
    if not result.vendor_db:
        print("WARNING: no vendor data - run 'python -m sc2.scng.audit oui-update'")
    elif result.vendor_stale:
        print("  Newer OUI assignments may show as unknown - refresh with "
              "'python -m sc2.scng.audit oui-update'")
    print(f"\nHTML: {result.html_path}")
    print(f"CSV:  {result.csv_path}")
    return 0 if result.switches_with_tables else 1


def main() -> int:
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    if args.command == 'collect':
        return cmd_collect(args)
    elif args.command == 'report':
        return cmd_report(args)
    elif args.command == 'enrich':
        return cmd_enrich(args)
    elif args.command == 'attached':
        return cmd_attached(args)
    elif args.command == 'oui-update':
        return cmd_oui_update(args)
    else:
        parser.print_help()
        return 1


if __name__ == '__main__':
    sys.exit(main())