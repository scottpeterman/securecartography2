"""
SCNG Audit - Config and inventory collection from discovery output.

Path: scng/audit/__init__.py

Second-pass collector that reads discovery output and collects:
- Running configurations
- Hardware inventory

Enrich runs both as a second pass over a crawl (enrich.py): SSH config +
inventory plus any SNMP tables the crawl lacked, stored back into device.json
and map.json for the map viewer.

Also generates PDF audit reports with:
- Device inventory
- Protocol analysis
- Security posture

Usage:
    from sc2.scng.audit import AuditCollector, audit_discovery, generate_report
    from sc2.scng.creds import CredentialVault

    # Collect configs
    vault = CredentialVault()
    vault.unlock("password")
    collector = AuditCollector(vault)
    result = collector.collect("./network_maps/")

    # Generate report
    generate_report("./network_maps/", "audit_report.pdf")
"""

from .collector import (
    AuditCollector,
    AuditResult,
    DeviceAuditResult,
    AuditCommands,
    AUDIT_COMMANDS,
    audit_discovery,
)

from .enrich import (
    DiscoveryEnricher,
    EnrichSummary,
    enrich_discovery,
)

from .attached import (
    build_attached_report,
    collect_attached,
    AttachedResult,
)

from .mactable import parse_mac_table, normalize_ifname

from .report import (
    generate_report,
    AuditDataCollector,
    AuditReportGenerator,
    ConfigAnalyzer,
)

__all__ = [
    # Collector
    "AuditCollector",
    "AuditResult",
    "DeviceAuditResult",
    "AuditCommands",
    "AUDIT_COMMANDS",
    "audit_discovery",
    # Enrich (second pass)
    "DiscoveryEnricher",
    "EnrichSummary",
    "enrich_discovery",
    # Attached devices
    "build_attached_report",
    "collect_attached",
    "AttachedResult",
    "parse_mac_table",
    "normalize_ifname",
    # Report
    "generate_report",
    "AuditDataCollector",
    "AuditReportGenerator",
    "ConfigAnalyzer",
]