"""
SCNG OUI registry - a local, refreshable copy of the IEEE MAC registries.

Path: scng/audit/oui.py

netaddr ships a registry snapshot frozen at its release, so prefixes IEEE
assigned since then (new Dell, HPE, Apple blocks) come back unregistered.
`python -m sc2.scng.audit oui-update` downloads the current IEEE CSVs into
<app dir>/oui/ (default ~/.seccart2/oui, follows SECCART2_HOME). Lookups use
that copy first - longest prefix wins across MA-S (36-bit), MA-M (28-bit)
and MA-L (24-bit) - and fall back to netaddr. Nothing is fetched at lookup
time; the tool stays offline unless you run the update.
"""

import csv
import io
import os
import ssl
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple

try:
    from sc2.paths import APP_DIR
except ImportError:                                   # scng used standalone
    _home = os.environ.get("SECCART2_HOME")
    APP_DIR = Path(_home).expanduser() if _home else Path.home() / ".seccart2"

DEFAULT_OUI_DIR = APP_DIR / "oui"

# IEEE Registration Authority public listings (CSV)
IEEE_SOURCES: Dict[str, str] = {
    "oui.csv": "https://standards-oui.ieee.org/oui/oui.csv",        # MA-L, 24-bit
    "mam.csv": "https://standards-oui.ieee.org/oui28/mam.csv",      # MA-M, 28-bit
    "oui36.csv": "https://standards-oui.ieee.org/oui36/oui36.csv",  # MA-S, 36-bit
}

# The IEEE site answers some default library user agents with an error page.
_USER_AGENT = "Mozilla/5.0 (compatible; seccart2-oui-update)"
_EXPECTED_HEADER = ["Registry", "Assignment", "Organization Name"]


def parse_ieee_csv(text: str) -> Dict[str, str]:
    """IEEE registry CSV -> {uppercase hex assignment: organization}."""
    out: Dict[str, str] = {}
    reader = csv.reader(io.StringIO(text))
    header = next(reader, None)
    if not header or [h.strip() for h in header[:3]] != _EXPECTED_HEADER:
        raise ValueError(f"not an IEEE registry CSV (header: {header[:3] if header else None})")
    for row in reader:
        if len(row) < 3:
            continue
        assignment = row[1].strip().upper()
        org = row[2].strip()
        if assignment and org and all(c in "0123456789ABCDEF" for c in assignment):
            out[assignment] = org
    return out


class OuiRegistry:
    """Longest-prefix vendor lookup over the downloaded IEEE CSVs."""

    def __init__(self, oui_dir: Optional[Path] = None):
        self.dir = Path(oui_dir) if oui_dir else DEFAULT_OUI_DIR
        self.prefixes: Dict[int, Dict[str, str]] = {}    # hex length -> {prefix: org}
        self.updated: Optional[datetime] = None
        files = [self.dir / name for name in IEEE_SOURCES if (self.dir / name).exists()]
        for f in files:
            try:
                table = parse_ieee_csv(f.read_text(encoding="utf-8", errors="replace"))
            except ValueError:
                continue
            for prefix, org in table.items():
                self.prefixes.setdefault(len(prefix), {})[prefix] = org
            mtime = datetime.fromtimestamp(f.stat().st_mtime)
            self.updated = max(self.updated, mtime) if self.updated else mtime

    @property
    def loaded(self) -> bool:
        return bool(self.prefixes)

    def lookup(self, mac: str) -> Optional[str]:
        """mac (any separator) -> organization, or None."""
        hexdigits = "".join(c for c in mac if c.isalnum()).upper()
        for length in sorted(self.prefixes, reverse=True):
            org = self.prefixes[length].get(hexdigits[:length])
            if org:
                return org
        return None


def ssl_context(ca_bundle: Optional[str] = None) -> Tuple[ssl.SSLContext, str]:
    """
    TLS context for the download, and a description of what it trusts.

    Verification is never disabled. Order: an explicit CA bundle, then
    SSL_CERT_FILE / REQUESTS_CA_BUNDLE, then the operating system's trust
    store via truststore (macOS Keychain, Windows store - where a corporate
    TLS-inspection root lives, and what pip uses), then OpenSSL's defaults.
    """
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle), f"CA bundle {ca_bundle}"
    for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        path = os.environ.get(var)
        if path and Path(path).is_file():
            return ssl.create_default_context(cafile=path), f"{var}={path}"
    try:
        import truststore
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "system trust store"
    except ImportError:
        return ssl.create_default_context(), "OpenSSL default CAs"


def _store(dest: Path, name: str, text: str) -> int:
    """Validate and atomically replace one registry file. Returns assignments."""
    table = parse_ieee_csv(text)
    if name == "oui.csv" and len(table) < 10000:
        raise ValueError(f"{name}: only {len(table)} assignments - refusing to replace")
    tmp = dest / (name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, dest / name)
    return len(table)


def update_oui_db(dest: Optional[Path] = None, timeout: int = 60,
                  ca_bundle: Optional[str] = None) -> Dict[str, int]:
    """
    Download the IEEE registries into dest (default ~/.seccart2/oui).

    Each file is validated as an IEEE CSV before it replaces the old copy, so
    an error page or a truncated download never overwrites good data.
    Returns {filename: assignments}. Raises on the first failure.
    """
    dest = Path(dest) if dest else DEFAULT_OUI_DIR
    dest.mkdir(parents=True, exist_ok=True)
    context, _ = ssl_context(ca_bundle)
    counts: Dict[str, int] = {}
    for name, url in IEEE_SOURCES.items():
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        counts[name] = _store(dest, name, text)
    return counts


_REGISTRY_FILE = {"MA-L": "oui.csv", "MA-M": "mam.csv", "MA-S": "oui36.csv"}


def import_oui_files(files: Iterable[Path], dest: Optional[Path] = None) -> Dict[str, int]:
    """
    Install IEEE CSVs downloaded some other way (a browser, another machine).

    The registry type is read from each file's rows, so the files can have any
    name. Returns {installed filename: assignments}.
    """
    dest = Path(dest) if dest else DEFAULT_OUI_DIR
    dest.mkdir(parents=True, exist_ok=True)
    counts: Dict[str, int] = {}
    for f in files:
        text = Path(f).read_text(encoding="utf-8", errors="replace")
        parse_ieee_csv(text)                          # header check
        reader = csv.reader(io.StringIO(text))
        next(reader, None)                            # header
        first = next(reader, None) or [""]
        name = _REGISTRY_FILE.get(first[0].strip())
        if not name:
            raise ValueError(f"{f}: registry type {first[0]!r} not recognized")
        counts[name] = _store(dest, name, text)
    return counts


def describe(registry: OuiRegistry, netaddr_available: bool) -> Tuple[str, bool]:
    """(human-readable vendor source, is_stale) for reports."""
    if registry.loaded:
        age = (datetime.now() - registry.updated).days if registry.updated else 0
        return (f"IEEE registry, local copy updated {registry.updated:%Y-%m-%d}", age > 90)
    if netaddr_available:
        return ("netaddr bundled registry (run 'oui-update' for current IEEE data)", True)
    return ("none", True)
