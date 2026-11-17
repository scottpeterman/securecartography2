"""The synthetic retail demo (tools/make_attached_demo.py) finds what it was built to show."""

import subprocess
import sys
from pathlib import Path

from sc2.scng.audit.attached import collect_attached

REPO = Path(__file__).resolve().parent.parent


def test_demo_map_findings(tmp_path):
    out = tmp_path / "demo"
    subprocess.run([sys.executable, str(REPO / "tools" / "make_attached_demo.py"), "--out", str(out)],
                   check=True, capture_output=True)
    r = collect_attached(str(out))

    assert sorted(r.switches_with_tables) == ["ex-s0217", "sw1-s0142", "sw1-s0388", "sw2-s0142"]
    assert r.switches_missing_tables == []          # routers recorded as tried
    assert r.unique_macs == 54
    assert {(s, p) for s, p, _ in r.multi_mac_ports()} == {
        ("sw1-s0142", "Gi1/0/36"), ("ex-s0217", "ge-0/0/40.0")}

    cats = dict(r.category_counts())
    assert cats["Camera"] == 10 and cats["Gaming"] == 4 and cats["Software-defined MAC"] == 3
    assert cats["Unknown vendor"] == 1

    # Every endpoint with an address got it, from all three ARP sources
    no_ip = {(e.switch, e.port) for e in r.entries if not e.ip}
    assert no_ip == {("sw1-s0142", "Gi1/0/36"), ("ex-s0217", "ge-0/0/40.0"), ("sw2-s0142", "Gi1/0/22")}
    assert {e.arp_source for e in r.entries if e.ip} == {"rtr-s0142", "fw-s0217", "sw1-s0388"}

    # Uplinks and bundles never appear
    assert not any(e.port.lower().startswith(("po", "ae", "gi1/0/48")) for e in r.entries)
    # Phone ports keep the phone and the PC behind it, with the LLDP note
    phone_rows = [e for e in r.entries if e.switch == "sw1-s0142" and e.port == "Gi1/0/12"]
    assert len(phone_rows) == 2 and all("Polycom" in e.neighbor for e in phone_rows)
