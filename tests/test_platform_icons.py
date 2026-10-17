"""
IOSvL2 (virtual switch) must not be drawn as a router.

Its show version reports hardware "IOSv" - the virtual ROUTER image - so
the SSH path produced platform "IOSv" and the icon map matched router.jpg.
The SNMP path labelled it a generic "Cisco IOS". Only the image name
("vios_l2 Software") identifies the switch.
"""

import pytest

from sc2.scng.discovery.engine import extract_platform

IOSVL2_SYSDESCR = (
    "Cisco IOS Software, vios_l2 Software (vios_l2-ADVENTERPRISEK9-M), Version 15.2(4.0.55)E, "
    "TEST ENGINEERING ESTG_WEEKLY BUILD, synced to  END_OF_FLO_ISP\r\n"
    "Technical Support: http://www.cisco.com/techsupport"
)
IOSV_SYSDESCR = (
    "Cisco IOS Software, IOSv Software (VIOS-ADVENTERPRISEK9-M), Version 15.6(2)T, RELEASE SOFTWARE (fc2)"
)


def test_snmp_platform_distinguishes_iosvl2_from_iosv():
    assert extract_platform(IOSVL2_SYSDESCR, "cisco") == "Cisco IOSvL2 15.2(4.0.55)E"
    assert extract_platform(IOSV_SYSDESCR, "cisco") == "Cisco IOSv 15.6(2)T"


def test_ssh_platform_iosvl2(monkeypatch):
    from sc2.scng.discovery.ssh import collector as col
    from sc2.scng.discovery.ssh.parsers import ParseResult
    from sc2.scng.discovery.models import DeviceVendor

    c = col.SSHCollector.__new__(col.SSHCollector)

    class P:  # the real template run is covered by the lab; feed its fields
        def parse(self, output, flt):
            return ParseResult(success=True, template_name="cisco_ios_show_version", score=90.0,
                               records=[{"HARDWARE": ["IOSv"], "VERSION": "15.2(4.0.55)E",
                                         "SERIAL": ["9IUESV75CPL"]}])
    c.parser = P()
    commands = col.VENDOR_COMMANDS[DeviceVendor.CISCO]
    out = c._parse_version(IOSVL2_SYSDESCR + "\ncisco IOSv () processor (revision 1.0)\n",
                           commands, DeviceVendor.CISCO)
    assert out["platform"] == "IOSvL2"
    out = c._parse_version(IOSV_SYSDESCR + "\ncisco IOSv () processor (revision 1.0)\n",
                           commands, DeviceVendor.CISCO)
    assert out["platform"] == "IOSv"


@pytest.mark.parametrize("platform, switch", [
    ("Cisco IOSvL2 15.2(4.0.55)E", True),     # SNMP path / SSH sys_descr
    ("IOSvL2", True),                         # bare SSH platform (peer label)
    ("Cisco IOSv 15.6(2)T", False),
])
def test_viewer_icon(platform, switch):
    from sc2.ui.widgets.platform_icons import PlatformIconManager
    icon = PlatformIconManager().get_icon_for_platform(platform)
    assert ("switch" in icon) is switch, icon


def test_drawio_shape():
    from sc2.export.drawio_exporter import DrawioExporter
    mgr = DrawioExporter().__dict__
    styler = next(v for v in mgr.values() if hasattr(v, "get_node_style"))
    assert "switches" in styler.get_node_style("spine1-1", "Cisco IOSvL2 15.2(4.0.55)E")["shape"]
    assert "routers" in styler.get_node_style("r1", "Cisco IOSv 15.6(2)T")["shape"]


def test_graphml_specific_patterns_beat_generic_ios():
    from sc2.export.graphml_exporter import GraphMLExporter
    g = GraphMLExporter()
    keys = list(g.patterns)
    assert keys.index("IOSvL2") < keys.index("ios")
    assert keys.index("7206") < keys.index("ios")
