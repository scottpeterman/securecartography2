"""
ENTITY-MIB inventory collector: SNMPv2 exception values must never become data.

Regression for the lab's IOSvL2 spines, whose map nodes carried
model/serial = "No Such Object currently exists at this OID" with
inventory_source "jnx-box-anatomy": ENTITY-MIB was empty, the collector fell
through to the Juniper scalars, and the noSuchObject GET results were decoded
to their prettyPrint() prose.
"""

import asyncio

import pytest
from pysnmp.proto.rfc1902 import Integer, OctetString
from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance, NoSuchObject

from sc2.scng.discovery.models import DeviceVendor
from sc2.scng.discovery.oids import ENTITY
from sc2.scng.discovery.snmp.collectors import entity as entity_mod
from sc2.scng.discovery.snmp.parsers import decode_string, is_snmp_exception


class FakeWalker:
    """Stands in for SNMPWalker: canned walk rows and GET values by OID."""

    def __init__(self, walks=None, gets=None):
        self.walks = walks or {}
        self.gets = gets or {}
        self.get_calls = []

    def __call__(self, *args, **kwargs):  # constructed like SNMPWalker(...)
        return self

    async def walk(self, target, oid, auth=None):
        return self.walks.get(oid, [])

    async def get_multiple(self, target, oids, auth=None):
        self.get_calls.append(list(oids))
        return [self.gets.get(o, NoSuchObject('')) for o in oids]


def run(walker, monkeypatch, **kw):
    monkeypatch.setattr(entity_mod, "SNMPWalker", walker)
    return asyncio.run(entity_mod.get_entity_info("192.0.2.1", auth=object(), **kw))


@pytest.mark.parametrize("value", [NoSuchObject(''), NoSuchInstance(''), EndOfMibView('')])
def test_decode_string_maps_snmp_exceptions_to_empty(value):
    assert is_snmp_exception(value)
    assert decode_string(value) == ""


def test_decode_string_unchanged_for_real_values():
    assert decode_string(OctetString(b"CISCO7206VXR")) == "CISCO7206VXR"
    assert not is_snmp_exception(OctetString(b"x"))


def test_cisco_without_entity_mib_skips_juniper_fallback(monkeypatch):
    """IOSvL2: empty entPhysicalTable, vendor known -> no jnx GET at all."""
    w = FakeWalker()
    info = run(w, monkeypatch, vendor=DeviceVendor.CISCO)
    assert info["supported"] is False
    assert info["model"] is None and info["serial"] is None
    assert w.get_calls == []


def test_unknown_vendor_fallback_ignores_no_such_object(monkeypatch):
    """The original bug: jnx scalars come back noSuchObject on a non-Juniper agent."""
    w = FakeWalker()  # every GET returns NoSuchObject
    info = run(w, monkeypatch)  # vendor not passed: fallback is attempted
    assert len(w.get_calls) == 1
    assert info["supported"] is False
    assert info["source"] is None
    assert info["model"] is None and info["serial"] is None


def test_juniper_fallback_still_works(monkeypatch):
    w = FakeWalker(gets={
        entity_mod.JNX_BOX_DESCR: OctetString(b"Juniper VMX Internet Backbone Router"),
        entity_mod.JNX_BOX_SERIAL: OctetString(b"VM5F1A2B3C"),
        entity_mod.JNX_BOX_REVISION: NoSuchInstance(''),
    })
    info = run(w, monkeypatch, vendor=DeviceVendor.JUNIPER)
    assert info["supported"] is True and info["source"] == "jnx-box-anatomy"
    assert info["model"] == "Juniper VMX Internet Backbone Router"
    assert info["serial"] == "VM5F1A2B3C"
    assert info["hardware_rev"] is None


def test_entity_row_with_missing_columns(monkeypatch):
    """A chassis row whose serial column is noSuchInstance keeps model, drops serial."""
    idx = 1
    w = FakeWalker(
        walks={ENTITY.PHYS_CLASS: [(f"{ENTITY.PHYS_CLASS}.{idx}", Integer(3))]},
        gets={
            f"{ENTITY.PHYS_DESCR}.{idx}": OctetString(b"Cisco 7206VXR, 6-slot chassis"),
            f"{ENTITY.PHYS_MODEL_NAME}.{idx}": OctetString(b"CISCO7206VXR"),
            f"{ENTITY.PHYS_SERIAL_NUM}.{idx}": NoSuchInstance(''),
            f"{ENTITY.PHYS_CONTAINED_IN}.{idx}": Integer(0),
        },
    )
    info = run(w, monkeypatch, vendor=DeviceVendor.CISCO)
    assert info["supported"] is True and info["source"] == "entity-mib"
    assert info["model"] == "CISCO7206VXR"
    assert info["serial"] is None
    assert info["chassis"][0]["contained_in"] == 0


# =============================================================================
# LLDP capabilities (BITS, MSB-first) - lab Aristas stored '(\x00'
# =============================================================================

from sc2.scng.discovery.snmp.parsers import decode_lldp_capabilities  # noqa: E402


@pytest.mark.parametrize("octets, expected", [
    (b"\x28\x00", "bridge, router"),       # the vEOS value from the lab map.json
    (b"\x28", "bridge, router"),           # single-octet agents
    (b"\x20\x00", "bridge"),
    (b"\x08\x00", "router"),
    (b"\x80\x00", "other"),
    (b"\x01\x00", "station"),
    (b"\x28\x80", "bridge, router, c-vlan"),  # LLDP-V2 extended bit 8
    (b"", ""),
])
def test_decode_lldp_capabilities(octets, expected):
    assert decode_lldp_capabilities(OctetString(octets)) == expected


def test_decode_lldp_capabilities_exception_value():
    assert decode_lldp_capabilities(NoSuchInstance('')) == ""
