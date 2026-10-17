"""
CLI refusal text must never become a neighbor.

Lab regression: IOSvL2 runs CDP only, so `show lldp neighbors detail`
returns "% LLDP is not enabled". The error check missed it, the generic LLDP
template matched the line, and every IOSvL2 box produced a neighbor named
"enabled" on local port "%" - one phantom node wired to all of them.
"""

import pytest

from sc2.scng.discovery.ssh.collector import SSHCollector, _plausible_local_port
from sc2.scng.discovery.ssh.parsers import TextFSMParser

IOSVL2_LLDP_OFF = "spine1-1#show lldp neighbors detail\n% LLDP is not enabled\nspine1-1#"


@pytest.fixture(scope="module")
def collector():
    c = SSHCollector.__new__(SSHCollector)
    c.parser = TextFSMParser()
    return c


def test_reproduces_phantom_record_from_template(collector):
    """The template really does turn the error into a row - the guard is needed."""
    # Fuzzy "lldp" filter picks the Junos summary template; its row regex is
    # five \S+ tokens, and "% LLDP is not enabled" is five tokens.
    result = collector.parser.parse(IOSVL2_LLDP_OFF, "lldp")
    assert result.records == [{
        "LOCAL_INTERFACE": "%", "PARENT_INTERFACE": "LLDP", "CHASSIS_ID": "is",
        "NEIGHBOR_INTERFACE": "not", "NEIGHBOR_NAME": "enabled",
    }]


@pytest.mark.parametrize("output", [
    IOSVL2_LLDP_OFF,
    "r1#show cdp neighbors detail\n% CDP is not enabled\nr1#",
    "r1#show lldp neighbors detail\n                ^\n% Invalid input detected at '^' marker.\n\nr1#",
    "sw1# show lldp neighbors detail\n% Feature not enabled\nsw1#",
    "admin@wan3> show lldp neighbors detail | no-more\n                                ^\nsyntax error.\n",
])
def test_refusals_are_command_errors(collector, output):
    assert collector._is_command_error(output)


@pytest.mark.parametrize("output", [
    'wan2#show lldp neighbors detail\nInterface Ethernet2 detected 1 LLDP neighbors:\n'
    '  Neighbor 0c9c.b36b.a5a1/"Ethernet1", age 27 seconds\n  - System Name: "spine2-1"\n',
    "r1#show cdp neighbors detail\n-------------------------\nDevice ID: wan1.lab.local\n"
    "Entry address(es):\n  IP address: 192.168.250.2\n"
    "Interface: Ethernet1/1,  Port ID (outgoing port): Ethernet1/0\n",
])
def test_real_neighbor_output_is_not_an_error(collector, output):
    assert not collector._is_command_error(output)


def test_record_converters_reject_cli_residue(collector):
    junk = {"LOCAL_INTERFACE": "%", "NEIGHBOR_NAME": "enabled", "NEIGHBOR_INTERFACE": "not", "CHASSIS_ID": "is"}
    assert collector._lldp_record_to_neighbor(junk) is None
    assert collector._cdp_record_to_neighbor(dict(junk)) is None
    real = {"LOCAL_INTERFACE": "Ethernet2", "NEIGHBOR_NAME": "spine2-1", "NEIGHBOR_INTERFACE": "Ethernet1"}
    assert collector._lldp_record_to_neighbor(real).remote_device == "spine2-1"


@pytest.mark.parametrize("name, ok", [
    ("%", False), ("^", False), ("enabled", False), ("", False),
    ("GigabitEthernet0/1", True), ("ge-0/0/2", True), ("mgmt0", True), ("1/1/1", True), ("eth0", True),
])
def test_plausible_local_port(name, ok):
    assert _plausible_local_port(name) is ok
