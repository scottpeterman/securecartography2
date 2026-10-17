"""
Subnet credential preference must not lock a device out of SSH.

Lab regression (GNS3 demo1): every management loopback is in
192.168.255.0/24. wan1 (.100) answers SNMP, so "192.168.255 -> snmplab"
was cached; wan2 (.200, new EOS image, no SNMP) then got that SNMP
credential back UNTESTED, discovery returned an empty system group, and
SSH was never tried - while a plain SSH login to wan2 worked.
"""

import asyncio

from sc2.scng.creds.models import CredentialInfo, CredentialType, SNMPv2cCredential, SSHCredential
from sc2.scng.discovery.engine import DiscoveryEngine

SNMP_OK = {"192.168.255.100"}            # answers community "lab"
SSH_OK = {"192.168.255.100", "192.168.255.200"}


class FakeVault:
    def __init__(self):
        self.infos = [
            CredentialInfo(id=1, name="snmplab", credential_type=CredentialType.SNMP_V2C),
            CredentialInfo(id=2, name="lab-ssh", credential_type=CredentialType.SSH),
        ]

    def list_credentials(self):
        return self.infos

    def get_credential_info(self, name=None):
        return next((i for i in self.infos if i.name == name), None)

    def get_snmpv2c_credential(self, name=None):
        return SNMPv2cCredential(community="lab")

    def get_ssh_credential(self, name=None):
        return SSHCredential(username="admin", password="admin")


def make_engine():
    engine = DiscoveryEngine(vault=FakeVault(), verbose=False)
    engine.reset_state()
    probes = []

    async def snmp_test(target, cred_name, auth):
        probes.append(("snmp", target))
        return target in SNMP_OK

    async def ssh_test(target, cred, jump=None):
        probes.append(("ssh", target))
        if target not in SSH_OK:
            engine._ssh_errors[target] = "AuthenticationException: Authentication failed."
            return False
        return True

    engine._test_snmp_credential = snmp_test
    engine._test_ssh_credential = ssh_test
    return engine, probes


def test_snmp_preference_does_not_block_ssh_on_same_subnet():
    engine, probes = make_engine()
    first = asyncio.run(engine._get_working_credential("192.168.255.100"))
    assert first[1:] == ("snmplab", "snmp")
    assert engine._subnet_preferences["192.168.255"] == ("snmplab", "snmp")

    probes.clear()
    second = asyncio.run(engine._get_working_credential("192.168.255.200"))
    assert second is not None and second[1:] == ("lab-ssh", "ssh")
    # preferred SNMP tested once, not re-tested in the full loop, then SSH
    assert probes == [("snmp", "192.168.255.200"), ("ssh", "192.168.255.200")]


def test_working_preference_is_still_one_probe():
    engine, probes = make_engine()
    asyncio.run(engine._get_working_credential("192.168.255.100"))
    engine._credential_cache.clear()
    probes.clear()
    result = asyncio.run(engine._get_working_credential("192.168.255.100"))
    assert result[1:] == ("snmplab", "snmp")
    assert probes == [("snmp", "192.168.255.100")]


def test_failure_message_carries_the_ssh_error():
    engine, _ = make_engine()

    async def run():
        return await engine.discover_device("192.168.255.99")

    device = asyncio.run(run())
    assert not device.discovery_success
    assert "last SSH error: AuthenticationException" in device.discovery_errors[0]
