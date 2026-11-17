"""tools/map_doctor.py explains isolated nodes."""

import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("map_doctor", REPO / "tools" / "map_doctor.py")
map_doctor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(map_doctor)


def _dev(folder, **d):
    folder.mkdir(parents=True)
    (folder / "device.json").write_text(json.dumps(d))


def test_doctor_names_each_cause(tmp_path):
    topo = {
        "edge1-01.fra1": {"node_details": {"ip": "10.0.0.1"}, "peers": {
            # neighbors know tor2-203 by its FQDN: edge goes to an alias
            "tor2-203.fra1.example.com": {"ip": "10.0.0.23", "connections": [["et-0/0/1", "Ethernet49"]]},
        }},
        "tor2-203.fra1": {"node_details": {"ip": "10.0.0.23"}, "peers": {}},
        "oob1.fra1": {"node_details": {"ip": "10.0.0.40"}, "peers": {}},
        "mgmt-sw.fra1": {"node_details": {"ip": "10.0.0.41"}, "peers": {}},
    }
    (tmp_path / "map.json").write_text(json.dumps(topo))
    _dev(tmp_path / "edge1-01.fra1", sys_name="edge1-01.fra1", ip_address="10.0.0.1",
         neighbors=[{"local_interface": "et-0/0/1", "remote_interface": "Ethernet49",
                     "remote_device": "tor2-203.fra1.example.com"}])
    _dev(tmp_path / "tor2-203.fra1", sys_name="tor2-203.fra1", ip_address="10.0.0.23",
         neighbors=[{"local_interface": "Ethernet49", "remote_interface": "et-0/0/1",
                     "remote_device": "edge1-01.fra1"}])
    _dev(tmp_path / "oob1.fra1", sys_name="oob1.fra1", ip_address="10.0.0.40",
         neighbors=[{"local_interface": "Et1", "remote_interface": "", "remote_device": "x"}])
    _dev(tmp_path / "mgmt-sw.fra1", sys_name="mgmt-sw.fra1", ip_address="10.0.0.41", neighbors=[])

    found = {f["node"]: f for f in map_doctor.diagnose(tmp_path)}
    assert set(found) == {"tor2-203.fra1", "oob1.fra1", "mgmt-sw.fra1"}
    assert found["tor2-203.fra1"]["causes"] == ["alias"]
    assert found["tor2-203.fra1"]["aliases"] == ["tor2-203.fra1.example.com"]
    assert found["oob1.fra1"]["causes"] == ["no-port"]
    assert found["mgmt-sw.fra1"]["causes"] == ["no-nbrs"]
