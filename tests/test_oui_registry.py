"""Local IEEE registry copy: parsing, longest-prefix lookup, safe updates."""

import io
from pathlib import Path

import pytest

from sc2.scng.audit import oui as oui_mod
from sc2.scng.audit.attached import VendorLookup
from sc2.scng.audit.oui import OuiRegistry, import_oui_files, parse_ieee_csv, update_oui_db

HEADER = "Registry,Assignment,Organization Name,Organization Address\n"
MA_L = HEADER + (
    'MA-L,C0470E,Dell Inc.,"One Dell Way Round Rock TX US 78682 "\n'
    'MA-L,70B3D5,IEEE Registration Authority,"445 Hoes Lane Piscataway NJ US 08554 "\n'
)
MA_M = HEADER + 'MA-M,70B3D51,Example Sensors Ltd,"1 Test Road"\n'
MA_S = HEADER + 'MA-S,70B3D51A2,Tiny Camera Works,"2 Test Road"\n'


@pytest.fixture
def registry_dir(tmp_path):
    d = tmp_path / "oui"
    d.mkdir()
    (d / "oui.csv").write_text(MA_L)
    (d / "mam.csv").write_text(MA_M)
    (d / "oui36.csv").write_text(MA_S)
    return d


def test_parse_ieee_csv():
    assert parse_ieee_csv(MA_L)["C0470E"] == "Dell Inc."
    with pytest.raises(ValueError):
        parse_ieee_csv("<html><body>Error 418</body></html>")


def test_longest_prefix_wins(registry_dir):
    r = OuiRegistry(registry_dir)
    assert r.lookup("c0:47:0e:c9:4e:13") == "Dell Inc."
    assert r.lookup("70:b3:d5:1a:2f:00") == "Tiny Camera Works"        # MA-S
    assert r.lookup("70:b3:d5:1b:00:00") == "Example Sensors Ltd"      # MA-M
    assert r.lookup("70:b3:d5:20:00:00") == "IEEE Registration Authority"
    assert r.lookup("00:3f:ac:00:00:01") is None


def test_vendor_lookup_prefers_local_copy_then_netaddr(registry_dir):
    v = VendorLookup(oui_dir=registry_dir)
    assert v.lookup("c0:47:0e:c9:4e:13") == ("Dell Inc.", "PC / server")
    assert v.lookup("34:5e:08:00:00:01")[1] == "Streaming / TV"        # netaddr fallback
    assert "IEEE registry, local copy" in v.source


def test_no_local_copy_reports_netaddr(tmp_path):
    v = VendorLookup(oui_dir=tmp_path / "missing")
    assert v.source.startswith("netaddr") and v.stale


def test_update_rejects_error_page_and_keeps_old_file(tmp_path, monkeypatch):
    dest = tmp_path / "oui"
    dest.mkdir()
    (dest / "oui.csv").write_text(MA_L)

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(oui_mod.urllib.request, "urlopen",
                        lambda req, timeout=None, context=None: Resp(b"<html>418 I'm a teapot</html>"))
    with pytest.raises(ValueError):
        update_oui_db(dest)
    assert (dest / "oui.csv").read_text() == MA_L


def test_update_rejects_truncated_registry(tmp_path, monkeypatch):
    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(oui_mod.urllib.request, "urlopen",
                        lambda req, timeout=None, context=None: Resp(MA_L.encode()))
    with pytest.raises(ValueError, match="refusing"):
        update_oui_db(tmp_path / "oui")


def test_update_writes_all_three(tmp_path, monkeypatch):
    big = HEADER + "".join(f"MA-L,{i:06X},Vendor {i},addr\n" for i in range(12000))
    bodies = {"oui.csv": big, "mam.csv": MA_M, "oui36.csv": MA_S}

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(req, timeout=None, context=None):
        assert context is not None
        name = req.full_url.rsplit("/", 1)[1]
        assert "Mozilla" in req.get_header("User-agent")
        return Resp(bodies[name].encode())

    monkeypatch.setattr(oui_mod.urllib.request, "urlopen", fake)
    counts = update_oui_db(tmp_path / "oui")
    assert counts == {"oui.csv": 12000, "mam.csv": 1, "oui36.csv": 1}
    assert OuiRegistry(tmp_path / "oui").lookup("00:00:2a:00:00:00") == "Vendor 42"


SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"


@pytest.mark.skipif(not Path(SYSTEM_BUNDLE).exists(), reason="needs a PEM bundle on disk")
def test_ssl_context_order(monkeypatch):
    from sc2.scng.audit.oui import ssl_context
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)

    ctx, trust = ssl_context(SYSTEM_BUNDLE)
    assert trust == f"CA bundle {SYSTEM_BUNDLE}" and ctx.verify_mode.name == "CERT_REQUIRED"

    monkeypatch.setenv("REQUESTS_CA_BUNDLE", SYSTEM_BUNDLE)
    assert ssl_context()[1].startswith("REQUESTS_CA_BUNDLE=")

    monkeypatch.delenv("REQUESTS_CA_BUNDLE")
    ctx, trust = ssl_context()
    assert trust == "system trust store"            # truststore installed
    assert ctx.verify_mode.name == "CERT_REQUIRED"


def test_import_from_browser_downloads(tmp_path):
    # Arbitrary file names, as a browser would save them
    a = tmp_path / "oui (1).csv"
    a.write_text(HEADER + "".join(f"MA-L,{i:06X},Vendor {i},addr\n" for i in range(12000)))
    b = tmp_path / "download.csv"
    b.write_text(MA_S)
    dest = tmp_path / "oui"
    counts = import_oui_files([a, b], dest)
    assert counts == {"oui.csv": 12000, "oui36.csv": 1}
    assert OuiRegistry(dest).lookup("70:b3:d5:1a:2f:00") == "Tiny Camera Works"


def test_import_rejects_non_registry(tmp_path):
    bad = tmp_path / "page.csv"
    bad.write_text("<html>blocked by proxy</html>")
    with pytest.raises(ValueError):
        import_oui_files([bad], tmp_path / "oui")
