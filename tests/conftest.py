"""Shared fixtures."""

import pytest


@pytest.fixture(autouse=True)
def _isolated_oui_registry(tmp_path_factory, monkeypatch):
    """Never read the developer's ~/.seccart2/oui copy: results stay netaddr-pinned."""
    from sc2.scng.audit import oui
    monkeypatch.setattr(oui, "DEFAULT_OUI_DIR", tmp_path_factory.mktemp("no_oui"))
