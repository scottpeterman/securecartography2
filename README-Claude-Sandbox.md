# Claude Sandbox Setup - securecartography2

Quick setup for a Claude sandbox session on this repo.

## Environment

```
python3 -m venv .venv
.venv/bin/pip install -e '.[dev,audit]'
```

- Python 3.10+ (sandbox runs 3.13). paramiko is held `<4` by pyproject.
- No lab access from the sandbox: outbound is package registries and GitHub
  only. Device behavior is tested from captured CLI output in
  `tests/fixtures/`, never live.

## Tests

```
.venv/bin/python -m pytest tests -q
```

`tests/test_routing_neighbors.py` mocks `DiscoveryEngine.discover_device`
and runs the real crawl loop over the GNS3 lab topology. Fixtures named
`*_SYNTHETIC.txt` are hand-built; replace them with real captures when
available (see `tests/fixtures/routing/README.md`).

## Headless GUI

Qt WebEngine must be imported before the QApplication is created:

```
QT_QPA_PLATFORM=offscreen QTWEBENGINE_CHROMIUM_FLAGS="--no-sandbox" .venv/bin/python -c "from PyQt6.QtWebEngineWidgets import QWebEngineView; from PyQt6.QtWidgets import QApplication; import sys; app = QApplication(sys.argv); import sc2.ui.main_window"
```

## Template DB

`sc2/scng/utils/tfsm_templates.db` (sqlite, table `templates`, key
`cli_command`). tfsm_fire's filter is a fuzzy AND of substrings; code that
needs one specific template loads it by exact name
(`sc2.scng.discovery.routing.TemplateStore`).
