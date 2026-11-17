"""
SC2 Topology Viewer Widget
Portable Cytoscape.js-based network topology viewer for PyQt6.

Usage:
    from topology_viewer import TopologyViewer
    
    viewer = TopologyViewer()
    viewer.load_topology(topology_dict)  # or load_topology_file(path)
    viewer.set_theme(theme_colors)
"""

import json
import os
from pathlib import Path
from typing import Optional, Dict, Any, Callable
from sc2.scng.utils.resource_helper import read_resource_text, get_resource_path, resource_exists

from PyQt6.QtCore import (
    Qt, QObject, pyqtSignal, pyqtSlot, QUrl
)
from PyQt6.QtWidgets import QWidget, QVBoxLayout
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWebEngineCore import QWebEnginePage
from PyQt6.QtWebChannel import QWebChannel

from sc2.ui.widgets.platform_icons import PlatformIconManager, get_platform_icon_manager



class _ConsolePage(QWebEnginePage):
    """
    Forward viewer JavaScript warnings and errors to stdout.

    Without this, an exception inside the viewer (a bad element in a live
    merge, say) only reaches the in-page debug log and the CLI stays silent.
    Info-level messages are forwarded only when SC2_DEBUG is set.
    """

    def javaScriptConsoleMessage(self, level, message, line, source):
        Level = QWebEnginePage.JavaScriptConsoleMessageLevel
        if level == Level.InfoMessageLevel and not os.environ.get("SC2_DEBUG"):
            return
        if "custom wheel sensitivity" in message:   # cytoscape's own init nag
            return
        tag = {Level.WarningMessageLevel: "WARN", Level.ErrorMessageLevel: "ERROR"}.get(level, "INFO")
        where = f" ({Path(source).name}:{line})" if source else ""
        print(f"[TopologyViewer JS {tag}] {message}{where}", flush=True)

class TopologyBridge(QObject):
    """
    Bridge object for QWebChannel communication between Python and JavaScript.
    Exposed to JavaScript as 'bridge'.
    """
    
    # Signals emitted when JS events occur
    viewerReady = pyqtSignal()
    nodeSelected = pyqtSignal(dict)
    edgeSelected = pyqtSignal(dict)
    layoutChanged = pyqtSignal(dict)
    nodeEditRequested = pyqtSignal(dict)  # Double-click to edit

    # Per-device artifacts the detail modal may request, by kind. Fixed file
    # names inside the device folder - JS never supplies a path.
    ARTIFACT_FILES = {
        "config": "config.txt",
        "inventory": "inventory.txt",
    }
    ARTIFACT_MAX_BYTES = 8 * 1024 * 1024

    def __init__(self, parent=None):
        super().__init__(parent)
        self._ready = False
        # Discovery output folder holding <device_dir>/config.txt etc.
        self._data_dir: Optional[Path] = None
        # MAC Table tab: map index (ARP across every device) and vendor
        # lookup, built on first use and reused until the folder changes
        self._mac_ctx: Optional[tuple] = None

    def set_data_dir(self, path) -> None:
        self._data_dir = Path(path) if path else None
        self._mac_ctx = None

    def _device_folder(self, device_dir: str) -> Optional[Path]:
        """Resolve a device folder name inside the discovery folder, or None."""
        if self._data_dir is None:
            return None
        # device_dir is a single folder name written by the crawl; reject
        # anything that could step outside the discovery folder.
        if (not device_dir or device_dir in (".", "..")
                or "/" in device_dir or "\\" in device_dir or os.sep in device_dir):
            return None
        folder = (self._data_dir / device_dir).resolve()
        return folder if folder.parent == self._data_dir.resolve() else None

    @pyqtSlot(str, result=str)
    def getMacTable(self, device_dir: str) -> str:
        """
        One switch's MAC table for the detail modal: parsed from the device
        folder's mac_table.txt on demand, with vendor, category, IP (ARP from
        every device in the map) and uplink marking - the same logic as the
        attached-devices report.

        Returns JSON: {"ok": bool, "rows": [...], "path": str, "error": str}
        """
        def reply(**kw):
            base = {"ok": False, "rows": [], "path": "", "error": ""}
            base.update(kw)
            return json.dumps(base)

        if self._data_dir is None:
            return reply(error="No discovery folder is associated with this map")
        if self._device_folder(device_dir) is None:
            return reply(error="Invalid device folder")
        try:
            try:
                from sc2.scng.audit.attached import (
                    VendorLookup, _load_map, switch_mac_rows)
            except ImportError:
                from scng.audit.attached import (
                    VendorLookup, _load_map, switch_mac_rows)
            if self._mac_ctx is None or self._mac_ctx[0] != self._data_dir:
                self._mac_ctx = (self._data_dir, _load_map(self._data_dir), VendorLookup())
            _, idx, vendors = self._mac_ctx
            out = switch_mac_rows(str(self._data_dir), device_dir, vendors=vendors, idx=idx)
            return reply(ok=True, rows=out["rows"], path=out["path"])
        except FileNotFoundError as e:
            return reply(error=str(e))
        except Exception as e:
            return reply(error=f"MAC table failed: {e}")

    @pyqtSlot(str, str, result=str)
    def getDeviceArtifact(self, device_dir: str, kind: str) -> str:
        """
        Return a second-pass artifact (config / inventory text) for the
        device detail modal, read on demand from the discovery folder.

        Returns JSON: {"ok": bool, "text": str, "path": str, "error": str,
                       "truncated": bool}
        """
        def reply(**kw):
            base = {"ok": False, "text": "", "path": "", "error": "", "truncated": False}
            base.update(kw)
            return json.dumps(base)

        filename = self.ARTIFACT_FILES.get(kind)
        if not filename:
            return reply(error=f"Unknown artifact kind: {kind}")
        if self._data_dir is None:
            return reply(error="No discovery folder is associated with this map")
        if self._device_folder(device_dir) is None:
            return reply(error="Invalid device folder")

        path = self._data_dir / device_dir / filename
        try:
            root = self._data_dir.resolve()
            resolved = path.resolve()
            if resolved.parent.parent != root:
                return reply(error="Invalid device folder")
            if not resolved.is_file():
                return reply(error=f"{filename} not found in {path.parent}", path=str(path))
            size = resolved.stat().st_size
            with open(resolved, "r", encoding="utf-8", errors="replace") as f:
                text = f.read(self.ARTIFACT_MAX_BYTES)
            return reply(ok=True, text=text, path=str(resolved),
                         truncated=size > self.ARTIFACT_MAX_BYTES)
        except OSError as e:
            return reply(error=f"Read failed: {e}", path=str(path))

    @pyqtSlot()
    def onViewerReady(self):
        """Called by JS when viewer is initialized."""
        self._ready = True
        self.viewerReady.emit()

    @pyqtSlot(str)
    def onNodeSelected(self, data_json: str):
        """Called by JS when a node is clicked."""
        try:
            data = json.loads(data_json)
            self.nodeSelected.emit(data)
        except json.JSONDecodeError:
            pass

    @pyqtSlot(str)
    def onEdgeSelected(self, data_json: str):
        """Called by JS when an edge is clicked."""
        try:
            data = json.loads(data_json)
            self.edgeSelected.emit(data)
        except json.JSONDecodeError:
            pass

    @pyqtSlot(str)
    def onLayoutChanged(self, positions_json: str):
        """Called by JS when node positions change (drag)."""
        try:
            positions = json.loads(positions_json)
            self.layoutChanged.emit(positions)
        except json.JSONDecodeError:
            pass

    @pyqtSlot(str)
    def onNodeEditRequested(self, data_json: str):
        """Called by JS when user double-clicks a node to edit."""
        try:
            data = json.loads(data_json)
            self.nodeEditRequested.emit(data)
        except json.JSONDecodeError:
            pass

    @property
    def is_ready(self) -> bool:
        return self._ready


class TopologyViewer(QWidget):
    """
    PyQt6 widget for displaying network topology using Cytoscape.js.

    Signals:
        ready: Emitted when the viewer is initialized and ready
        node_selected(dict): Emitted when a node is clicked
        edge_selected(dict): Emitted when an edge is clicked
        layout_changed(dict): Emitted when node positions change
        node_edit_requested(dict): Emitted when a node is double-clicked (for editing)
    """

    # Expose bridge signals at widget level
    ready = pyqtSignal()
    node_selected = pyqtSignal(dict)
    edge_selected = pyqtSignal(dict)
    layout_changed = pyqtSignal(dict)
    node_edit_requested = pyqtSignal(dict)  # Double-click to edit

    def __init__(self, parent=None, show_controls: bool = False,
                 icon_manager: Optional[PlatformIconManager] = None):
        super().__init__(parent)

        self._topology_data: Optional[Dict] = None
        self._pending_theme: Optional[Dict] = None
        self._pending_positions: Optional[Dict] = None
        self._show_controls = show_controls

        # Platform icon manager
        self._icon_manager = icon_manager or get_platform_icon_manager()

        self._setup_ui()
        self._setup_bridge()

    def _setup_ui(self):
        """Create the web view."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self._web_view = QWebEngineView()
        self._web_view.setPage(_ConsolePage(self._web_view))
        # No LocalContentCanAccessRemoteUrls: every script is bundled in
        # vendor/, and on QtWebEngine 6.140 (Qt 6.12) enabling it stops the
        # page's own local <script src> files from loading at all.
        self._web_view.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        layout.addWidget(self._web_view)

        # Load the HTML viewer
        html_path = self._get_html_path()
        if html_path.exists():
            self._web_view.setUrl(QUrl.fromLocalFile(str(html_path)))
        else:
            # Fallback: load from embedded resource or show error
            self._web_view.setHtml(self._get_fallback_html())

    def _get_html_path(self) -> Path:
        """Get path to topology_viewer.html using importlib.resources."""
        # Define where your HTML lives - adjust package name to match your structure
        # e.g., if topology_viewer.html is in sc2/ui/topology_viewer.html
        RESOURCE_PACKAGE = 'sc2.ui.widgets'  # <-- adjust this
        RESOURCE_NAME = 'topology_viewer.html'

        try:
            return get_resource_path(RESOURCE_PACKAGE, RESOURCE_NAME)
        except Exception:
            # Fallback for dev mode - check relative to module
            module_dir = Path(__file__).parent
            candidates = [
                module_dir / 'topology_viewer.html',
                module_dir / 'resources' / 'topology_viewer.html',
            ]
            for path in candidates:
                if path.exists():
                    return path
            return candidates[0]


    def _get_fallback_html(self) -> str:
        """Minimal fallback HTML if viewer file is missing."""
        return """
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { 
                    background: #1a1a2e; 
                    color: #ff6b6b; 
                    font-family: sans-serif;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    height: 100vh;
                    margin: 0;
                }
            </style>
        </head>
        <body>
            <div>
                <h3>⚠️ Topology Viewer Not Found</h3>
                <p>topology_viewer.html is missing from resources.</p>
            </div>
        </body>
        </html>
        """

    def _setup_bridge(self):
        """Setup QWebChannel for Python ↔ JS communication."""
        self._bridge = TopologyBridge(self)
        self._channel = QWebChannel()
        self._channel.registerObject('bridge', self._bridge)
        self._web_view.page().setWebChannel(self._channel)

        # Connect bridge signals to widget signals
        self._bridge.viewerReady.connect(self._on_viewer_ready)
        self._bridge.nodeSelected.connect(self.node_selected.emit)
        self._bridge.edgeSelected.connect(self.edge_selected.emit)
        self._bridge.layoutChanged.connect(self.layout_changed.emit)
        self._bridge.nodeEditRequested.connect(self.node_edit_requested.emit)

    def _on_viewer_ready(self):
        """Handle viewer initialization complete."""
        # Send platform map to JS
        self._send_platform_map()

        # Apply any pending data
        if self._pending_theme:
            self._apply_theme(self._pending_theme)
            self._pending_theme = None

        if self._show_controls:
            self._run_js('TopologyViewer.showControls(true)')

        if self._topology_data:
            self._load_topology_js(self._topology_data)

        if self._pending_positions:
            self._restore_positions(self._pending_positions)
            self._pending_positions = None

        self.ready.emit()

    def _send_platform_map(self):
        """Send platform icon mapping to JavaScript."""
        platform_map_json = self._icon_manager.to_json()
        escaped = platform_map_json.replace('\\', '\\\\').replace("'", "\\'")
        self._run_js(f"TopologyViewer.setPlatformMap('{escaped}')")

    def _run_js(self, script: str, callback: Callable = None):
        """Execute JavaScript in the viewer."""
        if callback:
            self._web_view.page().runJavaScript(script, callback)
        else:
            self._web_view.page().runJavaScript(script)

    def _load_topology_js(self, data: Dict):
        """Send topology to JavaScript viewer with resolved icons."""
        import base64

        # Pre-resolve icon URLs on Python side
        enriched_data = self._enrich_topology_with_icons(data)
        json_str = json.dumps(enriched_data)

        # Base64 encode to avoid ALL escaping issues
        b64_data = base64.b64encode(json_str.encode('utf-8')).decode('ascii')

        print(f"[TopologyViewer] _load_topology_js: {len(json_str)} chars -> {len(b64_data)} b64, {len(enriched_data)} devices")

        # JS will decode: atob(b64) -> JSON.parse()
        self._run_js(f"TopologyViewer.loadTopologyB64('{b64_data}')")

    def _enrich_topology_with_icons(self, data: Dict) -> Dict:
        """Add icon URLs to topology data."""
        # Deep copy to avoid modifying original
        import copy
        data = copy.deepcopy(data)

        # Handle different formats
        if 'cytoscape' in data:
            # VelocityMaps format
            nodes = data['cytoscape'].get('nodes', [])
            for node in nodes:
                node_data = node.get('data', node)
                platform = node_data.get('platform', '')
                node_data['icon'] = self._icon_manager.get_icon_url(platform)

        elif 'nodes' in data:
            # Direct Cytoscape format
            for node in data['nodes']:
                node_data = node.get('data', node)
                platform = node_data.get('platform', '')
                node_data['icon'] = self._icon_manager.get_icon_url(platform)

        else:
            # SC2 map format - add icons to node_details
            for device_name, device_data in data.items():
                if isinstance(device_data, dict):
                    details = device_data.get('node_details', {})
                    platform = details.get('platform', '')
                    details['icon'] = self._icon_manager.get_icon_url(platform)

        return data

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------

    def set_data_dir(self, path) -> None:
        """
        Discovery output folder for this map. Node detail reads the
        second-pass artifacts (config.txt, inventory.txt) from
        <path>/<device folder>/ on demand.
        """
        self._bridge.set_data_dir(path)

    def load_topology(self, data: Dict[str, Any]):
        """
        Load topology data into the viewer.

        Accepts multiple formats:
        - SC2 map format: {"device_name": {"node_details": {...}, "peers": {...}}, ...}
        - Cytoscape format: {"nodes": [...], "edges": [...]}
        - VelocityMaps format: {"cytoscape": {"nodes": [...], "edges": [...]}}

        Args:
            data: Topology dictionary
        """
        self._topology_data = data

        if self._bridge.is_ready:
            self._load_topology_js(data)

    def merge_topology(self, data: Dict[str, Any], node_status: Optional[Dict[str, str]] = None):
        """
        Merge a cumulative SC2 map into the current graph (live crawl).

        Unlike load_topology(), existing nodes are kept and only new nodes
        and edges are added, so the preview grows depth by depth.
        """
        import base64
        self._topology_data = data
        if not self._bridge.is_ready:
            return
        payload = {
            "map": self._enrich_topology_with_icons(data),
            "status": node_status or {},
        }
        b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        self._run_js(f"TopologyViewer.mergeTopologyB64('{b64}')")

    def set_default_layout(self, algorithm: str):
        """Layout used for loads and live merges until the user picks another."""
        self._run_js(f"TopologyViewer.defaultLayout = '{algorithm}'; void 0")

    def load_topology_file(self, path: str) -> bool:
        """
        Load topology from JSON file.

        Args:
            path: Path to topology JSON file

        Returns:
            True if loaded successfully
        """
        try:
            with open(path, 'r') as f:
                data = json.load(f)
            self.load_topology(data)
            return True
        except (IOError, json.JSONDecodeError) as e:
            print(f"[TopologyViewer] Error loading {path}: {e}")
            return False

    def clear(self):
        """Clear the topology."""
        self._topology_data = None
        if self._bridge.is_ready:
            self._run_js("TopologyViewer.cy.elements().remove(); void 0")

    def fit_view(self):
        """Fit view to show all elements."""
        self._run_js("TopologyViewer.fitView()")

    def update_node(self, node_id: str, data: Dict[str, Any]):
        """
        Update a node's data and refresh its display.

        Args:
            node_id: The node's ID
            data: Updated node data dict (label, ip, platform, discovered, notes, etc.)
        """
        import base64

        # Update icon if platform changed
        if 'platform' in data:
            data['icon'] = self._icon_manager.get_icon_url(data.get('platform', ''))

        json_str = json.dumps(data)
        b64_data = base64.b64encode(json_str.encode('utf-8')).decode('ascii')

        self._run_js(f"TopologyViewer.updateNode('{node_id}', '{b64_data}')")

    def apply_layout(self, algorithm: str = 'dagre'):
        """
        Apply layout algorithm.

        Args:
            algorithm: Layout algorithm name:
                - 'dagre': Hierarchical top→bottom (default, best for networks)
                - 'dagre-lr': Hierarchical left→right
                - 'cose': Force-directed, organic clustering
                - 'balloon': yEd-style radial tree, subtrees as balloons
                - 'fcose': Fast compound spring embedder
                - 'cola': Constraint-based force-directed
                - 'concentric': Degree-based rings (high-degree nodes in center)
                - 'grid': Even grid spacing
                - 'circle': Ring around perimeter
                - 'breadthfirst': Tree layout (needs clear root)
        """
        self._run_js(f"TopologyViewer.applyLayout('{algorithm}')")

    def set_theme(self, theme_colors: Dict[str, str]):
        """
        Apply theme colors to the viewer.

        Args:
            theme_colors: Dict mapping CSS variable names to colors, e.g.:
                {
                    '--bg-primary': '#1a1a2e',
                    '--bg-surface': '#16213e',
                    '--text-primary': '#eaeaea',
                    '--accent-primary': '#00d4ff',
                    '--edge-color': '#4a9eff'
                }
        """
        if self._bridge.is_ready:
            self._apply_theme(theme_colors)
        else:
            self._pending_theme = theme_colors

    def _apply_theme(self, theme_colors: Dict[str, str]):
        """Internal: send theme to JS."""
        json_str = json.dumps(theme_colors)
        escaped = json_str.replace('\\', '\\\\').replace("'", "\\'")
        self._run_js(f"TopologyViewer.setTheme('{escaped}')")

    def set_icon_base_path(self, path: str):
        """Set base path for platform icons."""
        self._run_js(f"TopologyViewer.setIconBasePath('{path}')")

    def get_selected_nodes(self, callback: Callable[[list], None]):
        """
        Get IDs of currently selected nodes.

        Args:
            callback: Function receiving list of node IDs
        """

        def handle_result(json_str):
            try:
                ids = json.loads(json_str) if json_str else []
                callback(ids)
            except json.JSONDecodeError:
                callback([])

        self._run_js("TopologyViewer.getSelectedNodes()", handle_result)

    def save_positions(self) -> Optional[Dict[str, Dict[str, float]]]:
        """
        Get current node positions for saving.

        Returns:
            Dict of {node_id: {x: float, y: float}} or None
        """
        result = [None]

        def callback(positions_json):
            if positions_json:
                try:
                    result[0] = json.loads(positions_json)
                except json.JSONDecodeError:
                    pass

        self._run_js("TopologyViewer.exportPositions()", callback)
        return result[0]

    def restore_positions(self, positions: Dict[str, Dict[str, float]]):
        """
        Restore saved node positions.

        Args:
            positions: Dict of {node_id: {x: float, y: float}}
        """
        if self._bridge.is_ready:
            self._restore_positions(positions)
        else:
            self._pending_positions = positions

    def _restore_positions(self, positions: Dict):
        """Internal: send positions to JS."""
        json_str = json.dumps(positions)
        escaped = json_str.replace('\\', '\\\\').replace("'", "\\'")
        self._run_js(f"TopologyViewer.restorePositions('{escaped}')")

    def exportexport_png_base64(self) -> Optional[str]:
        """
        Export current view as PNG.

        Returns:
            Base64-encoded PNG string or None
        """
        result = [None]

        def callback(base64_str):
            result[0] = base64_str

        self._run_js("TopologyViewer.exportPNG()", callback)
        return result[0]

    @property
    def is_ready(self) -> bool:
        """Check if viewer is initialized."""
        return self._bridge.is_ready

    @property
    def node_count(self) -> int:
        """Get number of nodes (returns 0 if data not loaded)."""
        if not self._topology_data:
            return 0

        if 'nodes' in self._topology_data:
            return len(self._topology_data['nodes'])
        elif 'cytoscape' in self._topology_data:
            return len(self._topology_data['cytoscape'].get('nodes', []))
        else:
            # SC2 map format
            return len(self._topology_data)

    @property
    def edge_count(self) -> int:
        """Get number of edges (returns 0 if data not loaded)."""
        if not self._topology_data:
            return 0

        if 'edges' in self._topology_data:
            return len(self._topology_data['edges'])
        elif 'cytoscape' in self._topology_data:
            return len(self._topology_data['cytoscape'].get('edges', []))
        else:
            # SC2 map format - count unique edges
            edges = set()
            for device, data in self._topology_data.items():
                for peer in data.get('peers', {}).keys():
                    edge_id = tuple(sorted([device, peer]))
                    edges.add(edge_id)
            return len(edges)


# =============================================================================
# Convenience: Themed presets for SC2
# =============================================================================

SC2_THEMES = {
    'dark': {
        '--bg-primary': '#16181d',
        '--bg-surface': '#1c1f26',
        '--text-primary': '#e6e8eb',
        '--text-secondary': '#aab1bc',
        '--accent-primary': '#3b82f6',
        '--accent-secondary': '#2563eb',
        '--border-color': '#2c313b',
        '--node-border': '#3b82f6',
        '--edge-color': '#7c8491'
    },
    'light': {
        '--bg-primary': '#f5f6f8',
        '--bg-surface': '#ffffff',
        '--text-primary': '#1f2328',
        '--text-secondary': '#4b5563',
        '--accent-primary': '#2563eb',
        '--accent-secondary': '#1d4ed8',
        '--border-color': '#dfe3e8',
        '--node-border': '#2563eb',
        '--edge-color': '#6b7280'
    }
}


# =============================================================================
# Demo / Test
# =============================================================================

if __name__ == '__main__':
    import sys
    from PyQt6.QtWidgets import QApplication, QMainWindow, QToolBar
    from PyQt6.QtGui import QAction

    # Sample topology data (SC2 format)
    SAMPLE_TOPOLOGY = {
        "core-switch": {
            "node_details": {
                "ip": "10.0.0.1",
                "platform": "Cisco Catalyst 9300"
            },
            "peers": {
                "dist-switch-1": {
                    "connections": [["Gi1/0/1", "Gi0/0"]]
                },
                "dist-switch-2": {
                    "connections": [["Gi1/0/2", "Gi0/0"]]
                }
            }
        },
        "dist-switch-1": {
            "node_details": {
                "ip": "10.0.1.1",
                "platform": "Arista DCS-7050"
            },
            "peers": {
                "core-switch": {
                    "connections": [["Gi0/0", "Gi1/0/1"]]
                },
                "access-1": {
                    "connections": [["Gi1/0/1", "Fa0/1"]]
                }
            }
        },
        "dist-switch-2": {
            "node_details": {
                "ip": "10.0.2.1",
                "platform": "Juniper EX4300"
            },
            "peers": {
                "core-switch": {
                    "connections": [["Gi0/0", "Gi1/0/2"]]
                },
                "access-2": {
                    "connections": [["Gi1/0/1", "Fa0/1"]]
                }
            }
        },
        "access-1": {
            "node_details": {
                "ip": "10.0.10.1",
                "platform": "Cisco WS-C2960"
            },
            "peers": {
                "dist-switch-1": {
                    "connections": [["Fa0/1", "Gi1/0/1"]]
                }
            }
        },
        "access-2": {
            "node_details": {
                "ip": "10.0.20.1",
                "platform": "Cisco WS-C2960"
            },
            "peers": {
                "dist-switch-2": {
                    "connections": [["Fa0/1", "Gi1/0/1"]]
                }
            }
        }
    }

    class DemoWindow(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("SC2 Topology Viewer Demo")
            self.setMinimumSize(800, 600)

            # Create viewer
            self.viewer = TopologyViewer(show_controls=True)
            self.setCentralWidget(self.viewer)

            # Toolbar
            toolbar = QToolBar("Main")
            self.addToolBar(toolbar)

            # Theme actions
            for theme_name in SC2_THEMES.keys():
                action = QAction(f"Theme: {theme_name.title()}", self)
                action.triggered.connect(
                    lambda checked, t=theme_name: self.viewer.set_theme(SC2_THEMES[t])
                )
                toolbar.addAction(action)

            toolbar.addSeparator()

            # Layout actions
            for layout in ['dagre', 'dagre-lr', 'breadthfirst', 'fcose', 'cose', 'cola', 'concentric', 'circle', 'grid']:
                action = QAction(f"Layout: {layout}", self)
                action.triggered.connect(
                    lambda checked, l=layout: self.viewer.apply_layout(l)
                )
                toolbar.addAction(action)

            # Load sample data when ready
            self.viewer.ready.connect(self.on_viewer_ready)

            # Connect signals
            self.viewer.node_selected.connect(
                lambda d: print(f"Node selected: {d.get('label', d.get('id'))}")
            )
            self.viewer.edge_selected.connect(
                lambda d: print(f"Edge selected: {d.get('source')} → {d.get('target')}")
            )

        def on_viewer_ready(self):
            print("[Demo] Viewer ready, loading sample topology...")
            self.viewer.set_theme(SC2_THEMES['dark'])
            self.viewer.load_topology(SAMPLE_TOPOLOGY)

    app = QApplication(sys.argv)
    window = DemoWindow()
    window.show()
    sys.exit(app.exec())