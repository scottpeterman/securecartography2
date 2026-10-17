"""
SecureCartography v2 - Discovery Controller

Integrates the discovery engine with the PyQt6 GUI.
Handles threading, event bridging, and UI state management.

Place this file at: sc2/scng/discovery/discovery_controller.py

Usage in main_window.py:
    from .discovery_controller import DiscoveryController

    # In MainWindow.__init__ (after _apply_theme):
    self.discovery_controller = DiscoveryController(self)

    # Replace _on_start_crawl with:
    def _on_start_crawl(self):
        if self.discovery_controller.is_running:
            self.discovery_controller.cancel()
            return
        # ... get config from panels ...
        self.discovery_controller.start_crawl(seeds=seeds, max_depth=depth, ...)

Required panel methods:
    progress_panel:
        - reset()           : Zero all counters
        - set_running()     : Show running state
        - set_idle()        : Show idle state
        - set_status(str)   : Update status text
        - set_depth(cur, max) : Update depth indicator
        - set_progress(int) : Update progress bar (0-100)
        - set_counts(discovered, failed, queue, total)

    log_panel:
        - clear()           : Clear log
        - info(str)         : Info message
        - success(str)      : Success message (green)
        - warning(str)      : Warning message (orange)
        - error(str)        : Error message (red)

    action_buttons:
        - set_running(bool) : Toggle start/stop state

    preview_panel (optional):
        - set_loading()     : Show loading state
        - update_topology(dict) : Update with topology data
        - set_ready()       : Show ready state
"""

import asyncio
import json
from pathlib import Path
from typing import Optional, Dict, Any, List
from datetime import datetime

from PyQt6.QtCore import QObject, pyqtSignal, QThread, Qt


# Debug flag
DEBUG = True


def debug_print(msg: str):
    """Print debug message if DEBUG is enabled."""
    if DEBUG:
        print(f"[DiscoveryController] {msg}")


class DiscoverySignalBridge(QObject):
    """
    Bridge between async discovery events and Qt signals.

    Converts DiscoveryEvent objects into Qt signals for
    thread-safe UI updates.

    IMPORTANT: Events come from a background thread. We use
    QMetaObject.invokeMethod with QueuedConnection to ensure
    all UI updates happen on the main thread.
    """

    # Signals for UI updates (emitted on main thread)
    stats_updated = pyqtSignal(dict)
    device_started = pyqtSignal(dict)
    device_complete = pyqtSignal(dict)
    device_failed = pyqtSignal(dict)
    device_excluded = pyqtSignal(dict)
    neighbor_queued = pyqtSignal(dict)
    neighbor_skipped = pyqtSignal(dict)
    depth_started = pyqtSignal(dict)
    depth_complete = pyqtSignal(dict)
    topology_updated = pyqtSignal(dict)
    crawl_started = pyqtSignal(dict)
    crawl_complete = pyqtSignal(dict)
    crawl_cancelled = pyqtSignal()
    log_message = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._last_stats_time = 0
        self._last_topology_time = 0
        self._throttle_ms = 250  # Minimum ms between updates

    def handle_event(self, event) -> None:
        """
        Handle discovery event from background thread.

        Called from discovery thread - we copy data and queue
        the signal emission to the main thread.

        THROTTLING: High-frequency events are throttled or skipped
        to prevent overwhelming the UI thread.
        """
        import time
        import copy

        event_type = event.event_type.value

        # SKIP very noisy events entirely - they're not useful for UI
        if event_type in ('neighbor_queued', 'device_started'):
            return  # These fire too often, provide little value

        # Throttle high-frequency events
        current_time = time.time() * 1000  # ms

        if event_type == 'stats_updated':
            if current_time - self._last_stats_time < self._throttle_ms:
                return  # Skip this update
            self._last_stats_time = current_time

        elif event_type == 'neighbor_skipped':
            # Dedup skips are internal bookkeeping, not "not dialed"
            if (event.data or {}).get('reason') == 'already claimed':
                return

        # Deep copy data to avoid cross-thread mutation issues
        data = copy.deepcopy(event.data) if event.data else {}

        # Map event types to signals
        signal_map = {
            'stats_updated': self.stats_updated,
            'device_started': self.device_started,
            'device_complete': self.device_complete,
            'device_failed': self.device_failed,
            'device_excluded': self.device_excluded,
            'neighbor_queued': self.neighbor_queued,
            'neighbor_skipped': self.neighbor_skipped,
            'depth_started': self.depth_started,
            'depth_complete': self.depth_complete,
            'topology_updated': self.topology_updated,
            'crawl_started': self.crawl_started,
            'crawl_complete': self.crawl_complete,
            'crawl_cancelled': self.crawl_cancelled,
            'log_message': self.log_message,
        }

        signal = signal_map.get(event_type)
        if signal:
            # Emit signal - Qt handles thread marshaling
            if event_type == 'crawl_cancelled':
                signal.emit()
            else:
                signal.emit(data)


class DiscoveryWorker(QThread):
    """
    Background thread for running async discovery.
    """

    finished = pyqtSignal(object)  # Emits DiscoveryResult
    error = pyqtSignal(str)

    def __init__(
        self,
        vault,
        seeds: List[str],
        max_depth: int,
        domains: List[str],
        exclude_patterns: List[str],
        output_dir: Path,
        concurrency: int,
        timeout: float,
        no_dns: bool,
        verbose: bool,
        event_handler,
        jump_config: Optional[Path] = None,
        routing_neighbors: bool = False,
        hosts_file: Optional[Path] = None,
        parent=None
    ):
        super().__init__(parent)
        self.vault = vault
        self.seeds = seeds
        self.max_depth = max_depth
        self.domains = domains
        self.exclude_patterns = exclude_patterns
        self.output_dir = output_dir
        self.concurrency = concurrency
        self.timeout = timeout
        self.no_dns = no_dns
        self.verbose = verbose
        self.event_handler = event_handler
        self.jump_config = jump_config
        self.routing_neighbors = routing_neighbors
        self.hosts_file = hosts_file

        self._cancel_event = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def run(self):
        """Run discovery in background thread."""
        # Import here to avoid circular imports
        try:
            from sc2.scng.discovery import DiscoveryEngine
            from sc2.scng.discovery.events import EventEmitter
        except ImportError:
            try:
                from scng.discovery import DiscoveryEngine
                from scng.discovery.events import EventEmitter
            except ImportError:
                self.error.emit("Could not import discovery engine")
                return

        # Create event loop for this thread
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop

        try:
            # Create event emitter and subscribe handler
            emitter = EventEmitter()
            emitter.subscribe(self.event_handler)

            # Create cancel event
            self._cancel_event = asyncio.Event()

            # Create engine
            engine = DiscoveryEngine(
                vault=self.vault,
                max_concurrent=self.concurrency,
                default_timeout=self.timeout,
                no_dns=self.no_dns,
                verbose=self.verbose,
                event_emitter=emitter,
                jump_config=self.jump_config,
                routing_neighbors=self.routing_neighbors,
                hosts_file=self.hosts_file,
            )
            if self.hosts_file:
                emitter.log(f"Hosts file: {self.hosts_file} ({len(engine._hosts_map)} names)")
            if engine.proxy_resolver is not None:
                # Route through the emitter - the worker has no log_panel or
                # _safe_call; those belong to the controller on the GUI thread.
                # The emitter is already wired to the controller's handler.
                emitter.log(
                    "Jump-host routing active - SSH collection only; "
                    "SNMP does not tunnel through a bastion"
                )

            # Run discovery
            result = loop.run_until_complete(
                engine.crawl(
                    seeds=self.seeds,
                    max_depth=self.max_depth,
                    domains=self.domains,
                    exclude_patterns=self.exclude_patterns,
                    output_dir=self.output_dir,
                    cancel_event=self._cancel_event,
                )
            )

            self.finished.emit(result)

        except Exception as e:
            self.error.emit(str(e))
        finally:
            self._loop = None
            loop.close()

    def cancel(self):
        """
        Request cancellation.

        asyncio.Event is not thread-safe: set() from the GUI thread flips the
        flag but never wakes the worker's loop, so a crawl waiting on device
        I/O would not see it. Schedule the set() on the worker's own loop.
        """
        loop, ev = self._loop, self._cancel_event
        if loop is not None and ev is not None:
            loop.call_soon_threadsafe(ev.set)


class EnrichWorker(QThread):
    """
    Background thread for the second-pass full collection
    (sc2.scng.audit.enrich) over a finished crawl's output folder.
    """

    event = pyqtSignal(dict)       # enricher progress events (see EnrichCallback)
    finished = pyqtSignal(object)  # EnrichSummary
    error = pyqtSignal(str)

    def __init__(
        self,
        vault,
        output_dir: Path,
        concurrency: int,
        snmp_timeout: float,
        verbose: bool,
        jump_config: Optional[Path] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.vault = vault
        self.output_dir = output_dir
        self.concurrency = concurrency
        self.snmp_timeout = snmp_timeout
        self.verbose = verbose
        self.jump_config = jump_config
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._cancel_event: Optional[asyncio.Event] = None

    def run(self):
        try:
            from sc2.scng.audit.enrich import DiscoveryEnricher
        except ImportError:
            try:
                from scng.audit.enrich import DiscoveryEnricher
            except ImportError:
                self.error.emit("Could not import enrich module")
                return

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            self._cancel_event = asyncio.Event()
            enricher = DiscoveryEnricher(
                self.vault,
                concurrency=self.concurrency,
                snmp_timeout=self.snmp_timeout,
                jump_config=self.jump_config,
                verbose=self.verbose,
                callback=self.event.emit,   # thread-safe: queued to the GUI thread
            )
            summary = loop.run_until_complete(
                enricher.run(self.output_dir, cancel_event=self._cancel_event)
            )
            self.finished.emit(summary)
        except Exception as e:
            self.error.emit(str(e))
        finally:
            self._loop = None
            loop.close()

    def cancel(self):
        """Stop the pass; in-flight devices are abandoned unwritten."""
        loop, ev = self._loop, self._cancel_event
        if loop is not None and ev is not None:
            loop.call_soon_threadsafe(ev.set)


class DiscoveryController(QObject):
    """
    Main controller for GUI-integrated discovery.

    Manages:
    - Signal bridge between engine and UI
    - Background worker thread
    - UI state updates
    - Start/stop/cancel operations
    """

    # Signals for external listeners
    discovery_started = pyqtSignal()
    discovery_finished = pyqtSignal(object)  # DiscoveryResult
    discovery_error = pyqtSignal(str)
    discovery_cancelled = pyqtSignal()
    enrichment_finished = pyqtSignal(str)  # output dir whose map.json was updated

    def __init__(self, main_window, parent=None):
        super().__init__(parent)

        self.main_window = main_window
        self.vault = main_window.vault

        # Get panel references (with safe fallbacks)
        self.progress_panel = getattr(main_window, 'progress_panel', None)
        self.log_panel = getattr(main_window, 'log_panel', None)
        self.preview_panel = getattr(main_window, 'preview_panel', None)
        self.action_buttons = getattr(main_window, 'action_buttons', None)

        # Signal bridge
        self.bridge = DiscoverySignalBridge(self)
        self._connect_bridge_signals()

        # Worker thread
        self._worker: Optional[DiscoveryWorker] = None
        self._is_running = False

        # Store output directory for topology loading
        self._output_dir: Optional[Path] = None

        # Second pass (full collection) state
        self._enrich_worker: Optional[EnrichWorker] = None
        self._full_collection = False
        self._crawl_cancelled = False
        self._crawl_params: Dict[str, Any] = {}

        debug_print("DiscoveryController initialized")
        debug_print(f"  progress_panel: {self.progress_panel is not None}")
        debug_print(f"  log_panel: {self.log_panel is not None}")
        debug_print(f"  preview_panel: {self.preview_panel is not None}")
        debug_print(f"  action_buttons: {self.action_buttons is not None}")

    def _safe_call(self, obj, method_name: str, *args, **kwargs):
        """Safely call a method if it exists."""
        if obj and hasattr(obj, method_name):
            method = getattr(obj, method_name)
            if callable(method):
                try:
                    return method(*args, **kwargs)
                except Exception as e:
                    print(f"[DiscoveryController] Error calling {method_name}: {e}")
        return None

    def _connect_bridge_signals(self):
        """
        Connect bridge signals to UI update methods.

        IMPORTANT: Use Qt.QueuedConnection explicitly because these
        signals are emitted from a background thread. This ensures
        slots run on the main thread's event loop.
        """
        Q = Qt.ConnectionType.QueuedConnection

        # Stats → Progress Panel
        self.bridge.stats_updated.connect(self._on_stats_updated, Q)

        # Device events → Log Panel
        self.bridge.device_started.connect(self._on_device_started, Q)
        self.bridge.device_complete.connect(self._on_device_complete, Q)
        self.bridge.device_failed.connect(self._on_device_failed, Q)
        self.bridge.device_excluded.connect(self._on_device_excluded, Q)
        self.bridge.neighbor_queued.connect(self._on_neighbor_queued, Q)

        # Depth events
        self.bridge.depth_started.connect(self._on_depth_started, Q)
        self.bridge.depth_complete.connect(self._on_depth_complete, Q)
        self.bridge.neighbor_skipped.connect(self._on_neighbor_skipped, Q)

        # Topology → Preview Panel
        self.bridge.topology_updated.connect(self._on_topology_updated, Q)

        # Lifecycle
        self.bridge.crawl_started.connect(self._on_crawl_started, Q)
        self.bridge.crawl_complete.connect(self._on_crawl_complete, Q)
        self.bridge.crawl_cancelled.connect(self._on_crawl_cancelled, Q)

        # Log messages
        self.bridge.log_message.connect(self._on_log_message, Q)

    @property
    def is_running(self) -> bool:
        """Check if discovery is currently running."""
        return self._is_running

    def start_crawl(
        self,
        seeds: List[str],
        max_depth: int = 5,
        domains: Optional[List[str]] = None,
        exclude_patterns: Optional[List[str]] = None,
        output_dir: Optional[Path] = None,
        concurrency: int = 20,
        timeout: float = 5.0,
        no_dns: bool = False,
        verbose: bool = False,
        jump_config: Optional[Path] = None,
        full_collection: bool = False,
        routing_neighbors: bool = False,
        hosts_file: Optional[Path] = None,
    ):
        """
        Start a discovery crawl in background thread.

        jump_config: optional path to a jump-host YAML. When omitted, the
        engine still picks up ~/.seccart2/jump_hosts.yaml if it exists.

        full_collection: after the crawl, run the second pass (SSH config +
        inventory, SNMP gap-fill) over every discovered device and refresh
        the map from it.
        """
        if self._is_running:
            self._safe_call(self.log_panel, 'warning', "Discovery already running")
            return

        # Update vault reference in case it changed
        self.vault = self.main_window.vault

        if not self.vault:
            self._safe_call(self.log_panel, 'error', "No vault available - please login first")
            return

        if not seeds:
            self._safe_call(self.log_panel, 'error', "No seed IPs provided")
            return

        # Default output directory
        if output_dir is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_dir = Path(f"./discovery_{timestamp}")
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        # Store output directory for topology loading later
        self._output_dir = output_dir
        debug_print(f"Output directory: {self._output_dir}")

        viewer = getattr(self.preview_panel, '_viewer', None)
        if viewer is not None and hasattr(viewer, 'set_data_dir'):
            viewer.set_data_dir(output_dir)

        self._full_collection = bool(full_collection)
        self._crawl_cancelled = False
        self._crawl_params = {
            "concurrency": concurrency,
            "timeout": timeout,
            "verbose": verbose,
            "jump_config": jump_config,
        }

        # Create and start worker
        self._worker = DiscoveryWorker(
            vault=self.vault,
            seeds=seeds,
            max_depth=max_depth,
            domains=domains or [],
            exclude_patterns=exclude_patterns or [],
            output_dir=output_dir,
            concurrency=concurrency,
            timeout=timeout,
            no_dns=no_dns,
            verbose=verbose,
            event_handler=self.bridge.handle_event,
            jump_config=jump_config,
            routing_neighbors=routing_neighbors,
            hosts_file=hosts_file,
            parent=self,
        )

        self._worker.finished.connect(self._on_worker_finished)
        self._worker.error.connect(self._on_worker_error)

        self._is_running = True
        self._worker.start()

        self.discovery_started.emit()

    def cancel(self):
        """Cancel running discovery (or the full-collection pass after it)."""
        if self._enrich_worker is not None and self._enrich_worker.isRunning():
            self._enrich_worker.cancel()
            self._safe_call(self.log_panel, 'warning', "Cancelling full collection...")
            return
        if self._worker and self._is_running:
            self._worker.cancel()
            self._safe_call(self.log_panel, 'warning', "Cancellation requested...")

    # =========================================================================
    # UI Update Handlers
    # =========================================================================

    def _on_stats_updated(self, data: Dict[str, Any]):
        """Update progress panel with stats."""
        if not self.progress_panel:
            return

        # Engine totals are authoritative (covers dedup'd targets that emit
        # neither complete nor failed). Per-depth rows come from depth events.
        self._safe_call(
            self.progress_panel, 'set_counts',
            discovered=data.get('discovered', 0),
            failed=data.get('failed', 0),
        )

    def _on_device_started(self, data: Dict[str, Any]):
        """Handle device discovery starting."""
        # Could update status, but stats_updated already handles this
        pass

    def _on_device_complete(self, data: Dict[str, Any]):
        """Log successful device discovery."""
        hostname = data.get('hostname', 'unknown')
        method = data.get('method', 'unknown')
        neighbors = data.get('neighbor_count') or 0
        duration = data.get('duration_ms') or 0

        self._safe_call(
            self.log_panel, 'success',
            f"{hostname} via {method} ({neighbors} neighbors, {duration:.0f}ms)"
        )
        self._safe_call(self.progress_panel, 'device_result', int(data.get('depth') or 0), True)

    def _on_device_failed(self, data: Dict[str, Any]):
        """Log failed device discovery."""
        target = data.get('target', 'unknown')
        error = data.get('error', 'Unknown error')

        # Truncate long errors
        if len(error) > 80:
            error = error[:77] + "..."

        self._safe_call(self.log_panel, 'error', f"{target} - {error}")
        self._safe_call(self.progress_panel, 'device_result', int(data.get('depth') or 0), False)

    def _on_device_excluded(self, data: Dict[str, Any]):
        """Log excluded device."""
        hostname = data.get('hostname', 'unknown')
        pattern = data.get('pattern', '')

        self._safe_call(self.log_panel, 'warning', f"{hostname} excluded (matches: {pattern})")

    def _on_neighbor_queued(self, data: Dict[str, Any]):
        """Log queued neighbor (verbose only)."""
        # Skip neighbor queue logging to reduce noise
        # Uncomment if you want verbose queue logging:
        # target = data.get('target', 'unknown')
        # self._safe_call(self.log_panel, 'info', f"  → Queued: {target}")
        pass

    def _on_depth_started(self, data: Dict[str, Any]):
        """Handle new depth level starting."""
        depth = data.get('depth', 0)
        max_depth = data.get('max_depth', 0)
        device_count = data.get('device_count', 0)

        self._safe_call(self.log_panel, 'info', "")  # Blank line
        self._safe_call(
            self.log_panel, 'info',
            f"═══ Depth {depth}/{max_depth}: {device_count} devices ═══"
        )
        self._safe_call(self.progress_panel, 'depth_started', depth, device_count, max_depth)

    def _on_depth_complete(self, data: Dict[str, Any]):
        """Reconcile the depth row with the engine's tallies."""
        self._safe_call(self.progress_panel, 'depth_complete', data)
        depth = data.get('depth', 0)
        nd = data.get('not_dialed') or 0
        ex = data.get('excluded') or 0
        extra = []
        if ex:
            extra.append(f"{ex} excluded")
        if nd:
            extra.append(f"{nd} not dialed")
        self._safe_call(
            self.log_panel, 'info',
            f"Depth {depth} done: {data.get('discovered', 0)} reached, "
            f"{data.get('failed', 0)} failed"
            + (f", {', '.join(extra)}" if extra else "")
        )

    def _on_neighbor_skipped(self, data: Dict[str, Any]):
        """A neighbor that will never be dialed (reason recorded)."""
        self._safe_call(self.progress_panel, 'add_not_dialed')
        self._safe_call(
            self.log_panel, 'add_not_dialed',
            data.get('target', ''), data.get('reason', ''), data.get('from_device', ''),
        )

    def _on_topology_updated(self, data: Dict[str, Any]):
        """
        Live preview: merge the cumulative map after each depth.

        One update per depth (not per device), and the viewer merges in place
        rather than reloading, which is what previously froze the UI.
        """
        topology = data.get('topology') or {}
        if not topology:
            return
        self._live_topology = True
        self._safe_call(
            self.preview_panel, 'merge_topology', topology, data.get('node_status') or {}
        )

    def _on_crawl_started(self, data: Dict[str, Any]):
        """Handle crawl start."""
        seeds = data.get('seeds', [])
        max_depth = data.get('max_depth', 0)
        domains = data.get('domains', [])
        exclude_patterns = data.get('exclude_patterns', [])
        no_dns = data.get('no_dns', False)
        concurrency = data.get('concurrency', 20)
        timeout = data.get('timeout', 5)

        # Clear and setup UI
        self._live_topology = False
        self._safe_call(self.log_panel, 'clear')
        self._safe_call(self.progress_panel, 'start', max_depth, ", ".join(seeds))
        self._safe_call(self.preview_panel, 'clear')
        self._safe_call(self.action_buttons, 'set_running', True)

        # Just update status label, don't call set_loading() which touches webview
        # self._safe_call(self.preview_panel, 'set_loading')  # DISABLED

        # Build equivalent CLI command for debugging
        cli_parts = ["python -m sc2.scng.discovery crawl"]
        cli_parts.append(" ".join(seeds))
        cli_parts.append(f"-d {max_depth}")
        if domains:
            for d in domains:
                cli_parts.append(f"--domain {d}")
        if exclude_patterns:
            for p in exclude_patterns:
                cli_parts.append(f"--exclude '{p}'")
        if no_dns:
            cli_parts.append("--no-dns")
        cli_parts.append(f"-c {concurrency}")
        cli_parts.append(f"-t {timeout}")

        cli_command = " ".join(cli_parts)

        # Log start info
        self._safe_call(self.log_panel, 'info', f"Starting discovery from {len(seeds)} seed(s)")
        self._safe_call(self.log_panel, 'info', f"Max depth: {max_depth}")
        if domains:
            self._safe_call(self.log_panel, 'info', f"Domains: {', '.join(domains)}")
        if no_dns:
            self._safe_call(self.log_panel, 'info', "No-DNS mode enabled")
        self._safe_call(self.log_panel, 'debug', f"CLI: {cli_command}")

    def _on_crawl_complete(self, data: Dict[str, Any]):
        """Handle crawl completion."""
        discovered = data.get('discovered') or 0
        failed = data.get('failed') or 0
        duration = data.get('duration_seconds') or 0

        self._safe_call(self.log_panel, 'info', "")
        self._safe_call(self.log_panel, 'info', "═══════════════════════════════════════")
        self._safe_call(self.log_panel, 'success', "Discovery complete!")
        self._safe_call(self.log_panel, 'info', f"  Discovered: {discovered}")
        self._safe_call(self.log_panel, 'info', f"  Failed: {failed}")
        self._safe_call(self.log_panel, 'info', f"  Duration: {duration:.1f}s")

        # Why things were not crawled - the question after every crawl
        not_dialed = data.get('not_dialed') or {}
        if not_dialed:
            total_nd = sum(not_dialed.values())
            self._safe_call(self.log_panel, 'info', f"  Not dialed: {total_nd}")
            for reason, count in sorted(not_dialed.items(), key=lambda kv: -kv[1]):
                self._safe_call(self.log_panel, 'detail', f"    {count} x {reason}")
        excluded = data.get('excluded_by_pattern') or {}
        if excluded:
            self._safe_call(self.log_panel, 'info', f"  Excluded: {sum(excluded.values())}")
            for pattern, count in sorted(excluded.items(), key=lambda kv: -kv[1]):
                self._safe_call(self.log_panel, 'detail', f"    {count} x matches '{pattern}'")

        self._safe_call(self.progress_panel, 'set_complete', duration, discovered, failed)

        # The live preview already holds the final map; only fall back to
        # map.json if no live update arrived (e.g. no output dir).
        if not getattr(self, '_live_topology', False):
            self._load_topology_to_preview()

    def _load_topology_to_preview(self):
        """Load the saved topology file into the preview panel."""
        debug_print(f"_load_topology_to_preview called")
        debug_print(f"  preview_panel: {self.preview_panel is not None}")
        debug_print(f"  output_dir: {self._output_dir}")

        if not self.preview_panel:
            debug_print("  ERROR: No preview_panel available!")
            return

        if not self._output_dir:
            debug_print("  ERROR: No output_dir set!")
            self._safe_call(self.log_panel, 'warning', "No output directory - cannot load topology")
            return

        map_file = self._output_dir / "map.json"
        debug_print(f"  Looking for map file: {map_file}")
        debug_print(f"  File exists: {map_file.exists()}")

        if map_file.exists():
            try:
                with open(map_file, 'r') as f:
                    topology = json.load(f)

                debug_print(f"  Loaded topology with {len(topology)} devices")

                # Log first few devices for debugging
                for i, (name, data) in enumerate(list(topology.items())[:3]):
                    details = data.get('node_details', {})
                    peers = list(data.get('peers', {}).keys())
                    debug_print(f"    Device {i+1}: {name} ({details.get('platform', '?')}) -> {peers[:3]}")

                self._safe_call(self.log_panel, 'info', f"  Loading topology: {len(topology)} devices")

                # Device detail reads config/inventory from the device folders
                viewer = getattr(self.preview_panel, '_viewer', None)
                if viewer is not None and hasattr(viewer, 'set_data_dir'):
                    viewer.set_data_dir(self._output_dir)

                # Call update_topology on preview panel
                debug_print("  Calling preview_panel.update_topology()...")
                result = self._safe_call(self.preview_panel, 'update_topology', topology)
                debug_print(f"  update_topology returned: {result}")

            except json.JSONDecodeError as e:
                debug_print(f"  ERROR: JSON decode error: {e}")
                self._safe_call(self.log_panel, 'error', f"  Failed to parse topology: {e}")
            except Exception as e:
                debug_print(f"  ERROR: Exception: {e}")
                self._safe_call(self.log_panel, 'error', f"  Failed to load topology: {e}")
        else:
            debug_print(f"  WARNING: map.json not found!")
            self._safe_call(self.log_panel, 'warning', f"  No map.json found at {map_file}")

    def _on_crawl_cancelled(self):
        """Handle crawl cancellation."""
        self._crawl_cancelled = True
        self._safe_call(self.log_panel, 'warning', "Discovery cancelled")
        self._safe_call(self.progress_panel, 'set_cancelled')
        self._cleanup_after_discovery()
        self.discovery_cancelled.emit()

    def _on_log_message(self, data: Dict[str, Any]):
        """Handle generic log message."""
        message = data.get('message', '')
        level = data.get('level', 'info')

        method_map = {
            'error': 'error',
            'warning': 'warning',
            'success': 'success',
            'debug': 'debug',
            'info': 'info',
        }
        method = method_map.get(level, 'info')
        self._safe_call(self.log_panel, method, message)

    def _on_worker_finished(self, result):
        """Handle worker thread completion."""
        debug_print("Worker finished")
        self.discovery_finished.emit(result)
        if (self._full_collection and not self._crawl_cancelled
                and self._output_dir is not None
                and (self._output_dir / "map.json").exists()):
            self._start_enrichment()
            return
        self._cleanup_after_discovery()

    # =========================================================================
    # Second pass - full collection
    # =========================================================================

    def _start_enrichment(self):
        """Run the full-collection pass over the crawl's output folder."""
        params = self._crawl_params
        self._enrich_worker = EnrichWorker(
            vault=self.vault,
            output_dir=self._output_dir,
            # SSH sessions hold far longer than SNMP walks; cap the fan-out
            # so a large crawl concurrency does not open that many sessions.
            concurrency=max(1, min(int(params.get("concurrency") or 10), 10)),
            snmp_timeout=float(params.get("timeout") or 5),
            verbose=bool(params.get("verbose")),
            jump_config=params.get("jump_config"),
            parent=self,
        )
        Q = Qt.ConnectionType.QueuedConnection
        self._enrich_worker.event.connect(self._on_enrich_event, Q)
        self._enrich_worker.finished.connect(self._on_enrich_finished, Q)
        self._enrich_worker.error.connect(self._on_enrich_error, Q)

        self._safe_call(self.log_panel, 'info', "")
        self._safe_call(self.log_panel, 'info', "═══════════════════════════════════════")
        self._safe_call(self.log_panel, 'info', "Full collection: config, inventory, SNMP gap-fill")
        self._safe_call(self.action_buttons, 'set_running', True)
        self._enrich_worker.start()

    def _on_enrich_event(self, ev: Dict[str, Any]):
        t = ev.get("type")
        if t == "started":
            self._safe_call(self.log_panel, 'info', f"  {ev.get('total', 0)} devices to collect")
        elif t == "log":
            level = ev.get("level", "info")
            self._safe_call(self.log_panel, level if level in ("warning", "error") else 'info',
                            f"  {ev.get('message', '')}")
        elif t == "device":
            ssh, snmp = ev.get("ssh") or {}, ev.get("snmp") or {}
            parts = []
            if ssh.get("status") == "ok":
                got = [n for n, f in (("config", ssh.get("config_file")),
                                      ("inventory", ssh.get("inventory_file"))) if f]
                parts.append("ssh " + "+".join(got))
            elif ssh.get("status") not in (None, "disabled"):
                parts.append(f"ssh {ssh.get('status')}")
            if snmp.get("status") == "ok":
                parts.append("snmp " + "+".join(snmp.get("collected") or []))
            elif snmp.get("status") == "skipped-jump":
                parts.append("snmp skipped (jump)")
            elif snmp.get("status") not in (None, "not-needed", "disabled"):
                parts.append(f"snmp {snmp.get('status')}")
            ok = ssh.get("status") == "ok" or snmp.get("status") == "ok"
            line = f"  [{ev.get('index')}/{ev.get('total')}] {ev.get('name')}: " + ", ".join(parts)
            self._safe_call(self.log_panel, 'success' if ok else 'warning', line)
            errs = (ssh.get("errors") or []) + (snmp.get("errors") or [])
            for err in errs[:2]:
                self._safe_call(self.log_panel, 'detail', f"      {err}")
            self._safe_call(self.progress_panel, 'set_current_target',
                            f"Full collection  ·  {ev.get('index')}/{ev.get('total')}  ·  {ev.get('name')}")

    def _on_enrich_finished(self, summary):
        s = summary.to_dict() if hasattr(summary, "to_dict") else dict(summary or {})
        level = 'warning' if s.get("cancelled") else 'success'
        self._safe_call(self.log_panel, level,
                        "Full collection cancelled" if s.get("cancelled") else "Full collection complete")
        self._safe_call(self.log_panel, 'info',
                        f"  SSH: {s.get('ssh_ok', 0)} collected, {s.get('ssh_failed', 0)} failed")
        self._safe_call(self.log_panel, 'info',
                        f"  SNMP: {s.get('snmp_ok', 0)} filled, {s.get('snmp_failed', 0)} failed, "
                        f"{s.get('snmp_skipped', 0)} complete/skipped")
        self._safe_call(self.log_panel, 'info',
                        f"  Map nodes updated: {s.get('map_nodes_updated', 0)}  "
                        f"({s.get('duration_seconds', 0):.1f}s)")
        for err in s.get("errors") or []:
            self._safe_call(self.log_panel, 'warning', f"  {err}")
        self._safe_call(self.progress_panel, 'set_current_target',
                        f"Full collection  ·  ssh {s.get('ssh_ok', 0)}/{s.get('devices_total', 0)}"
                        f"  ·  snmp filled {s.get('snmp_ok', 0)}")

        # The preview holds the crawl's in-memory map; reload it from the
        # updated map.json so node detail shows the collected data.
        self._load_topology_to_preview()
        self._enrich_worker = None
        self._cleanup_after_discovery()
        if self._output_dir is not None:
            self.enrichment_finished.emit(str(self._output_dir))

    def _on_enrich_error(self, msg: str):
        self._safe_call(self.log_panel, 'error', f"Full collection error: {msg}")
        self._enrich_worker = None
        self._cleanup_after_discovery()

    def _on_worker_error(self, error_msg: str):
        """Handle worker thread error."""
        debug_print(f"Worker error: {error_msg}")
        self._safe_call(self.log_panel, 'error', f"Discovery error: {error_msg}")
        self._cleanup_after_discovery()
        self.discovery_error.emit(error_msg)

    def _cleanup_after_discovery(self):
        """Reset UI state after discovery ends."""
        debug_print("Cleanup after discovery")
        self._is_running = False
        self._safe_call(self.action_buttons, 'set_running', False)
        self._safe_call(self.progress_panel, 'set_idle')
        self._safe_call(self.preview_panel, 'set_ready')
        self._worker = None