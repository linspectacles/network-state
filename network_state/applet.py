#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Network State
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

APPLET_ID = "linspectacles-network-state"
APPLET_NAME = "Network State"
APPLET_VERSION = "0.1.2"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"
APPLET_PUBLISHER = "brunonlinespace"
APPLET_ORGANIZATION_ID = "linspectacles"
APPLET_ORGANIZATION_URL = "https://github.com/linspectacles/"
APPLET_REPOSITORY = "https://github.com/linspectacles/network-state"

import ipaddress
import json
from pathlib import Path
from threading import Event
from itertools import count

from PyQt6.QtCore import QCoreApplication, QObject, QSettings, QThread, Qt, QUrl, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QColor, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QPushButton, QTableWidgetItem, QTabWidget,
    QTextEdit, QVBoxLayout, QWidget,
)

from ._support import BaseInspectorTab, export_records_dialog, metadata_font_qss
from .collector import Snapshot, acquire, address_sort_key


# Each job retains BOTH its QThread and worker independently of the widget.
# A destroyed Hub tab must not implicitly delete either while collection runs.
_ACTIVE_ACQUISITIONS = {}  # QThread -> (worker, Event, owner token)
_OWNER_TOKENS = count(1)
_SHUTDOWN_HOOKED = False


class _AcquisitionWorker(QObject):
    completed = pyqtSignal(str, object)

    def __init__(self, view, cancel_event):
        super().__init__()
        self.view = view
        self.cancel_event = cancel_event

    @pyqtSlot()
    def collect(self):
        try:
            result = acquire(self.view, cancel_event=self.cancel_event)
        except Exception as exc:
            # Unexpected collector failures are not silently interpreted as Empty.
            from datetime import datetime, timezone
            instant = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
            result = Snapshot(view=self.view, state="Error", timestamp=instant,
                              started_at=instant, errors=[f"Unexpected collection error: {exc}"])
        # Emit even on cancellation so QThread.quit always executes. The GUI
        # deliberately ignores Cancelled instead of publishing it as a scan.
        self.completed.emit(self.view, result)


def _release_acquisition(thread):
    _ACTIVE_ACQUISITIONS.pop(thread, None)


def _cancel_owner(owner_token):
    for _thread, (_worker, cancel_event, token) in tuple(_ACTIVE_ACQUISITIONS.items()):
        if token == owner_token:
            cancel_event.set()


def _wait_for_acquisitions():
    """Request bounded cancellation; never synchronously wait for all query timeouts."""
    jobs = tuple(_ACTIVE_ACQUISITIONS.items())
    for _thread, (_worker, cancel_event, _token) in jobs:
        cancel_event.set()
    # Cancellable iproute2 children are checked at 100 ms intervals and killed
    # on cancellation. QThread.quit is connected directly to the result signal,
    # independent of the GUI event loop during QApplication shutdown.
    for thread, _job in jobs:
        if thread.isRunning() and not thread.wait(3000):
            # Keep ownership in the global registry rather than deleting a
            # running QThread. OS-stalled process startup may still exceed this
            # safeguard; this exceptional case cannot be certified by static QA.
            continue
        _release_acquisition(thread)


def _ensure_shutdown_hook():
    global _SHUTDOWN_HOOKED
    app = QCoreApplication.instance()
    if app is not None and not _SHUTDOWN_HOOKED:
        app.aboutToQuit.connect(_wait_for_acquisitions)
        _SHUTDOWN_HOOKED = True


_ADDRESS_BOOLEAN_METADATA_KEYS = (
    "secondary", "temporary", "nodad", "optimistic", "dadfailed", "home",
    "deprecated", "tentative", "permanent", "dynamic", "mngtmpaddr",
    "noprefixroute", "autojoin", "stable-privacy",
)

_VIEW_ORDER = ("interfaces", "addresses", "routes", "rules", "neighbours", "topology")
_VIEW_SPECS = {
    "interfaces": {
        "label": "Interfaces", "counter": "Total Interfaces", "filter_label": "Kind:",
        "filter_all": "All Kinds", "filter_field": "kind",
        "columns": [("interface", "Interface", 155, "left"), ("index", "Index", 65, "right"),
                    ("kind", "Kind", 115, "left"), ("admin_state", "Admin State", 110, "left"),
                    ("oper_state", "Operational State", 125, "left"), ("mtu", "MTU", 85, "right"),
                    ("master", "Master", 135, "left")],
        "numeric": {"index", "mtu"},
    },
    "addresses": {
        "label": "IP Addresses", "counter": "Total IP Addresses", "filter_label": "Family:",
        "filter_all": "All Families", "filter_field": "family",
        "columns": [("address", "Address", 205, "left"), ("family", "Family", 85, "left"),
                    ("prefix", "Prefix", 70, "right"), ("interface", "Interface", 125, "left"),
                    ("scope", "Scope", 90, "left"), ("flags", "Flags", 165, "left")],
        "numeric": {"prefix"},
    },
    "routes": {
        "label": "Routes", "counter": "Total Routes", "filter_label": "Table:",
        "filter_all": "All Tables", "filter_field": "table",
        "columns": [("destination", "Destination", 185, "left"), ("family", "Family", 70, "left"),
                    ("table", "Table", 115, "left"), ("gateway", "Gateway", 170, "left"),
                    ("interface", "Interface", 115, "left"), ("metric", "Metric", 80, "right"),
                    ("protocol", "Protocol", 85, "left"), ("type", "Type", 95, "left")],
        "numeric": {"metric"},
    },
    "rules": {
        "label": "Routing Rules", "counter": "Total Routing Rules", "filter_label": "Family:",
        "filter_all": "All Families", "filter_field": "family",
        "columns": [("priority", "Priority", 85, "right"), ("family", "Family", 75, "left"),
                    ("source", "Source", 165, "left"), ("destination", "Destination", 165, "left"),
                    ("action", "Action", 110, "left"), ("table", "Table", 105, "left")],
        "numeric": {"priority"},
    },
    "neighbours": {
        "label": "Neighbours", "counter": "Total Neighbours", "filter_label": "State:",
        "filter_all": "All States", "filter_field": "state",
        "columns": [("address", "Address", 195, "left"), ("family", "Family", 75, "left"),
                    ("interface", "Interface", 120, "left"), ("link_address", "Link Address", 165, "left"),
                    ("state", "State", 125, "left"), ("flags", "Flags", 125, "left")],
        "numeric": set(),
    },
    "topology": {
        "label": "Link Topology", "counter": "Total Links", "filter_label": "Kind:",
        "filter_all": "All Kinds", "filter_field": "kind",
        "columns": [("interface", "Interface", 140, "left"), ("kind", "Kind", 110, "left"),
                    ("master", "Master", 125, "left"), ("parent", "Parent", 125, "left"),
                    ("relationship", "Relationship", 205, "left"), ("details", "Details", 180, "left")],
        "numeric": set(),
    },
}


def _populate_sources_canvas(canvas, content):
    """Apply the Journal-family Sources treatment without altering source text."""
    source_heading = QTextCharFormat()
    source_heading.setForeground(QColor("#9cdcfe"))
    source_heading.setFontWeight(600)
    source_body = QTextCharFormat()
    source_body.setForeground(QColor("#dcdcdc"))
    source_body.setFontWeight(400)

    canvas.clear()
    cursor = canvas.textCursor()
    cursor.movePosition(QTextCursor.MoveOperation.End)
    for line in content.splitlines(keepends=True):
        # Keep the existing descriptions and their indentation byte-for-byte.
        # Non-indented section/source headings use the family blue treatment.
        fmt = source_heading if line.strip() and not line[:1].isspace() else source_body
        cursor.insertText(line, fmt)
    cursor.movePosition(QTextCursor.MoveOperation.Start)
    canvas.setTextCursor(cursor)
    canvas.verticalScrollBar().setValue(0)


class NetworkStateOptionsDialog(QDialog):
    """Established LinSpectacles Options treatment for Network State."""

    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle("Options — Network State")
        self.resize(980, 720)

        root = QVBoxLayout(self)
        tabs = QTabWidget()
        root.addWidget(tabs, 1)

        # Appearance
        appearance_page = QWidget()
        appearance_layout = QVBoxLayout(appearance_page)
        appearance_layout.setContentsMargins(12, 12, 12, 12)
        appearance_layout.setSpacing(10)

        heading = QLabel("Record details")
        heading_font = heading.font()
        heading_font.setBold(True)
        heading.setFont(heading_font)
        appearance_layout.addWidget(heading)

        note = QLabel(
            "Choose how the network-state inventory and Metadata Details are arranged."
        )
        note.setWordWrap(True)
        appearance_layout.addWidget(note)

        layout_row = QHBoxLayout()
        layout_row.addWidget(QLabel("Record details layout:"))
        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["Horizontal", "Vertical"])
        self.layout_combo.setCurrentText(owner.details_orientation.title())
        self.layout_combo.currentTextChanged.connect(self._layout_changed)
        layout_row.addWidget(self.layout_combo)
        layout_row.addStretch(1)
        appearance_layout.addLayout(layout_row)

        self.show_metadata_panel = QCheckBox("Show Metadata Details panel (F3)")
        self.show_metadata_panel.setChecked(owner.metadata_panel_visible)
        self.show_metadata_panel.toggled.connect(self._metadata_panel_changed)
        appearance_layout.addWidget(self.show_metadata_panel)

        shortcut_note = QLabel(
            "Shortcuts: F3 hides/restores Metadata Details; "
            "Ctrl+L toggles Horizontal/Vertical layout; "
            "Shift+F5 refreshes the active network-state inventory; "
            "Ctrl+/ opens Options."
        )
        shortcut_note.setWordWrap(True)
        appearance_layout.addWidget(shortcut_note)
        appearance_layout.addStretch(1)
        tabs.addTab(appearance_page, "Appearance")

        # Sources
        sources_page = QWidget()
        sources_layout = QVBoxLayout(sources_page)
        sources_layout.setContentsMargins(12, 12, 12, 12)
        sources_layout.setSpacing(10)

        sources_heading = QLabel("Data Sources")
        sources_heading_font = sources_heading.font()
        sources_heading_font.setBold(True)
        sources_heading_font.setPointSize(max(sources_heading_font.pointSize(), 11))
        sources_heading.setFont(sources_heading_font)
        sources_layout.addWidget(sources_heading)

        sources_note = QLabel(
            "Linux interfaces used by this read-only network-state inspector."
        )
        sources_note.setWordWrap(True)
        sources_layout.addWidget(sources_note)

        sources_text = QTextEdit()
        sources_text.setReadOnly(True)
        sources_text.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        chosen_font = getattr(owner, "_metadata_font", None)
        font_rule = metadata_font_qss(chosen_font) if chosen_font is not None else ""
        if chosen_font is not None:
            sources_text.setFont(chosen_font)
            sources_text.document().setDefaultFont(chosen_font)
            sources_text.setCurrentFont(chosen_font)
        sources_text.setStyleSheet(
            "QTextEdit { background: #151719; color: #dcdcdc; border: 1px solid #333333; "
            f"{font_rule} "
            "}"
        )
        _populate_sources_canvas(sources_text, owner.sources_text())
        sources_layout.addWidget(sources_text, 1)
        tabs.addTab(sources_page, "Sources")

        # Export
        export_page = QWidget()
        export_layout = QVBoxLayout(export_page)
        export_layout.setContentsMargins(12, 12, 12, 12)
        export_layout.setSpacing(10)

        export_heading = QLabel("Export")
        export_heading_font = export_heading.font()
        export_heading_font.setBold(True)
        export_heading.setFont(export_heading_font)
        export_layout.addWidget(export_heading)

        export_note = QLabel(
            "Choose which Network State views to include in one export. "
            "Export uses data already collected in this session; an unopened view is not scanned in the background."
        )
        export_note.setWordWrap(True)
        export_layout.addWidget(export_note)

        self.export_view_checks = {}
        for key, label in owner.export_view_specs():
            collected = key in owner._loaded_views
            if collected:
                display_label = label
            elif key == owner._inflight_view:
                display_label = f"{label} (acquiring)"
            elif key == owner._pending_view:
                display_label = f"{label} (queued)"
            else:
                display_label = f"{label} (not collected)"
            checkbox = QCheckBox(display_label)
            checkbox.setChecked(collected)
            checkbox.setEnabled(collected)
            self.export_view_checks[key] = checkbox
            export_layout.addWidget(checkbox)

        self.export_metadata = QCheckBox("Metadata Details")
        self.export_metadata.setChecked(False)
        export_layout.addWidget(self.export_metadata)
        export_layout.addStretch(1)

        export_row = QHBoxLayout()
        export_row.addStretch(1)
        export_button = QPushButton("Export Selected Views...")
        export_button.clicked.connect(self._export_selected)
        export_row.addWidget(export_button)
        export_layout.addLayout(export_row)
        tabs.addTab(export_page, "Export")

        # About
        about_page = QWidget()
        about_layout = QVBoxLayout(about_page)
        about_layout.setContentsMargins(24, 20, 24, 18)
        about_layout.setSpacing(8)

        icon_label = QLabel()
        icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_label.setFixedSize(112, 112)
        icon_path = Path(__file__).resolve().parent / "icon.png"
        if icon_path.is_file():
            pixmap = QPixmap(str(icon_path))
            if not pixmap.isNull():
                icon_label.setPixmap(
                    pixmap.scaled(
                        112,
                        112,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                )
        about_layout.addWidget(icon_label, alignment=Qt.AlignmentFlag.AlignHCenter)

        name = QLabel("<h2 style='margin:0'>Network State</h2>")
        name.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(name)

        version = QLabel(f"Version {APPLET_VERSION}")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(version)

        slogan = QLabel("<b>Expose. Explore. Explain.</b>")
        slogan.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(slogan)

        description = QLabel(
            "A read-only LinSpectacles applet for interfaces, IP addresses, routes, routing rules, "
            "neighbour tables and logical link topology in the current network namespace."
        )
        description.setWordWrap(True)
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(description)

        details = QLabel(
            "<b>Build:</b> Standalone LinSpectacles applet<br>"
            "<b>Organisation ID:</b> "
            f"<a href='{APPLET_ORGANIZATION_URL}'>{APPLET_ORGANIZATION_ID}</a><br>"
            f"<b>Applet ID:</b> {APPLET_ID}"
        )
        details.setWordWrap(True)
        details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
            | Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details.setOpenExternalLinks(True)
        details.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(details)

        copyright_label = QLabel(
            "Copyright © 2026 "
            "<a href='https://github.com/brunonlinespace'>brunonlinespace</a>"
        )
        copyright_label.setOpenExternalLinks(True)
        copyright_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(copyright_label)

        license_label = QLabel("Licensed under GNU GPLv3 or later.")
        license_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(license_label)

        root_dir = Path(__file__).resolve().parent.parent
        readme_url = QUrl.fromLocalFile(str(root_dir / "README.md")).toString()
        license_url = QUrl.fromLocalFile(str(root_dir / "LICENSE")).toString()
        links = QLabel(
            f"<a href='{readme_url}'>README</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{license_url}'>License</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{APPLET_REPOSITORY}'>Repository</a>"
        )
        links.setOpenExternalLinks(True)
        links.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(links)
        about_layout.addStretch(1)
        tabs.addTab(about_page, "About")

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _layout_changed(self, text):
        self.owner.set_details_orientation(str(text).strip().lower(), persist=True)

    def _metadata_panel_changed(self, visible):
        self.owner.set_metadata_panel_visible(bool(visible), persist=True)

    def _export_selected(self):
        selected = [
            key for key, checkbox in self.export_view_checks.items()
            if checkbox.isChecked()
        ]
        self.owner.export_selected_views(
            selected,
            include_metadata=self.export_metadata.isChecked(),
            parent=self,
        )


class NetworkStateTab(BaseInspectorTab):
    """Kernel Modules shell with Hardware Topology synchronization across six views."""

    NUMERIC_COLUMNS = set()

    def __init__(self, parent=None):
        initial = _VIEW_SPECS["interfaces"]
        super().__init__(
            initial["counter"],
            initial["columns"],
            [initial["filter_all"]],
            parent,
        )
        self.export_title = APPLET_NAME
        _ensure_shutdown_hook()
        self._settings = QSettings("brunonlinespace", "Network State")
        self._owner_token = next(_OWNER_TOKENS)
        self._closing = False
        # Capture only an integer token, never the widget. Even when the Hub
        # destroys it directly, its worker receives cancellation immediately.
        self.destroyed.connect(lambda _obj=None, token=self._owner_token: _cancel_owner(token))
        self._datasets = {key: [] for key in _VIEW_ORDER}
        self._loaded_views = set()
        self._snapshots = {}
        self._current_view = "interfaces"
        self._acquisition_thread = None
        self._acquisition_worker = None
        self._inflight_view = None
        self._pending_view = None
        self._host_column_callback = None
        saved_hidden = self._settings.value("hidden_columns", []) or []
        if isinstance(saved_hidden, str):
            saved_hidden = [saved_hidden]
        self._host_hidden_all = {str(item) for item in saved_hidden}

        # Established selector/action position: View -> Refresh List -> Options...
        self.view_label = QLabel("View:")
        self.view_label.setStyleSheet("font-weight: 600;")
        self.view_combo = QComboBox()
        self.view_combo.addItems([_VIEW_SPECS[key]["label"] for key in _VIEW_ORDER])
        self.view_combo.setMinimumWidth(170)
        refresh_index = self.dash_layout.indexOf(self.refresh_btn)
        self.dash_layout.insertWidget(refresh_index, self.view_label)
        self.dash_layout.insertWidget(refresh_index + 1, self.view_combo)
        self.view_combo.currentTextChanged.connect(self._view_changed)

        self.export_btn.setText("Options...")
        try:
            self.export_btn.clicked.disconnect()
        except TypeError:
            pass
        self.export_btn.clicked.connect(self.show_options)
        self.export_btn.setEnabled(True)

        self.details_orientation = "horizontal"
        self._load_details_orientation()

        self.metadata_panel_visible = True
        self._load_metadata_panel_visibility()

        self._shortcuts = []
        self._install_shortcuts()

        self._configure_view("interfaces", refresh=False)
        self.load_modules()

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        settings = settings or {}
        # Keep the authoritative Kernel Modules metadata-font behavior, while storing
        # dynamic-view column visibility as prefixed IDs in the Suite setting.
        super().apply_host_settings(
            {"metadata_font": settings.get("metadata_font", ""), "hidden_columns": []},
            None,
        )
        self._host_column_callback = column_visibility_callback if callable(column_visibility_callback) else None
        if "hidden_columns" in settings:
            self._host_hidden_all = {str(item) for item in settings["hidden_columns"]}
        self.column_visibility.set_changed_callback(self._column_visibility_changed)
        self._apply_view_hidden_columns()

    def _view_prefix(self, view=None):
        return str(view or self._current_view)

    def _visibility_columns(self):
        prefix = self._view_prefix()
        return [
            (f"{prefix}:{column_id}", label, width, alignment)
            for column_id, label, width, alignment in self.columns
        ]

    def _apply_view_hidden_columns(self):
        if not hasattr(self, "column_visibility"):
            return
        self.column_visibility.columns = self._visibility_columns()
        prefix = self._view_prefix() + ":"
        current = [item for item in self._host_hidden_all if item.startswith(prefix)]
        self.column_visibility.apply_hidden(current)

    def _column_visibility_changed(self, hidden_current):
        prefix = self._view_prefix() + ":"
        self._host_hidden_all = {item for item in self._host_hidden_all if not item.startswith(prefix)}
        self._host_hidden_all.update(str(item) for item in hidden_current)
        self._settings.setValue("hidden_columns", sorted(self._host_hidden_all))
        self._settings.sync()
        if callable(self._host_column_callback):
            self._host_column_callback(sorted(self._host_hidden_all))

    def _view_key_from_label(self, label):
        for key in _VIEW_ORDER:
            if _VIEW_SPECS[key]["label"] == label:
                return key
        return "interfaces"

    def _view_changed(self, label):
        key = self._view_key_from_label(label)
        self._configure_view(key, refresh=False)
        if key not in self._loaded_views:
            self.load_modules()
        else:
            self.modules_data = list(self._datasets[key])
            self._populate_filter_choices()
            self.filter_modules()
            snap = self._snapshots.get(key)
            if snap is not None and snap.state not in {"Collected", "Empty"}:
                self.set_status(f"{_VIEW_SPECS[key]['label']} — {snap.state}: " + (
                    snap.errors[0] if snap.errors else "No further details available."))
            else:
                self.set_status(f"Showing previously collected {_VIEW_SPECS[key]['label']} snapshot.")

    def _configure_view(self, key, *, refresh=False):
        if key not in _VIEW_SPECS:
            key = "interfaces"
        self._current_view = key
        spec = _VIEW_SPECS[key]
        self.total_label_text = spec["counter"]
        self.stats_label.setText(f"{self.total_label_text}: {len(self._datasets.get(key, []))}")
        self.columns = list(spec["columns"])
        self.NUMERIC_COLUMNS = set(spec["numeric"])
        self._sort_reverse = {}

        self.modules_data = []
        self.table.setSortingEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(0)
        self.table.setColumnCount(len(self.columns))
        self.table.setHorizontalHeaderLabels([column[1] for column in self.columns])
        for index, (_cid, _label, width, _alignment) in enumerate(self.columns):
            self.table.setColumnWidth(index, width)
        self._apply_view_hidden_columns()

        self.category_label.setText(spec["filter_label"] or "Category:")
        show_filter = bool(spec["filter_label"])
        self.category_label.setVisible(show_filter)
        self.category_dropdown.setVisible(show_filter)
        self.search_entry.setPlaceholderText(f"Search {spec['label'].lower()}...")
        self.category_dropdown.blockSignals(True)
        self.category_dropdown.clear()
        self.category_dropdown.addItem(spec["filter_all"])
        self.category_dropdown.blockSignals(False)
        self.filter_status_lbl.clear()
        self.clear_info()

        if refresh:
            self.load_modules()

    def _populate_filter_choices(self):
        spec = _VIEW_SPECS[self._current_view]
        if not spec["filter_label"]:
            return
        values = sorted({
            str(value)
            for record in self.modules_data
            for value in record.get("_filter_values", [])
            if str(value).strip()
        }, key=str.lower)
        self.category_dropdown.blockSignals(True)
        self.category_dropdown.clear()
        self.category_dropdown.addItem(spec["filter_all"])
        self.category_dropdown.addItems(values)
        self.category_dropdown.setCurrentIndex(0)
        self.category_dropdown.blockSignals(False)

    def load_modules(self):
        """Explicit active-view acquisition, never blocking the Qt event loop."""
        if self._closing:
            return
        key = self._current_view
        if self._inflight_view is not None:
            if key == self._inflight_view:
                self.set_status(f"{_VIEW_SPECS[key]['label']}: acquisition already in progress.")
            else:
                # The latest selected view wins; no hidden scans of abandoned views.
                self._pending_view = key
                self.set_status(f"{_VIEW_SPECS[key]['label']}: queued until the current acquisition finishes.")
            return

        # Even while refreshing, stale data must not masquerade as current data.
        self._loaded_views.discard(key)
        self._datasets[key] = []
        self._snapshots.pop(key, None)
        self._inflight_view = key
        self._pending_view = None
        self.modules_data = []
        self.stats_label.setText(f"{_VIEW_SPECS[key]['counter']}: 0")
        self._populate_filter_choices()
        self.filter_modules()
        self.set_status(f"Acquiring {_VIEW_SPECS[key]['label']} in the current network namespace...")

        thread = QThread()  # intentionally no QWidget parent
        cancel_event = Event()
        worker = _AcquisitionWorker(key, cancel_event)
        worker.moveToThread(thread)
        thread.started.connect(worker.collect)
        worker.completed.connect(self._on_acquisition_complete)
        # DirectConnection permits quit even after QApplication's main event
        # loop has stopped handling queued GUI signals during shutdown.
        worker.completed.connect(thread.quit, Qt.ConnectionType.DirectConnection)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(self._on_acquisition_finished)
        thread.finished.connect(lambda t=thread: _release_acquisition(t))
        thread.finished.connect(thread.deleteLater)
        self._acquisition_thread = thread
        self._acquisition_worker = worker
        _ACTIVE_ACQUISITIONS[thread] = (worker, cancel_event, self._owner_token)
        thread.start()

    def _on_acquisition_complete(self, key, snapshot):
        if self._closing or snapshot.state == "Cancelled":
            return
        self._snapshots[key] = snapshot
        self._datasets[key] = list(snapshot.records)
        self._loaded_views.add(key)
        if self._current_view != key:
            return  # never replace a different view with a completed snapshot
        self.modules_data = list(snapshot.records)
        self.stats_label.setText(f"{_VIEW_SPECS[key]['counter']}: {len(snapshot.records)}")
        self._populate_filter_choices()
        self.filter_modules()
        status = snapshot.state
        name = _VIEW_SPECS[key]["label"]
        if status == "Collected":
            self.set_status(f"Successfully refreshed {name}: {len(snapshot.records)} record(s).")
        elif status == "Empty":
            self.set_status(f"{name}: collected, but no records reported in this network namespace.")
        else:
            summary = snapshot.errors[0] if snapshot.errors else "No further details available."
            self.set_status(f"{name} — {status}: {summary}")

    def _on_acquisition_finished(self):
        self._inflight_view = None
        self._acquisition_thread = None
        self._acquisition_worker = None
        pending = self._pending_view
        self._pending_view = None
        if not self._closing and pending == self._current_view:
            self.load_modules()

    def closeEvent(self, event):
        """Hub/standalone closing must cancel an in-flight snapshot immediately."""
        self._closing = True
        self._pending_view = None
        _cancel_owner(self._owner_token)
        super().closeEvent(event)

    def _reset_details_to_top(self):
        """Authoritative inventory-details convention: every render opens at the top."""
        cursor = self.info_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)
        self.info_text.setTextCursor(cursor)
        self.info_text.verticalScrollBar().setValue(0)

    def _synchronize_details_after_rebuild(self, matches):
        """Make the details pane describe the rebuilt inventory, never stale Qt selection state."""
        self.clear_info()

        signals_were_blocked = self.table.blockSignals(True)
        try:
            self.table.clearSelection()
            if not matches:
                self.table.setCurrentCell(-1, -1)
            else:
                # Do not rely on itemSelectionChanged here. Qt can keep row 0
                # current across two different datasets and therefore emit no
                # useful selection transition. Explicitly establish row 0.
                self.table.setCurrentCell(0, 0)
                self.table.selectRow(0)
        finally:
            self.table.blockSignals(signals_were_blocked)

        if not matches:
            snap = self._snapshots.get(self._current_view)
            if snap and snap.state not in {"Collected", "Empty"}:
                self._render_collection_failure(snap)
        if matches:
            # Explicit rendering is the correctness guarantee. Selection signals
            # remain useful for real user clicks, but are never the only route.
            self._render_record_details(matches[0], self._current_view)
        self._reset_details_to_top()

    def filter_modules(self, *_):
        query = self.search_entry.text().strip().lower()
        spec = _VIEW_SPECS[self._current_view]
        selected = self.category_dropdown.currentText() if spec["filter_label"] else ""

        matches = []
        for record in self.modules_data:
            values = record.get("_filter_values", [])
            match_filter = (
                not spec["filter_label"]
                or selected == spec["filter_all"]
                or selected in [str(value) for value in values]
            )
            match_query = not query or any(
                query in str(value).lower()
                for key, value in record.items()
                if not str(key).startswith("_") or key == "_search"
            )
            if match_filter and match_query:
                matches.append(record)

        # Block selection signals while replacing the model.  After the rebuild
        # we explicitly select *and render* the first visible record so details
        # cannot remain attached to the previous View/filter/search dataset.
        signals_were_blocked = self.table.blockSignals(True)
        try:
            self.clear_info()
            self.table.clearSelection()
            self.table.setSortingEnabled(False)
            self.table.setRowCount(len(matches))
            for row, record in enumerate(matches):
                for column_index, (column_id, _label, _width, alignment) in enumerate(self.columns):
                    value = record.get(column_id, "")
                    display = str(value)
                    item = QTableWidgetItem(display)
                    if column_index == 0:
                        item.setData(Qt.ItemDataRole.UserRole, record)
                    if alignment == "right":
                        item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    else:
                        item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
                    self.table.setItem(row, column_index, item)

        finally:
            self.table.blockSignals(signals_were_blocked)

        self._synchronize_details_after_rebuild(matches)

        filtering = bool(query or (spec["filter_label"] and selected != spec["filter_all"]))
        if filtering:
            self.filter_status_lbl.setText(f"(Showing {len(matches)} of {len(self.modules_data)} items)")
            if not matches:
                snap = self._snapshots.get(self._current_view)
                suffix = f" ({snap.state} acquisition)" if snap and snap.state == "Partial" else ""
                self.set_status(f"No records match the current filter in {spec['label']}{suffix}.")
            else:
                self.set_status(f"{spec['label']}: filter showing {len(matches)} of {len(self.modules_data)} records.")
        else:
            self.filter_status_lbl.clear()
            if self._inflight_view != self._current_view and self._current_view in self._loaded_views:
                self.set_status(f"{spec['label']}: showing {len(matches)} collected record(s).")
        self.export_btn.setEnabled(True)

    @staticmethod
    def _numeric_value(value):
        try:
            return int(value)
        except (ValueError, TypeError):
            return -1

    def sort_by(self, column_id):
        reverse = self._sort_reverse.get(column_id, False)
        if column_id in self.NUMERIC_COLUMNS:
            def key_func(item):
                value = item.get(column_id, -1)
                return value if isinstance(value, int) else self._numeric_value(value)
        elif column_id in {"address", "destination", "source", "gateway"}:
            key_func = lambda item: address_sort_key(item.get(column_id), item.get("family"))
        else:
            key_func = lambda item: str(item.get(column_id, "")).lower()
        try:
            self.modules_data.sort(key=key_func, reverse=reverse)
        except Exception:
            self.modules_data.sort(key=lambda item: str(item.get(column_id, "")).lower(), reverse=reverse)
        self._datasets[self._current_view] = list(self.modules_data)
        self._sort_reverse[column_id] = not reverse
        self.filter_modules()

    def on_module_select(self):
        record = self.current_record()
        if not record:
            return
        self._render_record_details(record, self._current_view)
        self._reset_details_to_top()
        primary = record.get(self.columns[0][0], "selected record")
        self.set_status(f"Inspecting {_VIEW_SPECS[self._current_view]['label']} record [{primary}].")

    def _render_collection_failure(self, snap):
        self.clear_info()
        self.append_info("--- Acquisition Status ---\n")
        self.append_key_value("View", _VIEW_SPECS[snap.view]["label"])
        self.append_key_value("State", snap.state)
        self.append_key_value("Acquisition Started", snap.started_at)
        self.append_key_value("Acquisition Completed", snap.timestamp)
        self.append_key_value("Queries Completed", f"{snap.successful_queries} of {snap.attempted_queries}")
        self.append_key_value("Network Namespace", snap.namespace)
        self.append_key_value("Source", snap.source)
        for i, error in enumerate(snap.errors, 1):
            self.append_key_value(f"Issue {i}", error)

    def _render_record_details(self, record, view):
        self.clear_info()
        spec = _VIEW_SPECS[view]
        raw = record.get("_raw", {})
        self.append_info(f"--- {spec['label']} ---\n")
        for column_id, label, _width, _alignment in spec["columns"]:
            self.append_key_value(label, record.get(column_id, "Not reported"))

        if view == "interfaces":
            self._raw_section(raw, "IDENTITY", ("ifname", "ifindex", "altname", "altnames", "link_type", "address", "permaddr", "broadcast"))
            self._raw_section(raw, "LINK STATE", ("flags", "operstate", "carrier", "mtu", "qdisc", "group", "linkmode", "txqlen", "promiscuity"))
            self._raw_section(raw, "RELATIONSHIPS", ("master", "link", "link_index", "link_netnsid", "linkinfo", "parentbus", "parentdev"))
        elif view == "addresses":
            if record.get("_peer"):
                self.append_key_value("Peer", record["_peer"])
            self._raw_section(raw, "ADDRESS ATTRIBUTES", ("local", "address", "peer", "broadcast", "anycast", "family", "prefixlen", "scope", "label", "flags", "protocol", "valid_life_time", "preferred_life_time", "interface", "ifindex", *_ADDRESS_BOOLEAN_METADATA_KEYS, "ifa_flags"))
        elif view == "routes":
            self._raw_section(raw, "ROUTE ATTRIBUTES", ("dst", "table", "type", "protocol", "scope", "dev", "gateway", "via", "prefsrc", "metric", "flags", "pref", "nexthops", "nhid", "multipath", "metrics"))
        elif view == "rules":
            self._raw_section(raw, "POLICY RULE SELECTORS", ("priority", "src", "dst", "fwmark", "fwmask", "iif", "oif", "uidrange", "ipproto", "sport", "dport", "tos", "tun_id", "l3mdev", "suppress_prefixlength", "suppress_ifgroup"))
            self._raw_section(raw, "POLICY RULE ACTION", ("action", "table", "goto", "protocol", "flags"))
        elif view == "neighbours":
            self._raw_section(raw, "NEIGHBOUR CACHE", ("dst", "dev", "lladdr", "state", "flags", "router", "proxy", "used", "confirmed", "updated", "probes"))
        elif view == "topology":
            self._raw_section(raw, "LOGICAL LINK RELATIONSHIPS", ("ifname", "ifindex", "link", "master", "link_netnsid", "linkinfo", "link_type", "parentbus", "parentdev"))

        # Preserve any driver/kernel-specific JSON keys returned by the actual
        # backend, without inventing attributes or erasing rich nested metadata.
        self._raw_section(raw, "ADDITIONAL REPORTED ATTRIBUTES", (), exclude_seen=True, view=view)
        if record.get("_notes"):
            self.append_info("\n--- INTERPRETATION / LIMITATIONS ---\n")
            for i, note in enumerate(record["_notes"], 1):
                self.append_key_value(f"Note {i}", note)
        self.append_info("\n--- SOURCE ---\n")
        self.append_key_value("Provider", record.get("_source"))
        self.append_key_value("Query", record.get("_query"))
        self.append_key_value("Acquisition Started", record.get("_started"))
        self.append_key_value("Acquisition Completed", record.get("_acquired"))
        self.append_key_value("Network Namespace", record.get("_namespace"))
        snap = self._snapshots.get(view)
        if snap:
            self.append_key_value("Acquisition State", snap.state)
            self.append_key_value("Queries Completed", f"{snap.successful_queries} of {snap.attempted_queries}")
            if snap.errors:
                self.append_key_value("Acquisition Limitations", "; ".join(snap.errors))
        self._reset_details_to_top()

    _KNOWN_KEYS = {
        "interfaces": {"ifname", "ifindex", "altname", "altnames", "link_type", "address", "permaddr", "broadcast", "flags", "operstate", "carrier", "mtu", "qdisc", "group", "linkmode", "txqlen", "promiscuity", "master", "link", "link_index", "link_netnsid", "linkinfo", "parentbus", "parentdev"},
        "addresses": {"local", "address", "peer", "broadcast", "anycast", "family", "prefixlen", "scope", "label", "flags", "protocol", "valid_life_time", "preferred_life_time", "interface", "ifindex", "ifa_flags", *_ADDRESS_BOOLEAN_METADATA_KEYS},
        "routes": {"dst", "table", "type", "protocol", "scope", "dev", "gateway", "via", "prefsrc", "metric", "flags", "pref", "nexthops", "nhid", "multipath", "metrics"},
        "rules": {"priority", "src", "dst", "fwmark", "fwmask", "iif", "oif", "uidrange", "ipproto", "sport", "dport", "tos", "tun_id", "l3mdev", "suppress_prefixlength", "suppress_ifgroup", "action", "table", "goto", "protocol", "flags"},
        "neighbours": {"dst", "dev", "lladdr", "state", "flags", "router", "proxy", "used", "confirmed", "updated", "probes"},
        "topology": {"ifname", "ifindex", "link", "master", "link_netnsid", "linkinfo", "link_type", "parentbus", "parentdev"},
    }

    def _raw_section(self, raw, heading, fields, *, exclude_seen=False, view=""):
        if not isinstance(raw, dict):
            return
        if exclude_seen:
            entries = [(key, value) for key, value in raw.items() if key not in self._KNOWN_KEYS.get(view, set())]
        else:
            entries = [(key, raw[key]) for key in fields if key in raw]
        if not entries:
            return
        self.append_info(f"\n--- {heading} ---\n")
        for key, value in entries:
            if isinstance(value, (dict, list)):
                display = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)
            else:
                display = str(value)
            self.append_key_value(key.replace("_", " ").title(), display)

    @staticmethod
    def sources_text():
        return (
            "Network State is a read-only snapshot inspector. No privileged helper, polling, probes or namespace switching.\n\n"
            "Linux NETLINK_ROUTE / rtnetlink (via iproute2 structured JSON)\n"
            "  Fixed argument arrays; subprocess without shell\n"
            "  ip -j -d link show\n"
            "  ip -j -d address show\n"
            "  ip -j -4 route show table all\n"
            "  ip -j -6 route show table all\n"
            "  ip -j -4 rule show\n"
            "  ip -j -6 rule show\n"
            "  ip -j -4 neigh show nud all\n"
            "  ip -j -6 neigh show nud all\n"
            "  ip -j -4 neigh show proxy\n"
            "  ip -j -6 neigh show proxy\n\n"
            "Network namespace of THIS running applet process\n"
            "  /proc/self/ns/net (readlink)\n"
            "  Snapshots do not claim to be from the initial host namespace.\n\n"
            "Provenance and coverage\n"
            "  Start and completion times are specific to each selected view.\n"
            "  A separate proxy-neighbour query complements the ordinary neighbour-cache queries.\n"
            "  Missing fields are not equivalent to false/disabled, and implicit values are labelled.\n"
            "  Invalid individual records cause Partial while valid siblings are retained.\n"
            "  IPv4 and IPv6 routes, rules and neighbours are collected independently.\n"
            "  Missing or incompatible iproute2 JSON, restricted queries and partial results are reported.\n"
            "  Interfaces and Link Topology may be separate snapshots at different times.\n"
            "  Data is not fetched for unselected views, including during export.\n\n"
            "Scope boundaries\n"
            "  Kernel reported logical links, not external physical topology or proven connectivity.\n"
            "  Resolver Inspector owns DNS/resolution.\n"
            "  Resource Monitor owns active sockets/traffic/throughput.\n"
            "  Netfilter owns firewall/NAT policy; Hardware Topology owns PCI/driver topology.\n"
            "  No NetworkManager/systemd-networkd management, wireless radio diagnostics, packet capture, tracing or mutation."
        )

    def show_options(self):
        dialog = NetworkStateOptionsDialog(self)
        dialog.exec()

    def _add_shortcut(self, sequence, callback):
        shortcut = QShortcut(QKeySequence(sequence), self)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        shortcut.activated.connect(callback)
        self._shortcuts.append(shortcut)
        return shortcut

    def _install_shortcuts(self):
        self._add_shortcut("F3", self.toggle_metadata_panel)
        self._add_shortcut("Ctrl+L", self.toggle_details_orientation)
        self._add_shortcut("Shift+F5", self.load_modules)
        self._add_shortcut("Ctrl+/", self.show_options)

    def toggle_details_orientation(self):
        target = "vertical" if self.details_orientation == "horizontal" else "horizontal"
        self.set_details_orientation(target, persist=True)

    def _load_metadata_panel_visibility(self):
        value = self._settings.value("metadata_panel_visible", True)
        if isinstance(value, str):
            visible = value.strip().lower() not in {"0", "false", "no", "off"}
        else:
            visible = bool(value)
        self.set_metadata_panel_visible(visible, persist=False)

    def set_metadata_panel_visible(self, visible, *, persist=True):
        self.metadata_panel_visible = bool(visible)
        details_panel = self.splitter.widget(1)
        if details_panel is not None:
            details_panel.setVisible(self.metadata_panel_visible)
        if self.metadata_panel_visible:
            self.set_details_orientation(self.details_orientation, persist=False)
        if persist:
            self._settings.setValue("metadata_panel_visible", self.metadata_panel_visible)
            self._settings.sync()

    def toggle_metadata_panel(self):
        self.set_metadata_panel_visible(not self.metadata_panel_visible, persist=True)

    def _load_details_orientation(self):
        orientation = str(self._settings.value("details_orientation", "horizontal") or "horizontal").lower()
        if orientation not in {"horizontal", "vertical"}:
            orientation = "horizontal"
        self.set_details_orientation(orientation, persist=False)

    def set_details_orientation(self, orientation, *, persist=True):
        orientation = str(orientation or "horizontal").lower()
        if orientation not in {"horizontal", "vertical"}:
            orientation = "horizontal"
        self.details_orientation = orientation
        details_panel = self.splitter.widget(1)
        details_layout = details_panel.layout() if details_panel is not None else None
        if orientation == "vertical":
            self.splitter.setOrientation(Qt.Orientation.Vertical)
            if details_layout is not None:
                details_layout.setContentsMargins(0, 8, 0, 0)
            self.splitter.setSizes([430, 330])
        else:
            self.splitter.setOrientation(Qt.Orientation.Horizontal)
            if details_layout is not None:
                details_layout.setContentsMargins(8, 0, 0, 0)
            self.splitter.setSizes([480, 700])
        if persist:
            self._settings.setValue("details_orientation", orientation)
            self._settings.sync()

    def export_view_specs(self):
        return [(key, _VIEW_SPECS[key]["label"]) for key in _VIEW_ORDER]

    @staticmethod
    def _append_export_view(flat_records, label, records, columns, metadata_renderer=None, state="Empty"):
        records = list(records or [])
        if not records:
            flat_records.append({
                "view": label,
                "record": "",
                "field": "Status",
                "value": ("No records reported by completed queries." if state == "Empty" else
                          "No valid records; consult acquisition state and issues above."),
            })
            return
        for index, record in enumerate(records, 1):
            for column in columns:
                key, field_label = column[0], column[1]
                value = record.get(key, "")
                flat_records.append({
                    "view": label,
                    "record": str(index),
                    "field": field_label,
                    "value": value,
                })
            if callable(metadata_renderer):
                flat_records.append({
                    "view": label,
                    "record": str(index),
                    "field": "Metadata Details",
                    "value": metadata_renderer(record),
                })

    def metadata_details_for_export(self, view, record):
        original_info = self.info_text
        temp = QTextEdit()
        self.info_text = temp
        try:
            self._render_record_details(record, view)
            return temp.toPlainText()
        finally:
            self.info_text = original_info

    def export_selected_views(self, selected, *, include_metadata=False, parent=None):
        selected = list(selected or [])
        if not selected:
            QMessageBox.information(parent or self, "Export", "Select at least one Network State view to export.")
            return

        flat_records = []
        for key in _VIEW_ORDER:
            if key not in selected:
                continue
            spec = _VIEW_SPECS[key]
            records = self._datasets[key] if key in self._loaded_views else []
            renderer = None
            if include_metadata:
                renderer = lambda record, view=key: self.metadata_details_for_export(view, record)
            if key not in self._loaded_views:
                if key == self._inflight_view:
                    state = "Acquisition in progress (no completed snapshot available)"
                elif key == self._pending_view:
                    state = "Acquisition queued (not yet collected)"
                else:
                    state = "Not collected (view not opened)"
                flat_records.append({"view": spec["label"], "record": "", "field": "State", "value": state})
                continue
            snap = self._snapshots.get(key)
            if snap:
                for field, value in (("Acquisition State", snap.state),
                                     ("Acquisition Started", snap.started_at),
                                     ("Acquisition Completed", snap.timestamp),
                                     ("Queries Completed", f"{snap.successful_queries} of {snap.attempted_queries}"),
                                     ("Network Namespace", snap.namespace),
                                     ("Acquisition Issues", "; ".join(snap.errors))):
                    if value:
                        flat_records.append({"view": spec["label"], "record": "", "field": field, "value": value})
            self._append_export_view(flat_records, spec["label"], records, spec["columns"], renderer,
                                     state=snap.state if snap else "Error")

        path = export_records_dialog(
            parent or self,
            APPLET_NAME,
            flat_records,
            columns=[
                ("view", "View"),
                ("record", "Record"),
                ("field", "Field"),
                ("value", "Value"),
            ],
        )
        if path is not None:
            self.set_status(f"Exported selected Network State views to {path}")


def create_applet(parent=None):
    return NetworkStateTab(parent=parent)


def run_standalone():
    import sys
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QApplication, QMainWindow
    from ._support import STANDALONE_STYLESHEET

    app = QApplication(sys.argv)
    _ensure_shutdown_hook()
    app.setApplicationName(APPLET_NAME)
    app.setOrganizationName(APPLET_ORGANIZATION_ID)
    icon_path = Path(__file__).resolve().parent / "icon.png"
    if icon_path.is_file():
        app.setWindowIcon(QIcon(str(icon_path)))
    app.setStyleSheet(STANDALONE_STYLESHEET)

    window = QMainWindow()
    if icon_path.is_file():
        window.setWindowIcon(QIcon(str(icon_path)))
    window.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet")
    window.resize(1200, 780)
    window.setCentralWidget(create_applet())
    window.show()
    return app.exec()
