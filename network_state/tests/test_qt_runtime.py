"""Optional real Qt smoke tests. Skipped explicitly without PyQt6.

Run offscreen on a Linux CI runner with Qt installed. This is not a visual
acceptance test, and it cannot substitute for a live Hub close/reopen test.
"""
import os
import sys
import time
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
try:
    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtCore import QCoreApplication, QEvent, QSettings
    from linspectacles_network_state.network_state import applet as gui
    from linspectacles_network_state.network_state.collector import Snapshot
    QT_OK = True
    QT_ERROR = ''
except (ImportError, OSError) as exc:
    QT_OK = False
    QT_ERROR = str(exc)


@unittest.skipUnless(QT_OK, f'PyQt6 GUI unavailable: {QT_ERROR}')
class QtRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings_dir = tempfile.TemporaryDirectory(prefix='network-state-qt-tests-')
        QSettings.setPath(QSettings.Format.NativeFormat, QSettings.Scope.UserScope, cls.settings_dir.name)
        cls.app = QApplication.instance() or QApplication([])

    @classmethod
    def tearDownClass(cls):
        if QT_OK:
            gui._wait_for_acquisitions()
            cls.settings_dir.cleanup()

    def wait_until(self, predicate, seconds=4):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return
            time.sleep(0.01)
        self.fail('Timed out waiting for Qt worker/event-loop condition')

    @staticmethod
    def fake_snapshot(view, records):
        return Snapshot(view=view, state='Collected' if records else 'Empty',
                        records=records, timestamp='2026-11-17T12:00:00+00:00',
                        started_at='2026-11-17T11:59:59+00:00',
                        namespace='net:[123]', attempted_queries=1, successful_queries=1)

    def test_selection_details_and_filter_status_are_synchronized(self):
        record = {'interface': 'eth0', 'index':2, 'kind':'ether', 'admin_state':'UP',
                  'oper_state':'UP', 'mtu':1500, 'master':'',
                  '_raw':{'ifname':'eth0','ifindex':2},'_notes':[], '_filter_values':['ether'],
                  '_query':'ip -j -d link show','_source':'iproute2 JSON',
                  '_started':'2026-11-17T11:59:59+00:00','_acquired':'2026-11-17T12:00:00+00:00',
                  '_namespace':'net:[123]'}
        with patch.object(gui, 'acquire', side_effect=lambda view, cancel_event=None:
                          self.fake_snapshot(view, [record] if view=='interfaces' else [])):
            tab = gui.NetworkStateTab()
            try:
                self.wait_until(lambda: 'interfaces' in tab._loaded_views)
                self.assertIn('eth0', tab.info_text.toPlainText())
                tab.on_module_select()
                tab.search_entry.setText('no_such_network_device')
                self.assertEqual(tab.table.rowCount(), 0)
                self.assertNotIn('Inspecting', tab.status_lbl.text())
                self.assertIn('No records match the current filter in Interfaces', tab.status_lbl.text())
                self.assertNotIn('eth0', tab.info_text.toPlainText())
                tab.search_entry.setText('eth0')
                self.assertEqual(tab.table.rowCount(), 1)
                self.assertIn('eth0', tab.info_text.toPlainText())
            finally:
                tab.close()
                tab.deleteLater()
                self.wait_until(lambda: not gui._ACTIVE_ACQUISITIONS)

    def test_close_cancels_active_worker_without_waiting_12_seconds(self):
        import threading
        entering = threading.Event()
        def slow_acquire(view, cancel_event=None):
            entering.set()
            while not cancel_event.is_set():
                time.sleep(0.01)
            return Snapshot(view=view, state='Cancelled')
        with patch.object(gui, 'acquire', side_effect=slow_acquire):
            tab = gui.NetworkStateTab()
            self.wait_until(entering.is_set)
            started = time.monotonic()
            tab.close()
            self.wait_until(lambda: not gui._ACTIVE_ACQUISITIONS)
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertNotIn('interfaces', tab._loaded_views)
            tab.deleteLater()
            self.app.processEvents()


    def test_export_reports_acquiring_and_queued_not_unopened(self):
        import threading
        entering = threading.Event()
        def slow_acquire(view, cancel_event=None):
            entering.set()
            while not cancel_event.is_set():
                time.sleep(0.01)
            return Snapshot(view=view, state='Cancelled')
        with patch.object(gui, 'acquire', side_effect=slow_acquire):
            tab = gui.NetworkStateTab()
            try:
                self.wait_until(entering.is_set)
                self.assertEqual(tab._inflight_view, 'interfaces')
                tab._pending_view = 'routes'
                output = []
                def capture_export(parent, name, rows, **kwargs):
                    output.extend(rows)
                    return None
                with patch.object(gui, 'export_records_dialog', side_effect=capture_export):
                    tab.export_selected_views(['interfaces', 'routes', 'rules'], parent=tab)
                states = {r['view']:r['value'] for r in output if r['field'] == 'State'}
                self.assertIn('in progress', states['Interfaces'])
                self.assertIn('queued', states['Routes'])
                self.assertIn('not opened', states['Routing Rules'])
                options = gui.NetworkStateOptionsDialog(tab)
                try:
                    self.assertIn('(acquiring)', options.export_view_checks['interfaces'].text())
                    self.assertIn('(queued)', options.export_view_checks['routes'].text())
                    self.assertFalse(options.export_view_checks['interfaces'].isEnabled())
                    self.assertFalse(options.export_view_checks['routes'].isEnabled())
                finally:
                    options.close()
                    options.deleteLater()
            finally:
                tab.close()
                tab.deleteLater()
                self.wait_until(lambda: not gui._ACTIVE_ACQUISITIONS)

    def test_destroy_widget_cancels_unowned_worker(self):
        import threading
        entering = threading.Event()
        def slow_acquire(view, cancel_event=None):
            entering.set()
            while not cancel_event.is_set():
                time.sleep(0.01)
            return Snapshot(view=view, state='Cancelled')
        with patch.object(gui, 'acquire', side_effect=slow_acquire):
            tab = gui.NetworkStateTab()
            self.wait_until(entering.is_set)
            tab.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            self.wait_until(lambda: not gui._ACTIVE_ACQUISITIONS)
