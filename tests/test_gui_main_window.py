#
# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.
#

"""Main window behaviour that the GUI shows the user: failures reported as failures,
no silent example keys, generated keys kept, settings applied, batch reset and
group key generation. The main window methods run on stand-ins (no display);
the panel tests need one (run under xvfb-run otherwise)."""

import os
import secrets
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from spsec_configurator.core.config_import_export import export_configuration, import_configuration
from spsec_configurator.core.group_manager import GroupKeys, GroupManager
from spsec_configurator.core.keys import load_kv_hex_file
from spsec_configurator.gui import main_window as M
from spsec_configurator.gui.config_panel import ConfigPanel
from spsec_configurator.gui.workers import WorkerResult, WorkerStatus, FactoryResetWorker


def _window(**extra):
    """A stand-in for MainWindow with what the tested methods touch."""
    status = []
    win = SimpleNamespace(
        _settings={"keys_file": "keys.txt", "config_file": "groups_config.json", "tx_delay_us": 0,
                   "interface": "vcan0", "discovery_start_pid": 1, "discovery_end_pid": 127,
                   "discovery_timeout": 1.0},
        _key_store=None, _temp_keys_file=None, _current_worker=None, _hb_listener=None,
        _show_progress=lambda show=True: None, _set_status=status.append,
        _refresh_groups=lambda: None, _update_counts=lambda: None, status=status,
    )
    win.__dict__.update(extra)
    return win


class FailuresAreReported(unittest.TestCase):
    """Finding 1: a per-device result with failed members is not "completed successfully"."""

    def _complete(self, data):
        win = _window()
        with patch.object(M, "show_error") as error:
            M.MainWindow._on_worker_complete(win, WorkerResult(status=WorkerStatus.COMPLETED, result=data))
        return win, error

    def test_failed_members_with_reasons(self):
        win, error = self._complete({"total": 2, "successful": 1, "failed": 1, "failed_pids": [6],
                                     "errors": {6: -10}, "result_code": -4})
        error.assert_called_once()
        text = error.call_args[0][2]
        self.assertIn("PID 6", text)
        self.assertIn("Provisioning Key", text)
        self.assertNotIn("successfully", win.status[-1])

    def test_group_level_result_code(self):
        win, error = self._complete({"result_code": -4})
        error.assert_called_once()

    def test_provision_discovered_failures(self):
        win, error = self._complete({"found": 3, "total": 2, "successful": 1, "failed": 1,
                                     "skipped": 1, "failed_pids": [9]})
        error.assert_called_once()
        self.assertIn("PID 9", error.call_args[0][2])

    def test_all_done(self):
        win, error = self._complete({"total": 2, "successful": 2, "failed": 0, "failed_pids": [],
                                     "errors": {}, "result_code": 0})
        error.assert_not_called()
        self.assertIn("2 of 2", win.status[-1])


class NoExampleKeys(unittest.TestCase):
    """Finding 2: a missing keys file is an error, not the public example keys."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self._cwd = os.getcwd()
        os.chdir(self._dir.name)
        self.addCleanup(os.chdir, self._cwd)
        with open("keys.txt.example", "w") as f:
            f.write("integrator_key:" + "11" * 32 + "\nintegrator_salt:" + "22" * 16 + "\n"
                    "seed_key:" + "33" * 32 + "\nseed_salt:" + "44" * 16 + "\n")

    def test_usable_keys_file_refuses(self):
        win = _window()
        with patch.object(M.messagebox, "showerror") as error:
            self.assertIsNone(M.MainWindow._get_usable_keys_file(win))
        self.assertIn("keys.txt.example is not used", error.call_args[0][1])
        self.assertEqual(win._settings["keys_file"], "keys.txt")

    def test_keys_dict_is_empty(self):
        win = _window(config_panel=SimpleNamespace(get_key=lambda name: None))
        self.assertIsNone(M.MainWindow._load_keys_dict(win))
        with patch.object(M, "show_error") as error:
            M.MainWindow._show_keys_error(win, "Bootstrap Failed")
        self.assertIn("public test vectors", error.call_args[0][2])

    def test_settings_panel_reads_the_configured_file_only(self):
        panel = SimpleNamespace(_key_store=None, keys_file_var=SimpleNamespace(get=lambda: "keys.txt"))
        self.assertIsNone(ConfigPanel.get_key(panel, "integrator_key"))


class GeneratedKeysAreKept(unittest.TestCase):
    """Finding 4: generated keys are saved, and the user told where, before they are written."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.file_keys = {"provisioning_key": secrets.token_bytes(32), "provisioning_salt": secrets.token_bytes(16)}
        self.win = _window(config_panel=SimpleNamespace(get_key=self.file_keys.get))
        self.win._settings["config_file"] = os.path.join(self._dir.name, "groups.json")

    def _keep(self, keys):
        with patch.object(M, "show_info") as info, patch.object(M, "show_error") as error:
            ok = M.MainWindow._keep_generated_keys(self.win, keys)
        return ok, info, error

    def test_saved_with_the_keys_file_sets_the_operation_uses(self):
        from spsec_configurator.gui.operations_panel import OperationsPanel
        keys = OperationsPanel._random_key_sets(["integrator", "seed"])
        ok, info, error = self._keep(keys)
        self.assertTrue(ok)
        error.assert_not_called()
        saved = [n for n in os.listdir(self._dir.name) if n.startswith("keys_generated_")]
        self.assertEqual(len(saved), 1)
        path = os.path.join(self._dir.name, saved[0])
        self.assertIn(path, info.call_args[0][2])
        self.assertEqual(load_kv_hex_file(path, "integrator_key"), keys["integrator_key"])
        self.assertEqual(load_kv_hex_file(path, "seed_salt"), keys["seed_salt"])
        self.assertEqual(load_kv_hex_file(path, "provisioning_key"), self.file_keys["provisioning_key"])
        with open(path) as f:
            self.assertIn(f"0x{keys['seed_key_id']:08X}", f.read())

    def test_keys_from_the_keys_file_are_not_copied(self):
        ok, info, _ = self._keep({"integrator_key": b"x" * 32})
        self.assertTrue(ok)
        info.assert_not_called()
        self.assertEqual(os.listdir(self._dir.name), [])

    def test_not_saved_means_not_written(self):
        from spsec_configurator.gui.operations_panel import OperationsPanel
        self.win._settings["config_file"] = os.path.join(self._dir.name, "missing", "groups.json")
        ok, _, error = self._keep(OperationsPanel._random_key_sets(["seed"]))
        self.assertFalse(ok)
        self.assertIn("Nothing was written", error.call_args[0][2])


class SettingsAreApplied(unittest.TestCase):
    """Finding 5: initial session key, TX delay, toolbar range and interface."""

    def test_initial_session_key_reaches_the_bootstrap(self):
        win = _window()
        self.assertIsNone(M.MainWindow._establish_options(win))
        win._settings["establish_initial_key"] = 15
        self.assertEqual(M.MainWindow._establish_options(win), {"initial_key_selector": 15})

    def test_tx_delay_reaches_the_configurator(self):
        worker = FactoryResetWorker("vcan0", "keys.txt", 5)
        win = _window(_current_worker=worker)
        win._settings["tx_delay_us"] = 250
        with patch.object(worker, "start"):
            M.MainWindow._start_current_worker(win)
        with patch("spsec_configurator.core.configurator.configurator_init",
                   return_value=SimpleNamespace(tx_delay_us=0)):
            cfg = worker._configurator("keys.txt")
        self.assertEqual(cfg.tx_delay_us, 250)

    def test_apply_updates_the_toolbar(self):
        var = lambda: MagicMock()
        win = _window(interface_var=var(), toolbar_start_pid_var=var(), toolbar_end_pid_var=var(),
                      toolbar_timeout_var=var())
        M.MainWindow._on_settings_change(win, {"interface": "vcan16", "discovery_start_pid": 120,
                                              "discovery_end_pid": 126, "discovery_timeout": 0.5})
        win.interface_var.set.assert_called_with("vcan16")
        win.toolbar_start_pid_var.set.assert_called_with("120")
        win.toolbar_end_pid_var.set.assert_called_with("126")
        win.toolbar_timeout_var.set.assert_called_with("0.5")

    def test_toolbar_interface_reaches_the_settings_panel(self):
        win = _window(interface_var=SimpleNamespace(get=lambda: "vcan16"), config_panel=MagicMock(),
                      _start_heartbeat_listener=lambda: None)
        M.MainWindow._on_interface_change(win, None)
        win.config_panel.set_interface.assert_called_once_with("vcan16")


class GroupKeysAndImport(unittest.TestCase):
    """Finding 6: Generate New Keys, and import keeps what the export holds."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.gm = GroupManager(os.path.join(self._dir.name, "groups.json"))
        self.gm.create_group(1, "g")

    def test_generate_full_set_then_new_seed_only(self):
        win = _window(_group_manager=self.gm)
        M.MainWindow._on_generate_group_keys(win, 1)
        first = self.gm.get_group(1).group_keys
        self.assertIsInstance(first, GroupKeys)
        with patch.object(M.ConfirmDialog, "show", return_value=True), \
             patch.object(M.ConfirmDialog, "__init__", return_value=None):
            M.MainWindow._on_generate_group_keys(win, 1)
        second = self.gm.get_group(1).group_keys
        self.assertEqual(second.integrator_key, first.integrator_key)
        self.assertEqual(second.integrator_key_id, first.integrator_key_id)
        self.assertNotEqual(second.seed_key, first.seed_key)
        self.assertIn("Distribute Keys", win.status[-1])

    def test_import_keeps_key_ids_and_status(self):
        self.gm.register_device(120, provisioning_key_id=7, integrator_key_id=0x1111, seed_key_id=0x2222,
                                status=4, core_version="0.34")
        export = os.path.join(self._dir.name, "export.json")
        self.assertTrue(export_configuration(self.gm, export))
        other = GroupManager(os.path.join(self._dir.name, "other.json"))
        self.assertTrue(import_configuration(other, export))
        dev = other.get_device(120)
        self.assertEqual((dev.provisioning_key_id, dev.integrator_key_id, dev.seed_key_id, dev.status),
                         (7, 0x1111, 0x2222, 4))
        self.assertEqual(dev.core_version, "0.34")
        self.assertIn("Devices are kept", ConfigPanel.IMPORT_WARNING)


def _has_display():
    if not os.environ.get("DISPLAY"):
        return False
    try:
        import tkinter as tk
        tk.Tk().destroy()
        return True
    except Exception:
        return False


@unittest.skipIf(not _has_display(), "no display available (run under xvfb-run)")
class Panels(unittest.TestCase):
    """The panels hand the operations what the user chose."""

    def setUp(self):
        import tkinter as tk
        self.root = tk.Tk()
        self.root.withdraw()

    def tearDown(self):
        self.root.update_idletasks()
        self.root.destroy()

    def _batch(self, operation, source="file", **callbacks):
        from spsec_configurator.gui.operations_panel import OperationsPanel
        panel = OperationsPanel(self.root, **callbacks)
        panel.batch_pids_entry.insert(0, "120-122")
        panel.batch_op_var.set(operation)
        panel.batch_key_source_var.set(source)
        with patch("spsec_configurator.gui.operations_panel.messagebox.askyesno", return_value=True):
            panel._on_batch_click()

    def test_batch_reset_is_one_operation(self):
        seen = []
        self._batch("reset", on_batch_reset=seen.append, on_factory_reset=lambda pid: self.fail("one per PID"))
        self.assertEqual(seen, [[120, 121, 122]])

    def test_provision_discovered_generates(self):
        seen = []
        self._batch("provision_discovered", "generate", on_provision_discovered=lambda pids, keys: seen.append(keys))
        keys = seen[0]
        self.assertTrue(keys["generated"])
        for prefix in ("provisioning", "integrator", "seed"):
            self.assertEqual(len(keys[f"{prefix}_key"]), 32)
            self.assertEqual(len(keys[f"{prefix}_salt"]), 16)

    def test_batch_bootstrap_generates_what_it_writes(self):
        seen = []
        self._batch("bootstrap", "generate", on_batch_bootstrap=lambda pids, keys: seen.append(keys))
        self.assertTrue(seen[0]["generated"])
        self.assertIn("integrator_key", seen[0])
        self.assertNotIn("provisioning_key", seen[0], "bootstrap opens the session on the keys file's Provisioning Key")

    def test_group_panel_generate_keys(self):
        from spsec_configurator.gui.group_panel import GroupPanel
        seen = []
        panel = GroupPanel(self.root, on_group_generate_keys=seen.append)
        panel.selected_group_id = 3
        panel._on_generate_keys_click()
        self.assertEqual(seen, [3])

    def test_settings_initial_key_and_toolbar_values(self):
        panel = ConfigPanel(self.root)
        self.assertIsNone(panel._get_settings()["establish_initial_key"])
        panel.establish_initial_key_var.set("Integrator (14)")
        self.assertEqual(panel._get_settings()["establish_initial_key"], 14)
        panel.set_settings({"establish_initial_key": None})
        self.assertEqual(panel.establish_initial_key_var.get(), ConfigPanel.AUTO_KEY_TEXT)
        panel.set_interface("vcan16")
        panel.set_discovery_range(120, 126, 0.5)
        applied = panel._get_settings()
        self.assertEqual((applied["interface"], applied["discovery_start_pid"], applied["discovery_end_pid"],
                          applied["discovery_timeout"]), ("vcan16", 120, 126, 0.5))


if __name__ == "__main__":
    unittest.main()
