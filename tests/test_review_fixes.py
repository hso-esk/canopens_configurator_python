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

"""Regression tests for the review findings: wrong-participant ServerHello, frame-count waits,
repeat CLI key selectors, plain-text export mode, import and load safety, ASCON tag length,
worker callbacks, partial rekey."""

import json
import os
import secrets
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from spsec_configurator.core import configurator as C
from spsec_configurator.core.config_import_export import import_configuration
from spsec_configurator.core.group_manager import GroupKeys, GroupManager
from spsec_configurator.core.spsec_definitions import (
    KEY_LEN,
    SALT_LEN,
    SPSEC_KEY_SELECTOR_INTEGRATOR_KEY,
    SPSEC_KEY_SELECTOR_PROVISIONING_KEY,
    SPSEC_KEY_SELECTOR_SEED_KEY,
    SPSEC_KEY_SELECTOR_ZERO_KEY,
    SPSEC_MSGTYPE_APP_DATA,
    SPSEC_MSGTYPE_SERVER_HELLO,
    SPSEC_MSGTYPE_SERVER_WRITE_INITIATE,
)


class StartSessionWrongParticipant(unittest.TestCase):
    def test_hello_of_another_participant_is_not_used_after_timeout(self):
        other = SimpleNamespace(msg_type=SPSEC_MSGTYPE_SERVER_HELLO,
                                msg_content=SimpleNamespace(participant_id=5, random=bytes(16)))
        cfg = SimpleNamespace(channel=None)
        with patch.object(C, "_initialize_session_auth_data"), \
             patch.object(C, "spsecclienthello_new"), \
             patch.object(C, "configurator_channel_send_client_hello", return_value=0), \
             patch.object(C, "configurator_receive", return_value=other), \
             patch.object(C, "_clear_session") as clear, \
             patch.object(C, "_derive_session_key") as derive:
            ret = C.configurator_start_session(cfg, 7, SPSEC_KEY_SELECTOR_ZERO_KEY, 0.3)
        self.assertEqual(ret, -6)
        derive.assert_not_called()
        clear.assert_called_once()


class WaitForTypesIsTimeBased(unittest.TestCase):
    def test_unrelated_frames_do_not_use_up_the_wait(self):
        noise = SimpleNamespace(msg_type=SPSEC_MSGTYPE_APP_DATA)
        wanted = SimpleNamespace(msg_type=SPSEC_MSGTYPE_SERVER_WRITE_INITIATE)
        frames = [noise] * 20 + [wanted]
        with patch.object(C, "configurator_receive", side_effect=lambda cfg, ms: frames.pop(0)):
            msg = C._wait_for_types(SimpleNamespace(), 100, 500, {SPSEC_MSGTYPE_SERVER_WRITE_INITIATE}, {SPSEC_MSGTYPE_APP_DATA})
        self.assertIs(msg, wanted)

    def test_returns_none_at_the_deadline(self):
        with patch.object(C, "configurator_receive", return_value=None):
            self.assertIsNone(C._wait_for_types(SimpleNamespace(), 50, 150, {1}, set()))


class RepeatCliSelectors(unittest.TestCase):
    def _run(self, module):
        calls = []
        def rec(name):
            return lambda cfg, pid, sel: calls.append((name, sel)) or 0
        with patch.object(module, "configurator_start_session", return_value=0), \
             patch.object(module, "configurator_terminate_session", return_value=0), \
             patch.object(module, "configurator_write_key", side_effect=rec("key")), \
             patch.object(module, "configurator_write_salt", side_effect=rec("salt")), \
             patch.object(module, "configurator_write_key_id", side_effect=rec("id")):
            ret = module.ladder_cycle(SimpleNamespace(), 5)
        return ret, {sel for _, sel in calls}

    def test_real_selectors_are_written(self):
        from spsec_configurator.cli import repeat_cycle   # the ladder cycle of repeat_cli and only_repeat_cli
        for mod in (repeat_cycle,):
            ret, sels = self._run(mod)
            self.assertEqual(ret, 0)
            self.assertEqual(sels, {SPSEC_KEY_SELECTOR_PROVISIONING_KEY, SPSEC_KEY_SELECTOR_INTEGRATOR_KEY,
                                    SPSEC_KEY_SELECTOR_SEED_KEY})


class PlainExportMode(unittest.TestCase):
    def test_file_is_never_wider_than_0600(self):
        from spsec_configurator.core.secure_keys import SecureKeyStore
        with tempfile.TemporaryDirectory() as d:
            store = SecureKeyStore(os.path.join(d, "s.enc"))
            store.create("pw")
            store.set_key("k", bytes(range(16)))
            out = os.path.join(d, "keys.txt")
            with open(out, "w") as f:
                f.write("old")
            os.chmod(out, 0o644)
            seen = []
            real_open = os.open
            def spy(path, flags, mode=0o777, *a, **k):
                seen.append(mode)
                return real_open(path, flags, mode, *a, **k)
            with patch("os.open", side_effect=spy):
                self.assertTrue(store.export_to_plain_text(out))
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
            self.assertIn(0o600, seen)


class ImportAndLoadSafety(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.addCleanup(self._d.cleanup)
        self.path = os.path.join(self._d.name, "groups_config.json")

    def test_invalid_import_file_keeps_existing_groups(self):
        gm = GroupManager(self.path)
        gm.create_group(1, "keep")
        bad = os.path.join(self._d.name, "bad.json")
        with open(bad, "w") as f:
            json.dump({"groups": [{"group_id": 2}], "devices": []}, f)
        self.assertFalse(import_configuration(gm, bad, merge=False))
        self.assertIsNotNone(gm.get_group(1))

    def test_unreadable_config_is_kept_aside(self):
        with open(self.path, "w") as f:
            json.dump({"groups": [{"group_id": 1}]}, f)  # no name: cannot load
        gm = GroupManager(self.path)
        self.assertEqual(gm.groups, {})
        self.assertTrue(os.path.exists(self.path + ".corrupt"))
        with open(self.path + ".corrupt") as f:
            self.assertEqual(json.load(f)["groups"][0]["group_id"], 1)


class AsconTagLength(unittest.TestCase):
    def test_short_tags_are_rejected(self):
        try:
            from spsec_configurator.core import wolfssl_ascon as W
        except ImportError as e:   # no wolfSSL with ASCON here, as the other ASCON tests
            self.skipTest(str(e).splitlines()[0])
        for n in (0, 1, 7, 9, 17):
            with self.assertRaises(ValueError):
                W.ascon_decrypt(bytes(16), bytes(16), b"", b"abc", bytes(n))


class WorkerCallbacks(unittest.TestCase):
    def test_failure_calls_only_on_complete(self):
        from spsec_configurator.gui.workers import WorkerStatus, WorkerThread

        class Boom(WorkerThread):
            def do_work(self):
                raise RuntimeError("boom")

        done, err = [], []
        Boom(on_complete=done.append, on_error=err.append).run()
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0].status, WorkerStatus.FAILED)
        self.assertEqual(err, [])

    def test_failure_without_on_complete_uses_on_error(self):
        from spsec_configurator.gui.workers import WorkerThread

        class Boom(WorkerThread):
            def do_work(self):
                raise RuntimeError("boom")

        err = []
        Boom(on_error=err.append).run()
        self.assertEqual(err, ["boom"])


class BootstrapNoOp(unittest.TestCase):
    def test_zero_result_is_not_a_failure(self):
        from spsec_configurator.gui import main_window as M
        from spsec_configurator.gui.workers import WorkerResult, WorkerStatus
        status = []
        win = SimpleNamespace(_show_progress=lambda s=True: None, _current_worker=None, _set_status=status.append,
                              _pending_bootstrap=[])
        with patch.object(M, "show_error") as err:
            M.MainWindow._on_bootstrap_complete(win, 5, "Seed", WorkerResult(status=WorkerStatus.COMPLETED, result=0))
        err.assert_not_called()
        self.assertIn("nothing to write", status[0])


class PartialRekey(unittest.TestCase):
    def test_failing_survivor_does_not_stop_the_others_and_is_reported(self):
        from spsec_configurator.core.group_operations import remove_device_from_group
        with tempfile.TemporaryDirectory() as d:
            gm = GroupManager(os.path.join(d, "c.json"))
            gm.create_group(1, "g")
            old = GroupKeys(integrator_key=secrets.token_bytes(KEY_LEN), integrator_salt=secrets.token_bytes(SALT_LEN),
                            integrator_key_id=1, seed_key=secrets.token_bytes(KEY_LEN),
                            seed_salt=secrets.token_bytes(SALT_LEN), seed_key_id=2)
            gm.set_group_keys(1, old)
            for pid in (1, 2, 3):
                gm.add_device_to_group(1, pid)
            seen = []
            def est(cfg, pid, *a, **k):
                seen.append(pid)
                return -6 if pid == 1 else 0
            cfg = SimpleNamespace(comm_keys=SimpleNamespace(spsec_keys=[None] * 4, spsec_salt=[None] * 4))
            with patch("spsec_configurator.core.configurator.configurator_establish_keys_sequential", side_effect=est):
                ret = remove_device_from_group(cfg, gm, 1, 3, rekey_survivors=True)
            self.assertEqual(ret, -6)
            self.assertEqual(sorted(seen), [1, 2])
            self.assertNotEqual(gm.get_group(1).group_keys.seed_key, old.seed_key)


if __name__ == "__main__":
    unittest.main()
