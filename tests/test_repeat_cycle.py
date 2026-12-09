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

"""repeat_cycle (the cycle of repeat_cli and only_repeat_cli), the -6 explanation of configurator_start_session and
the Reset to Uncommissioned help, with stand-ins for the participant: no CAN."""

import csv
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from spsec_configurator.cli import group_cli, only_repeat_cli, repeat_cli, repeat_cycle as R
from spsec_configurator.core import configurator as C
from spsec_configurator.core.spsec_definitions import (
    SPSEC_KEY_SELECTOR_INTEGRATOR_KEY as INT,
    SPSEC_KEY_SELECTOR_PROVISIONING_KEY as PROV,
)

KEYS = "".join(f"{n}:{v}\n" for n, v in (("integrator_key", "11" * 32), ("integrator_salt", "22" * 16),
                                          ("seed_key", "33" * 32), ("seed_salt", "44" * 16)))


class Participant:
    """Records the configurator calls of a cycle; boot_probes: Provisioning Key sessions refused after the reset."""

    def __init__(self, boot_probes=1, fail=None, sync=True):
        self.calls, self.boot_probes, self.fail, self.sync = [], boot_probes, fail or {}, sync

    def _ret(self, name):
        return self.fail.get(name, 0)

    def patches(self):
        def start(cfg, pid, sel, timeout, quiet=False):
            self.calls.append(("session", sel, quiet))
            if sel == PROV and quiet and self.boot_probes > 0:
                self.boot_probes -= 1
                return -6
            return self._ret(("session", sel))

        def read(cfg, pid, reg, buf, n):
            self.calls.append(("read", reg))
            buf[0] = 1 if self.sync else 0
            return self._ret("read")

        def rec(name):
            def f(*a, **k):
                self.calls.append((name,) + tuple(a[2:3]))
                return self._ret(name)
            return f

        return [patch.object(R, "configurator_start_session", side_effect=start),
                patch.object(R, "configurator_terminate_session", side_effect=rec("terminate")),
                patch.object(R, "configurator_read_register", side_effect=read),
                patch.object(R, "configurator_factory_reset", side_effect=rec("factory_reset")),
                patch.object(R, "configurator_device_reset", side_effect=rec("device_reset")),
                patch.object(R, "configurator_bootstrap_device", side_effect=rec("bootstrap")),
                patch.object(R, "configurator_set_sync_role", side_effect=rec("sync_role")),
                patch.object(R.time, "sleep")]

    def __enter__(self):
        self._p = self.patches()
        for p in self._p:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self._p:
            p.stop()

    def names(self):
        return [c[0] for c in self.calls]


def keys(sync=True):
    return {"integrator_key": b"\x11" * 32, "integrator_salt": b"\x22" * 16, "integrator_key_id": 7,
            "seed_key": b"\x33" * 32, "seed_salt": b"\x44" * 16, "seed_key_id": 8}


class ReprovisionCycle(unittest.TestCase):
    def test_order_and_sync_role_written_back(self):
        phases = {}
        with Participant(boot_probes=2) as p:
            ret = R.reprovision_cycle(SimpleNamespace(), 121, keys(), True, 30.0, phases)
        self.assertEqual(ret, 0)
        self.assertEqual(p.names(), ["factory_reset", "device_reset", "session", "session", "session", "terminate",
                                     "bootstrap", "session", "sync_role", "terminate"])
        self.assertEqual([c for c in p.calls if c[0] == "session"][:3], [("session", PROV, True)] * 3)
        self.assertEqual(p.calls[7], ("session", INT, False))
        self.assertEqual(p.calls[8], ("sync_role", True))
        self.assertEqual(set(phases), set(R.PHASES))

    def test_no_sync_role_no_write(self):
        with Participant(boot_probes=0) as p:
            ret = R.reprovision_cycle(SimpleNamespace(), 121, keys(), False, 30.0, {})
        self.assertEqual(ret, 0)
        self.assertNotIn("sync_role", p.names())

    def test_a_failed_reset_stops_the_cycle(self):
        with Participant(fail={"factory_reset": -6}) as p:
            ret = R.reprovision_cycle(SimpleNamespace(), 121, keys(), True, 30.0, {})
        self.assertEqual((ret, p.names()), (-6, ["factory_reset"]))

    def test_no_restart_within_the_boot_timeout(self):
        phases = {}
        with Participant(boot_probes=10 ** 9) as p, patch.object(R, "BOOT_PROBE_S", 0.01):
            ret = R.reprovision_cycle(SimpleNamespace(), 121, keys(), True, 0.05, phases)
        self.assertEqual(ret, -6)
        self.assertNotIn("bootstrap", p.names())
        self.assertIn("boot_ms", phases)
        self.assertNotIn("provision_ms", phases)

    def test_a_refused_sync_role_fails_the_cycle(self):
        with Participant(boot_probes=0, fail={"sync_role": -107}):
            ret = R.reprovision_cycle(SimpleNamespace(), 120, keys(), True, 30.0, {})
        self.assertEqual(ret, -107)


class Prepare(unittest.TestCase):
    def args(self, **kw):
        d = dict(cycle="reprovision", repeats=3, pid=121, keys_file="", boot_timeout=30.0)
        d.update(kw)
        return SimpleNamespace(**d)

    def test_ladder_runs_once(self):
        self.assertEqual(R.prepare(self.args(cycle="ladder", repeats=2), None)[0], 2)
        self.assertEqual(R.prepare(self.args(cycle="ladder", repeats=1), None), (0, {}))

    def test_reprovision_needs_the_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keys.txt")
            with open(path, "w") as f:
                f.write("integrator_key:" + "11" * 32 + "\n")
            self.assertEqual(R.prepare(self.args(keys_file=path), None)[0], 2)

    def test_reprovision_needs_an_integrator_session(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keys.txt")
            with open(path, "w") as f:
                f.write(KEYS)
            with Participant(fail={("session", INT): -6}):
                self.assertEqual(R.prepare(self.args(keys_file=path), None)[0], 1)
            with Participant(sync=True):
                rc, ctx = R.prepare(self.args(keys_file=path), None)
            self.assertEqual((rc, ctx["sync_role"], ctx["keys"]["seed_key"]), (0, True, b"\x33" * 32))
            with Participant(sync=False):
                self.assertFalse(R.prepare(self.args(keys_file=path), None)[1]["sync_role"])


class RepeatMain(unittest.TestCase):
    def test_both_clis_write_the_phases(self):
        for mod in (repeat_cli, only_repeat_cli):
            with self.subTest(mod=mod.__name__), tempfile.TemporaryDirectory() as d:
                path, out = os.path.join(d, "keys.txt"), os.path.join(d, "stats.csv")
                with open(path, "w") as f:
                    f.write(KEYS)
                with Participant(boot_probes=0) as p, patch.object(mod, "configurator_init",
                                                                    return_value=SimpleNamespace()), \
                        patch.object(mod, "configurator_destroy"), patch.object(mod, "configure_logging"):
                    rc = mod.main(["-i", "vcan0", "-p", "121", "-k", path, "-n", "2", "-o", out])
                self.assertEqual(rc, 0)
                self.assertEqual(p.names().count("bootstrap"), 2)
                with open(out) as f:
                    rows = list(csv.reader(f))
                self.assertEqual(rows[0][-3:], list(R.PHASES))
                self.assertEqual([r[4] for r in rows[1:3]], ["ok", "ok"])
                self.assertTrue(all(r[-1] for r in rows[1:3]))

    def test_ladder_with_repeats_is_refused(self):
        with patch.object(repeat_cli, "configurator_init", return_value=SimpleNamespace()), \
                patch.object(repeat_cli, "configurator_destroy") as destroy, \
                patch.object(repeat_cli, "configure_logging"):
            self.assertEqual(repeat_cli.main(["-p", "121", "-n", "2", "--cycle", "ladder", "-o", os.devnull]), 2)
        destroy.assert_called_once()


class SessionTimeoutExplained(unittest.TestCase):
    def run_start(self, quiet):
        with patch.object(C, "configurator_channel_send_client_hello", return_value=0), \
                patch.object(C, "_initialize_session_auth_data"), \
                patch.object(C, "configurator_receive", return_value=None), \
                patch.object(C, "log_error") as err:
            ret = C.configurator_start_session(SimpleNamespace(channel=None, session_key=None, session_auth_tag_data=None,
                                                               session_cnt=0, in_session=False),
                                               121, PROV, 0.05, quiet=quiet)
        return ret, " ".join(str(a) for c in err.call_args_list for a in c.args)

    def test_no_server_hello_names_the_refusal(self):
        ret, text = self.run_start(False)
        self.assertEqual(ret, -6)
        self.assertIn("no Server Hello", text)
        self.assertIn("Provisioning Key", text)
        self.assertIn("Integrator Key is installed", text)

    def test_quiet_polling_logs_nothing(self):
        self.assertEqual(self.run_start(True), (-6, ""))


class ResetUncommissionedHelp(unittest.TestCase):
    def test_help_says_the_participants_refuse_it(self):
        with patch("sys.stdout") as out, self.assertRaises(SystemExit):
            group_cli.main(["--help"])
        text = "".join(str(c.args[0]) for c in out.write.call_args_list)
        self.assertNotIn("erase all keys", text)
        self.assertIn("refuse", text)

    def test_a_refusal_is_explained(self):
        args = SimpleNamespace(interface="vcan0", keys_file="", tx_delay_us=0, pid=121)
        with patch.object(group_cli, "configurator_init", return_value=SimpleNamespace()), \
                patch.object(group_cli, "configurator_destroy"), \
                patch.object(C, "configurator_reset_uncommissioned", return_value=C.SESSION_ERR_BASE - 0x07), \
                patch.object(group_cli, "log_error") as err:
            self.assertEqual(group_cli.cmd_reset_uncommissioned(args, None), -107)
        self.assertIn("manufacturer procedure", err.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
