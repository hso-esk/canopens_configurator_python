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

"""spsec-timesync and configurator_request_time."""

import unittest
from types import SimpleNamespace
from unittest import mock

from spsec_configurator.cli import timesync_cli
from spsec_configurator.core import configurator as C
from spsec_configurator.core.messages import AppData, SPsecMessage
from spsec_configurator.core.spsec_definitions import SPSEC_MSGTYPE_APP_DATA

TIM, CSALT = (5 << 24) + 99, bytes.fromhex("a1a2a3a4a5a6a7a8")


def response(pid=0x7E):
    ident = (1 << 26) | (1 << 25) | (0x23 << 16) | (8 << 8) | 0x80 | pid
    return SPsecMessage(SPSEC_MSGTYPE_APP_DATA, AppData(ident, TIM.to_bytes(8, "little") + CSALT + bytes(8)))


def cfg_stub():
    return SimpleNamespace(keylog=None, last_time_response=None, last_rx_monotonic_ns=0, channel=SimpleNamespace(channel=None),
                           comm_keys=SimpleNamespace(spsec_keys=[None] * 4, spsec_salt=[None] * 4),
                           tx_delay_us=0, last_tx_monotonic_ns=0, keylog_comm_done=set(), keylog_comm_warned=False,
                           pending_rnd=None, algorithm=0)


class RequestTimeTest(unittest.TestCase):
    def test_request_frame_and_answer(self):
        cfg, sent = cfg_stub(), []
        with mock.patch.object(C, "channel_send_appdata", side_effect=lambda ch, ad: sent.append(ad) or 0), \
                mock.patch.object(C, "can_channel_receive", side_effect=[None, response()]):
            self.assertEqual(C.configurator_request_time(cfg, 2.0), (TIM, CSALT))
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0].address, 0x0AFF0800 | C.KEYLOG_TIME_REQUEST_PID)
        self.assertEqual(len(sent[0].data), 16)
        self.assertIsNone(cfg.pending_rnd)

    def test_no_answer_returns_none(self):
        cfg = cfg_stub()
        with mock.patch.object(C, "channel_send_appdata", return_value=0), \
                mock.patch.object(C, "can_channel_receive", return_value=None):
            self.assertIsNone(C.configurator_request_time(cfg, 0.2))

    def test_send_failure_returns_none(self):
        with mock.patch.object(C, "channel_send_appdata", return_value=-1):
            self.assertIsNone(C.configurator_request_time(cfg_stub(), 0.2))

    def test_old_answer_is_not_reused(self):
        cfg = cfg_stub()
        cfg.last_time_response = (1, b"\x00" * 8)
        with mock.patch.object(C, "channel_send_appdata", return_value=0), \
                mock.patch.object(C, "can_channel_receive", return_value=None):
            self.assertIsNone(C.configurator_request_time(cfg, 0.2))

    def test_keylog_time_needs_keylog_and_seed(self):
        self.assertFalse(C.configurator_keylog_time(cfg_stub()))


class CliTest(unittest.TestCase):
    def run_cli(self, argv, result):
        cfg = cfg_stub()
        with mock.patch.object(timesync_cli, "configurator_init", return_value=cfg) as init, \
                mock.patch.object(timesync_cli, "configurator_request_time", return_value=result), \
                mock.patch.object(timesync_cli, "configurator_destroy") as destroy:
            rc = timesync_cli.main(argv)
        destroy.assert_called_once()
        return rc, init

    def test_listen_never_transmits_and_reports_each_response(self):
        cfg = cfg_stub()
        calls = []

        def receive(c, ms):
            calls.append(ms)
            c.last_time_response = (TIM, CSALT) if len(calls) >= 2 else None

        with mock.patch.object(timesync_cli, "configurator_init", return_value=cfg), \
                mock.patch.object(timesync_cli, "configurator_receive", side_effect=receive), \
                mock.patch.object(timesync_cli, "configurator_request_time") as req, \
                mock.patch.object(timesync_cli, "configurator_destroy"), \
                mock.patch("builtins.print") as pr:
            rc = timesync_cli.main(["--listen", "--timeout", "0.3"])
        self.assertEqual(rc, 0)
        req.assert_not_called()
        self.assertEqual(pr.call_count, 1)

    def test_listen_without_a_response_exits_1(self):
        cfg = cfg_stub()
        with mock.patch.object(timesync_cli, "configurator_init", return_value=cfg), \
                mock.patch.object(timesync_cli, "configurator_receive", return_value=None), \
                mock.patch.object(timesync_cli, "configurator_destroy"):
            self.assertEqual(timesync_cli.main(["--listen", "--timeout", "0.2"]), 1)

    def test_prints_time_and_csalt(self):
        with mock.patch("builtins.print") as pr:
            rc, init = self.run_cli(["-i", "can9", "--keylog", "/x/k"], (TIM, CSALT))
        self.assertEqual(rc, 0)
        self.assertEqual(init.call_args.args[0], "can9")
        self.assertEqual(init.call_args.kwargs["keylog_file"], "/x/k")
        out = pr.call_args.args[0]
        self.assertIn(CSALT.hex(), out)
        self.assertIn("epoch 5", out)

    def test_no_answer_is_exit_1(self):
        rc, _ = self.run_cli([], None)
        self.assertEqual(rc, 1)

    def test_every_repeats_until_interrupted(self):
        cfg = cfg_stub()
        with mock.patch.object(timesync_cli, "configurator_init", return_value=cfg), \
                mock.patch.object(timesync_cli, "configurator_request_time", return_value=(TIM, CSALT)) as req, \
                mock.patch.object(timesync_cli, "configurator_destroy"), \
                mock.patch.object(timesync_cli.time, "sleep", side_effect=[None, KeyboardInterrupt]), \
                mock.patch("builtins.print"):
            self.assertEqual(timesync_cli.main(["--every", "5"]), 0)
        self.assertEqual(req.call_count, 2)


if __name__ == "__main__":
    unittest.main()
