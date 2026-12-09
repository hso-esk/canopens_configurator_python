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

"""Key log file (SPSEC_KEYLOGFILE) for the Wireshark dissector."""

import os
import shutil
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from spsec_configurator.core import configurator as C
from spsec_configurator.core import keylog as K
from spsec_configurator.core.keys import SPsecSalt
from spsec_configurator.core.messages import AppData
from spsec_configurator.core.messages import authtagparticipantdata_new
from spsec_configurator.core.spsec_definitions import KEY_LEN, RANDOM_SIZE, SALT_LEN


def _tmp_in_private_fs() -> str:
    # /tmp honours chmod; the project SSD (fuseblk) does not.
    return tempfile.mkdtemp(prefix="spsec_keylog_test_", dir="/tmp")


class KeyLogTest(unittest.TestCase):
    def setUp(self):
        self.dir = _tmp_in_private_fs()
        self.path = os.path.join(self.dir, "keys.log")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_off_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(K.ENV_VAR, None)
            self.assertIsNone(K.keylog_open())
        self.assertEqual(os.listdir(self.dir), [])

    def test_env_var_and_parameter(self):
        with mock.patch.dict(os.environ, {K.ENV_VAR: self.path}):
            log = K.keylog_open()
            self.assertIsNotNone(log)
            log.close()
        os.unlink(self.path)
        log = K.keylog_open(self.path)
        self.assertIsNotNone(log)
        log.close()

    def test_mode_0600_and_warning(self):
        with mock.patch.object(K, "log_warning") as warn:
            log = K.KeyLog(self.path)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertTrue(log.mode_ok)
        self.assertTrue(any("decrypt the bus" in c.args[1] for c in warn.call_args_list))
        log.close()

    def test_existing_wide_file_is_tightened(self):
        with open(self.path, "w") as fh:
            fh.write("# old\n")
        os.chmod(self.path, 0o644)
        log = K.KeyLog(self.path)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        log.close()

    def test_unsupported_chmod_is_reported(self):
        with mock.patch.object(K.os, "fchmod", side_effect=OSError("ignored")), \
                mock.patch.object(K.KeyLog, "mode", return_value=0o644), \
                mock.patch.object(K, "log_warning") as warn:
            log = K.KeyLog(self.path)
        self.assertFalse(log.mode_ok)
        self.assertTrue(any("does not honour chmod" in c.args[1] for c in warn.call_args_list))
        log.close()

    def test_unopenable_path_disables(self):
        self.assertIsNone(K.keylog_open(os.path.join(self.dir, "no", "such", "dir", "k")))

    def test_line_format_append_and_flush(self):
        log = K.KeyLog(self.path)
        cr, sr, sk, salt = bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 64)), bytes(range(64, 80))
        log.write_session(cr, sr, sk, salt)
        # flushed: readable before close
        with open(self.path) as fh:
            self.assertEqual(fh.read(), "SPSEC_SESSION %s %s %s %s\n" % (cr.hex(), sr.hex(), sk.hex(), salt.hex()))
        log.write_comm(b"\x01" * 8, 123456789012, sk, salt)
        log.close()
        log2 = K.KeyLog(self.path)  # append, not truncate
        log2.write_session(cr, sr, sk, salt)
        log2.close()
        with open(self.path) as fh:
            lines = fh.read().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[1].split()[:3], ["SPSEC_COMM", "01" * 8, "123456789012"])
        for ln in lines:
            for tok in ln.split()[1:]:
                int(tok, 16)  # all hex or decimal digits

    def test_time_line_format(self):
        log = K.KeyLog(self.path)
        log.write_time(b"\x01" * 8, 123456, 1793712709774807000)
        log.close()
        with open(self.path) as fh:
            self.assertEqual(fh.read(), "SPSEC_TIME %s 123456 1793712709774807000\n" % ("01" * 8))
        log = K.KeyLog(self.path)
        with self.assertRaises(ValueError):
            log.write_time(b"\x00" * 8, -1, 5)
        log.close()

    def test_negative_epoch_rejected(self):
        log = K.KeyLog(self.path)
        with self.assertRaises(ValueError):
            log.write_comm(b"\x00" * 8, -1, bytes(KEY_LEN), bytes(SALT_LEN))
        log.close()


class SessionHookTest(unittest.TestCase):
    def _cfg(self, log):
        auth = authtagparticipantdata_new()
        auth.cli_random[:] = b"\xc1" * RANDOM_SIZE
        auth.srv_random[:] = b"\x5e" * RANDOM_SIZE
        auth.spsec_salt = SPsecSalt(salt=bytearray(b"\xaa" * SALT_LEN))
        return SimpleNamespace(session_auth_tag_data=auth, session_key=bytearray(b"\x77" * KEY_LEN), keylog=log)

    def test_established_session_is_logged(self):
        log = mock.Mock()
        C._keylog_session(self._cfg(log))
        log.write_session.assert_called_once_with(b"\xc1" * RANDOM_SIZE, b"\x5e" * RANDOM_SIZE,
                                                 b"\x77" * KEY_LEN, b"\xaa" * SALT_LEN)

    def test_no_keylog_no_effect(self):
        C._keylog_session(self._cfg(None))  # must not raise

    def test_write_failure_does_not_break_session(self):
        log = mock.Mock()
        log.write_session.side_effect = OSError("disk full")
        C._keylog_session(self._cfg(log))


class StartSessionTest(unittest.TestCase):
    """configurator_start_session logs the derived key before Client Finished goes out."""

    def test_session_key_logged_before_client_finished(self):
        from spsec_configurator.core.crypto import hkdf_sha256
        from spsec_configurator.core.keys import communication_keys_init, spseckey_new, spsecsalt_new
        from spsec_configurator.core.spsec_definitions import (
            SPSEC_KEY_SELECTOR_INTEGRATOR_KEY, SPSEC_KEY_SELECTORS, SPSEC_MSGTYPE_SERVER_HELLO)

        tmp = tempfile.mkdtemp(prefix="spsec_keylog_test_")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "keys.log")
        idx = SPSEC_KEY_SELECTORS.index(SPSEC_KEY_SELECTOR_INTEGRATOR_KEY)
        ck = communication_keys_init()
        ck.spsec_keys[idx] = spseckey_new(idx, b"\x42" * KEY_LEN)
        ck.spsec_salt[idx] = spsecsalt_new(b"\x99" * SALT_LEN)
        log = K.KeyLog(path)
        self.addCleanup(log.close)
        cfg = SimpleNamespace(channel=SimpleNamespace(), comm_keys=ck, session_key=bytearray(KEY_LEN),
                              session_auth_tag_data=authtagparticipantdata_new(), keylog=log, session_cnt=0,
                              in_session=False, tx_delay_us=0, algorithm=0)
        srv = SimpleNamespace(msg_type=SPSEC_MSGTYPE_SERVER_HELLO,
                              msg_content=SimpleNamespace(participant_id=120, random=b"\x5e" * RANDOM_SIZE))
        seen = {}

        def finished(c, pid):
            with open(path) as fh:       # already on disk when Client Finished is about to be sent
                seen["line"] = fh.read()
            return -1

        with mock.patch.object(C.os, "urandom", return_value=b"\xc1" * RANDOM_SIZE), \
                mock.patch.object(C, "configurator_channel_send_client_hello", return_value=0), \
                mock.patch.object(C, "configurator_receive", return_value=srv), \
                mock.patch.object(C, "configurator_send_client_finished", side_effect=finished):
            self.assertEqual(C.configurator_start_session(cfg, 120, SPSEC_KEY_SELECTOR_INTEGRATOR_KEY, 1.0), -1)
        key = hkdf_sha256(b"\x42" * KEY_LEN, b"\xc1" * RANDOM_SIZE + b"\x5e" * RANDOM_SIZE, KEY_LEN)
        self.assertEqual(seen["line"], "SPSEC_SESSION %s %s %s %s\n" % (
            ("c1" * RANDOM_SIZE), ("5e" * RANDOM_SIZE), key.hex(), "99" * SALT_LEN))


TIMB = ((777 << 24) + 12345).to_bytes(8, "little")


class CommKeyFromResponseTest(unittest.TestCase):
    """A Parameter Authentication Response on the bus gives csalt and time: SPSEC_COMM lines for Wireshark."""

    SEED, SALT = bytes(range(0x41, 0x61)), bytes(range(0xB0, 0xC0))
    CSALT, TIM = bytes.fromhex("1122334455667788"), (777 << 24) + 12345

    @staticmethod
    def _hkdf(ikm, salt):
        import hashlib, hmac
        prk = hmac.new(salt, ikm, hashlib.sha256).digest()
        return hmac.new(prk, b"\x01", hashlib.sha256).digest()

    def _cfg(self, with_seed=True):
        from spsec_configurator.core.keys import communication_keys_init, spseckey_new, spsecsalt_new
        tmp = tempfile.mkdtemp(prefix="spsec_keylog_test_", dir="/tmp")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.path = os.path.join(tmp, "keys.log")
        ck = communication_keys_init()
        if with_seed:
            ck.spsec_keys[3], ck.spsec_salt[3] = spseckey_new(3, self.SEED), spsecsalt_new(self.SALT)
        log = K.KeyLog(self.path)
        self.addCleanup(log.close)
        return SimpleNamespace(comm_keys=ck, keylog=log, keylog_comm_done=set(), keylog_comm_warned=False)

    @staticmethod
    def _frame(pid=121, prio=1, mt=8, b2=0x23, data=None, sd=True):
        from spsec_configurator.core.messages import AppData
        ident = (prio << 26) | (1 << 25) | (b2 << 16) | (mt << 8) | pid | (0x80 if sd else 0)
        return AppData(ident, data if data is not None else
                       CommKeyFromResponseTest.TIM.to_bytes(8, "little") + CommKeyFromResponseTest.CSALT + bytes(8))

    def _all(self):
        with open(self.path) as fh:
            return [ln.split() for ln in fh.read().splitlines()]

    def _lines(self):
        return [l for l in self._all() if l[0] == "SPSEC_COMM"]

    def _times(self):
        return [l for l in self._all() if l[0] == "SPSEC_TIME"]

    def test_response_writes_comm_keys_of_the_epochs_around_now(self):
        cfg = self._cfg()
        C._keylog_comm_from_frame(cfg, self._frame())
        lines = self._lines()
        first = (self.TIM >> 24) - 1
        self.assertEqual([int(l[2]) for l in lines], list(range(first - C.KEYLOG_EPOCHS_BEHIND,
                                                                 first + C.KEYLOG_EPOCHS_AHEAD + 1)))
        for l in lines:
            self.assertEqual(l[0], "SPSEC_COMM")
            self.assertEqual(l[1], self.CSALT.hex())
            self.assertEqual(l[3], self._hkdf(self.SEED, int(l[2]).to_bytes(5, "little") + self.CSALT[:7]).hex())
            self.assertEqual(l[4], self.SALT.hex())

    def test_same_response_twice_writes_comm_once(self):
        cfg = self._cfg()
        C._keylog_comm_from_frame(cfg, self._frame())
        n = len(self._lines())
        C._keylog_comm_from_frame(cfg, self._frame())
        self.assertEqual(len(self._lines()), n)
        self.assertEqual(len(self._times()), 2)      # every response is a time sample

    def test_time_line_has_csalt_time_and_receive_time(self):
        cfg = self._cfg()
        fr = self._frame()
        fr.rx_time_ns = 1793712709774807000
        C._keylog_comm_from_frame(cfg, fr)
        self.assertEqual(self._times(), [["SPSEC_TIME", self.CSALT.hex(), str(self.TIM), "1793712709774807000"]])

    def test_time_line_falls_back_to_the_host_clock(self):
        cfg = self._cfg()
        with mock.patch.object(C.time, "time_ns", return_value=42):
            C._keylog_comm_from_frame(cfg, self._frame())
        self.assertEqual(self._times()[0][3], "42")

    def test_response_to_our_request_is_verified(self):
        from spsec_configurator.core.configurator import _verify_time_response
        cfg = self._cfg()
        cfg.algorithm = C.CryptoAlgorithm.CRYPTO_ALGO_AES_GCM
        rnd = bytes(range(16))
        fr = self._frame(pid=C.KEYLOG_TIME_REQUEST_PID)
        salt = rnd + TIMB + self.CSALT
        key = C.hkdf_sha256(self.SEED, salt, 32)
        tag = C.compute_tag_only(key, bytes(C.crypto_get_nonce_len(cfg.algorithm)),
                                 salt + (fr.address & 0x1FFFFFFF).to_bytes(4, "little"), 8, cfg.algorithm)
        good = AppData(fr.address, TIMB + self.CSALT + tag)
        self.assertTrue(_verify_time_response(cfg, rnd, TIMB, self.CSALT, tag, fr.address))
        self.assertFalse(_verify_time_response(cfg, rnd, TIMB, self.CSALT, bytes(8), fr.address))
        cfg.pending_rnd = rnd
        C._keylog_comm_from_frame(cfg, good)
        self.assertEqual(cfg.last_time_response, (self.TIM, self.CSALT))
        self.assertGreater(len(self._lines()), 0)

    def test_forged_response_to_our_request_is_dropped(self):
        cfg = self._cfg()
        cfg.algorithm = C.CryptoAlgorithm.CRYPTO_ALGO_AES_GCM
        cfg.pending_rnd = bytes(range(16))
        with mock.patch.object(C, "log_warning") as warn:
            C._keylog_comm_from_frame(cfg, self._frame(pid=C.KEYLOG_TIME_REQUEST_PID))     # tag = 8 zero bytes
        self.assertIsNone(getattr(cfg, "last_time_response", None))
        self.assertEqual(self._all(), [])
        self.assertTrue(warn.called)

    def test_other_participants_response_is_not_checked(self):
        cfg = self._cfg()
        cfg.pending_rnd = bytes(range(16))
        C._keylog_comm_from_frame(cfg, self._frame(pid=0x20))        # not our request: cannot be checked
        self.assertEqual(cfg.last_time_response, (self.TIM, self.CSALT))

    def test_new_csalt_is_a_new_network(self):
        cfg = self._cfg()
        C._keylog_comm_from_frame(cfg, self._frame())
        n = len(self._lines())
        C._keylog_comm_from_frame(cfg, self._frame(data=self.TIM.to_bytes(8, "little") + b"\xee" * 8 + bytes(8)))
        self.assertEqual(len(self._lines()), 2 * n)

    def test_epoch_wraps_at_40_bits(self):
        cfg = self._cfg()
        C._keylog_comm_from_frame(cfg, self._frame(data=(0).to_bytes(8, "little") + self.CSALT + bytes(8)))
        self.assertTrue(all(0 <= int(l[2]) < 1 << 40 for l in self._lines()))
        self.assertIn(str((1 << 40) - 1), [l[2] for l in self._lines()])

    def test_other_frames_are_ignored(self):
        cfg = self._cfg()
        for fr in (self._frame(prio=2), self._frame(mt=9), self._frame(b2=0xFF), self._frame(sd=False),
                   self._frame(data=bytes(23)), self._frame(data=bytes(32))):
            C._keylog_comm_from_frame(cfg, fr)
        C._keylog_comm_from_frame(cfg, SimpleNamespace(address=0x181))   # no .data
        self.assertEqual(self._all(), [])

    def test_no_seed_key_writes_only_the_time_and_says_so_once(self):
        cfg = self._cfg(with_seed=False)
        with mock.patch.object(C, "log_info") as info:
            C._keylog_comm_from_frame(cfg, self._frame())
            C._keylog_comm_from_frame(cfg, self._frame())
        self.assertEqual(self._lines(), [])
        self.assertEqual(len(self._times()), 2)
        self.assertEqual(sum("only SPSEC_TIME" in str(c.args) for c in info.call_args_list), 1)

    def test_write_failure_does_not_raise(self):
        cfg = self._cfg()
        cfg.keylog = mock.Mock()
        cfg.keylog.write_comm.side_effect = OSError("disk full")
        C._keylog_comm_from_frame(cfg, self._frame())

    def test_receive_taps_app_data_only_with_a_key_log(self):
        from spsec_configurator.core.messages import SPsecMessage
        from spsec_configurator.core.spsec_definitions import SPSEC_MSGTYPE_APP_DATA
        cfg = self._cfg()
        cfg.channel, cfg.last_rx_monotonic_ns = SimpleNamespace(channel=None), 0
        msg = SPsecMessage(SPSEC_MSGTYPE_APP_DATA, self._frame())
        with mock.patch.object(C, "can_channel_receive", return_value=msg):
            self.assertIs(C.configurator_receive(cfg, 10), msg)
            self.assertGreater(len(self._lines()), 0)
            cfg.keylog = None
            self.assertIs(C.configurator_receive(cfg, 10), msg)    # no key log: no tap, no error


if __name__ == "__main__":
    unittest.main()
