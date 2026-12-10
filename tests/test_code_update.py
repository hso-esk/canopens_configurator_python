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

"""CONFIGURATOR_REQUIREMENTS.md §14.1: code update transport (D0h-D2h).
Pins the D0h bit layout (extension; formerly 90h, SPsec302 v1.40 §2.3.7.1) and upload guards (empty/oversize/no-capability).
"""

import unittest
from unittest.mock import patch

from spsec_configurator.core.code_update import (
    MAX_IMAGE_BYTES,
    CodeUpdateCapabilities,
    FlmStatus,
    SPSEC_REG_CODE_UPDATE_CAPABILITIES,
    SPSEC_REG_CODE_UPDATE_FILE,
    SPSEC_REG_PUBLIC_AUTH_KEY,
    upload_code_update_file,
)


class TestCapabilityDecoding(unittest.TestCase):
    """SPsec302 §2.3.7.1 bit layout."""

    def test_capable_bit(self):
        caps = CodeUpdateCapabilities.from_bytes((0x00000001).to_bytes(4, "little"))
        self.assertTrue(caps.update_capable)
        self.assertEqual(caps.manufacturer, 0)

    def test_not_capable(self):
        caps = CodeUpdateCapabilities.from_bytes((0x00000000).to_bytes(4, "little"))
        self.assertFalse(caps.update_capable)

    def test_manufacturer_bits_are_the_top_byte(self):
        caps = CodeUpdateCapabilities.from_bytes((0xA5000001).to_bytes(4, "little"))
        self.assertTrue(caps.update_capable)
        self.assertEqual(caps.manufacturer, 0xA5)

    def test_reserved_bits_do_not_set_capability(self):
        """Only bit 0 means 'capable' - reserved bits 1-23 must not."""
        caps = CodeUpdateCapabilities.from_bytes((0x00FFFFFE).to_bytes(4, "little"))
        self.assertFalse(caps.update_capable)

    def test_raw_is_little_endian(self):
        caps = CodeUpdateCapabilities.from_bytes(bytes([0x01, 0x00, 0x00, 0xA5]))
        self.assertEqual(caps.raw, 0xA5000001)


class TestFlmExtension(unittest.TestCase):
    """D0h bit 1 and the D3h FLM status record."""

    def test_flm_bit(self):
        self.assertTrue(CodeUpdateCapabilities.from_bytes((0x3).to_bytes(4, "little")).flm_suit)
        self.assertFalse(CodeUpdateCapabilities.from_bytes((0x1).to_bytes(4, "little")).flm_suit)

    def test_status_record(self):
        rec = bytes([1, 2, 0, 0]) + (5).to_bytes(4, "little") + (6).to_bytes(4, "little") \
            + (-10).to_bytes(2, "little", signed=True) + bytes(6)
        st = FlmStatus.from_bytes(rec)
        self.assertTrue(st.available)
        self.assertEqual((st.state_name, st.installed_version, st.staged_version, st.last_result),
                         ("staged", 5, 6, -10))

    def test_status_ab_trial(self):
        rec = bytes([1, 5, 0, 0x80 | 0x01 | 0x02 | (2 << 2)]) + (3).to_bytes(4, "little") \
            + (4).to_bytes(4, "little") + bytes(8)
        st = FlmStatus.from_bytes(rec)
        self.assertEqual((st.state_name, st.ab, st.slot, st.trial, st.trial_boots, st.installed_version,
                          st.staged_version), ("trial", True, 1, True, 2, 3, 4))
        copy = FlmStatus.from_bytes(bytes([1, 4, 0, 0]) + bytes(16))
        self.assertEqual((copy.ab, copy.slot, copy.trial), (False, 0, False))

    def test_status_without_flm(self):
        self.assertFalse(FlmStatus.from_bytes(bytes(20)).available)

    def test_max_bytes_none_defers_to_participant(self):
        big = b"\x00" * (MAX_IMAGE_BYTES + 1)
        with patch("spsec_configurator.core.code_update.configurator_write_register",
                   return_value=0) as w:
            ret = upload_code_update_file(None, 120, big, check_capability=False, max_bytes=None)
        self.assertEqual(ret, 0)
        w.assert_called_once()


class TestUploadGuards(unittest.TestCase):
    def test_empty_image_is_refused(self):
        self.assertNotEqual(upload_code_update_file(None, 120, b""), 0)

    def test_oversize_image_is_refused(self):
        big = b"\x00" * (MAX_IMAGE_BYTES + 1)
        self.assertNotEqual(upload_code_update_file(None, 120, big), 0)

    def test_refuses_when_device_reports_no_capability(self):
        def fake_read(cfg, pid, reg, buf, length):
            if reg == SPSEC_REG_CODE_UPDATE_CAPABILITIES:
                buf[:4] = (0x00000000).to_bytes(4, "little")  # bit 0 clear
                return 0
            return -1

        with patch("spsec_configurator.core.code_update.configurator_read_register",
                   side_effect=fake_read), \
             patch("spsec_configurator.core.code_update.configurator_write_register") as w:
            ret = upload_code_update_file(None, 120, b"firmware")

        self.assertNotEqual(ret, 0)
        w.assert_not_called()

    def test_uploads_to_92h_when_capable(self):
        def fake_read(cfg, pid, reg, buf, length):
            if reg == SPSEC_REG_CODE_UPDATE_CAPABILITIES:
                buf[:4] = (0x00000001).to_bytes(4, "little")
                return 0
            if reg == SPSEC_REG_PUBLIC_AUTH_KEY:
                buf[:len(buf)] = bytes(len(buf))
                return 0
            return -1

        image = b"firmware image bytes"
        with patch("spsec_configurator.core.code_update.configurator_read_register",
                   side_effect=fake_read), \
             patch("spsec_configurator.core.code_update.configurator_write_register",
                   return_value=0) as w:
            ret = upload_code_update_file(None, 120, image)

        self.assertEqual(ret, 0)
        w.assert_called_once()
        args = w.call_args[0]
        self.assertEqual(args[2], SPSEC_REG_CODE_UPDATE_FILE)
        self.assertEqual(args[3], image)

    def test_chunk_size_aligned_with_participant_parser(self):
        """Segments carry the maximum data a 64-byte CAN FD frame allows next
        to the 8-byte tag (SPsec302 v1.44 §6.3): both sides derive the segment
        length from it, so it must be 56."""
        from spsec_configurator.core.configurator import MAX_SEG_DATA

        self.assertEqual(MAX_SEG_DATA, 56)


    def test_write_failure_is_propagated(self):
        def fake_read(cfg, pid, reg, buf, length):
            if reg == SPSEC_REG_CODE_UPDATE_CAPABILITIES:
                buf[:4] = (0x00000001).to_bytes(4, "little")
                return 0
            buf[:len(buf)] = bytes(len(buf))
            return 0

        with patch("spsec_configurator.core.code_update.configurator_read_register",
                   side_effect=fake_read), \
             patch("spsec_configurator.core.code_update.configurator_write_register",
                   return_value=-7):
            self.assertEqual(upload_code_update_file(None, 120, b"img"), -7)

    def test_capability_check_can_be_skipped(self):
        """check_capability=False goes straight to the write."""
        with patch("spsec_configurator.core.code_update.configurator_read_register") as r, \
             patch("spsec_configurator.core.code_update.configurator_write_register",
                   return_value=0) as w:
            ret = upload_code_update_file(None, 120, b"img", check_capability=False)

        self.assertEqual(ret, 0)
        r.assert_not_called()
        w.assert_called_once()


if __name__ == "__main__":
    unittest.main()
