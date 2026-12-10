# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.

"""Authenticated code update transport: capabilities/pubkey/chunks (regs
D0h-D2h, a manufacturer-specific extension) and the FLM status record (D3h)
of participants that stage D2h through FLM."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .configurator import (
    Configurator,
    configurator_read_register,
    configurator_write_register,
)
from .logging_util import log_info, log_error, log_warning
from .spsec_definitions import KEY_LEN

SPSEC_REG_CODE_UPDATE_CAPABILITIES = 0xD0
SPSEC_REG_PUBLIC_AUTH_KEY = 0xD1
SPSEC_REG_CODE_UPDATE_FILE = 0xD2
SPSEC_REG_FLM_STATUS = 0xD3

#: D0h bit 1: D2h is staged through FLM (SUIT envelope with integrated payload,
#: authenticated by the device); D3h then reports the FLM status record.
CODE_UPDATE_CAP_FLM_SUIT = 0x2
FLM_STATUS_LEN = 20

#: Participant D2h register is bounded by SPSEC_REG_CODE_UPDATE_FILE_MAX_LEN (4096 bytes);
#: refuse larger images before Write Initiate.
MAX_IMAGE_BYTES = 4096


@dataclass
class CodeUpdateCapabilities:
    """Decoded D0h word (extension; formerly 90h, SPsec302 v1.40 §2.3.7.1)."""

    raw: int
    update_capable: bool
    manufacturer: int
    flm_suit: bool = False

    @classmethod
    def from_bytes(cls, data: bytes) -> "CodeUpdateCapabilities":
        raw = int.from_bytes(data[:4], "little")
        return cls(
            raw=raw,
            update_capable=bool(raw & 0x1),
            manufacturer=(raw >> 24) & 0xFF,
            flm_suit=bool(raw & CODE_UPDATE_CAP_FLM_SUIT),
        )


@dataclass
class FlmStatus:
    """Decoded D3h: the FLM status record (flm_update.h FLM_STATUS_LEN)."""

    available: bool
    state: int
    installed_version: int
    staged_version: int
    last_result: int
    ab: bool = False            # A/B install mode (FLM ADR 0013), byte 3 bit 7
    slot: int = 0               # running slot, 0 = A, 1 = B (A/B only)
    trial: bool = False         # running image on trial, not yet confirmed
    trial_boots: int = 0
    swap: bool = False          # swap install mode (FLM ADR 0014), byte 3 bit 5: every image runs in slot A

    STATES = {0: "idle", 1: "receiving", 2: "staged", 3: "rejected", 4: "installed", 5: "trial"}

    @classmethod
    def from_bytes(cls, data: bytes) -> "FlmStatus":
        if len(data) < FLM_STATUS_LEN:
            raise ValueError("short FLM status record")
        ab = data[3]
        return cls(
            available=data[0] == 1,
            state=data[1],
            installed_version=int.from_bytes(data[4:8], "little"),
            staged_version=int.from_bytes(data[8:12], "little"),
            last_result=int.from_bytes(data[12:14], "little", signed=True),
            ab=bool(ab & 0x80),
            slot=ab & 0x01 if ab & 0x80 else 0,
            trial=bool(ab & 0x80 and ab & 0x02),
            trial_boots=(ab >> 2) & 0x07 if ab & 0x80 else 0,
            swap=bool(ab & 0x80 and ab & 0x20),
        )

    @property
    def state_name(self) -> str:
        return self.STATES.get(self.state, f"unknown({self.state})")


def read_code_update_capabilities(
    cfg: Configurator, target_pid: int
) -> Optional[CodeUpdateCapabilities]:
    """Read and decode D0h. Returns None if the register cannot be read."""
    buf = bytearray(4)
    ret = configurator_read_register(
        cfg, target_pid, SPSEC_REG_CODE_UPDATE_CAPABILITIES, buf, 4
    )
    if ret != 0:
        log_error("code_update", "Failed to read code update capabilities: %d", ret)
        return None
    caps = CodeUpdateCapabilities.from_bytes(bytes(buf))
    log_info(
        "code_update",
        "PID %d code update: capable=%s, manufacturer bits=0x%02X",
        target_pid, caps.update_capable, caps.manufacturer,
    )
    return caps


def read_public_auth_key(cfg: Configurator, target_pid: int) -> Optional[bytes]:
    """Read 91h (the key the device verifies images against) so an operator
    can confirm the trusted signer; this module doesn't verify anything itself."""
    buf = bytearray(KEY_LEN)
    ret = configurator_read_register(
        cfg, target_pid, SPSEC_REG_PUBLIC_AUTH_KEY, buf, KEY_LEN
    )
    if ret != 0:
        log_error("code_update", "Failed to read public authentication key: %d", ret)
        return None
    return bytes(buf)


def read_flm_status(cfg: Configurator, target_pid: int) -> Optional[FlmStatus]:
    """Read and decode D3h. Returns None if the register cannot be read."""
    buf = bytearray(FLM_STATUS_LEN)
    ret = configurator_read_register(cfg, target_pid, SPSEC_REG_FLM_STATUS, buf, FLM_STATUS_LEN)
    if ret != 0:
        log_error("code_update", "Failed to read FLM status: %d", ret)
        return None
    return FlmStatus.from_bytes(bytes(buf))


def upload_code_update_file(
    cfg: Configurator,
    target_pid: int,
    image: bytes,
    check_capability: bool = True,
    max_bytes: Optional[int] = MAX_IMAGE_BYTES,
) -> int:
    """Write `image` to D2h. Without FLM, success means bytes were stored, NOT
    verified - image format/signature scheme is undefined in SPsec302 §2.3.7.3.
    max_bytes=None leaves the limit to the participant's Write Initiate
    response (an FLM participant accepts its update bank size)."""
    if not image:
        log_error("code_update", "Refusing to upload an empty image")
        return -1
    if max_bytes is not None and len(image) > max_bytes:
        log_error(
            "code_update",
            "Image is %d bytes, above the %d byte transfer limit",
            len(image), max_bytes,
        )
        return -1

    if check_capability:
        caps = read_code_update_capabilities(cfg, target_pid)
        if caps is None:
            return -2
        if not caps.update_capable:
            log_error(
                "code_update",
                "PID %d reports no code update capability (D0h bit 0 clear)",
                target_pid,
            )
            return -3

        # The participant fails the D2h write closed without a public key; warn before the transfer.
        if read_public_auth_key(cfg, target_pid) is None:
            log_warning(
                "code_update",
                "Could not read the public authentication key (91h); the "
                "participant may refuse the upload",
            )

    log_info("code_update", "Uploading %d byte image to PID %d", len(image), target_pid)
    ret = configurator_write_register(
        cfg, target_pid, SPSEC_REG_CODE_UPDATE_FILE, image, len(image)
    )
    if ret != 0:
        log_error("code_update", "Code update upload failed: %d", ret)
        return ret

    log_info(
        "code_update",
        "Image stored on PID %d; it is applied on the next power cycle. "
        "Acceptance is NOT a signature verification.",
        target_pid,
    )
    return 0
