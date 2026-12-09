# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.

"""The provisioning cycle that repeat_cli and only_repeat_cli run and time.

A participant takes each key set once: writing a set that is already installed is refused with "register already
set" (participant error 09h, return -109). So the key ladder cannot simply be written again. The cycle that can be
repeated ("reprovision", the default) brings the participant back to its factory state first:

  1. Reset to Default (7Fh) in an Integrator Key session: pending until the participant starts again;
  2. Device Reset (7Dh) in an Integrator Key session: the participant restarts and erases its Integrator and Seed
     sets and its configuration (Participant ID, Secure Heartbeat timing, Sync role, CAN bit rate); the Provisioning
     set stays;
  3. wait until the participant opens a Provisioning Key session again (--boot-timeout);
  4. bootstrap: the Integrator set in a Provisioning Key session, then the Seed set in a session on the new
     Integrator Key (keys file: integrator_key, integrator_salt, seed_key, seed_salt);
  5. the Sync role (63h) is written back when the participant had it before the first cycle.

A participant whose Participant ID was set with 60h comes back with its default ID after step 2, and a CAN bit rate
set with 7Bh falls back to the default: the cycle then finds no participant in step 3.

The "ladder" cycle writes the whole chain from the Device Claim Token (Provisioning, Integrator, Seed set). It runs
once, on an uncommissioned participant: Reset to Uncommissioned (7Eh), which would erase the Provisioning set too, is
a manufacturer procedure that participants refuse over the bus.
"""

from __future__ import annotations

import time
from typing import Optional

from ..core.logging_util import log_error, log_info, log_warning
from ..core.spsec_definitions import (
    SESSION_TIMEOUT_S,
    SPSEC_KEY_SELECTORS,
    SPSEC_KEY_SELECTOR_INTEGRATOR_KEY,
    SPSEC_KEY_SELECTOR_PROVISIONING_KEY,
    SPSEC_REG_SYNC_ROLE_ACTIVATION,
)
from ..core.keys import key_id_for, load_kv_hex_file
from ..core.configurator import (
    configurator_bootstrap_device,
    configurator_device_reset,
    configurator_factory_reset,
    configurator_read_register,
    configurator_set_sync_role,
    configurator_start_session,
    configurator_terminate_session,
    configurator_write_key,
    configurator_write_key_id,
    configurator_write_salt,
)

CYCLES = ("reprovision", "ladder")
PHASES = ("reset_ms", "boot_ms", "provision_ms")
BOOT_PROBE_S = 2.0


def add_cycle_arguments(p) -> None:
    p.add_argument("--cycle", choices=CYCLES, default="reprovision",
                   help="reprovision (default): Reset to Default, Device Reset, wait for the restart, bootstrap "
                        "(a provisioned participant; erases its configuration each cycle, the Sync role is written "
                        "back); ladder: the key chain from the Device Claim Token, once, on an uncommissioned participant")
    p.add_argument("--boot-timeout", type=float, default=30.0,
                   help="reprovision: seconds to wait for the participant after the Device Reset (default: 30)")


def ladder_cycle(cfg, pid: int) -> int:
    """Device Claim Token session writes the Provisioning set, Provisioning session the Integrator set, Integrator
    session the Seed set (each session on the keys file's key)."""
    for i in range(0, 3):
        ret = configurator_start_session(cfg, pid, SPSEC_KEY_SELECTORS[i], SESSION_TIMEOUT_S)
        if ret < 0:
            return ret
        try:
            nxt = SPSEC_KEY_SELECTORS[i + 1]  # the session key opens a session that writes the next key set
            ret = configurator_write_key(cfg, pid, nxt)
            if ret < 0:
                return ret
            ret = configurator_write_salt(cfg, pid, nxt)
            if ret < 0:
                return ret
            ret = configurator_write_key_id(cfg, pid, nxt)
            if ret < 0:
                return ret
        finally:
            configurator_terminate_session(cfg, pid)
    return 0


def load_bootstrap_keys(keys_file: str) -> Optional[dict]:
    """The Integrator and Seed sets of the keys file, with their Key IDs; None when one is missing."""
    names = ("integrator_key", "integrator_salt", "seed_key", "seed_salt")
    vals = {n: load_kv_hex_file(keys_file, n) for n in names}
    missing = [n for n in names if not vals[n]]
    if missing:
        log_error("repeat", "keys file %s: no %s (the reprovision cycle installs the Integrator and Seed sets)",
                  keys_file, ", ".join(missing))
        return None
    vals["integrator_key_id"] = key_id_for(vals["integrator_key"])
    vals["seed_key_id"] = key_id_for(vals["seed_key"])
    return vals


def read_sync_role(cfg, pid: int) -> Optional[bool]:
    """63h in an Integrator Key session: True (on), False (off); None when there is no session or no answer."""
    ret = configurator_start_session(cfg, pid, SPSEC_KEY_SELECTOR_INTEGRATOR_KEY, SESSION_TIMEOUT_S)
    if ret < 0:
        return None
    try:
        buf = bytearray(1)
        if configurator_read_register(cfg, pid, SPSEC_REG_SYNC_ROLE_ACTIVATION, buf, 1) < 0:
            return None
        return buf[0] == 1
    finally:
        configurator_terminate_session(cfg, pid)


def wait_for_restart(cfg, pid: int, timeout_s: float) -> int:
    """After the Device Reset: open (and close) a Provisioning Key session until one comes up; -6 after timeout_s."""
    deadline = time.monotonic() + timeout_s
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            log_error("repeat", "PID %d opened no Provisioning Key session within %.0f s after the Device Reset "
                      "(not restarted, another Participant ID or CAN bit rate after the reset, or no Provisioning Key)",
                      pid, timeout_s)
            return -6
        ret = configurator_start_session(cfg, pid, SPSEC_KEY_SELECTOR_PROVISIONING_KEY, min(BOOT_PROBE_S, left),
                                         quiet=True)
        if ret == 0:
            configurator_terminate_session(cfg, pid)
            return 0
        time.sleep(0.2)


def prepare(args, cfg) -> tuple[int, dict]:
    """Checks before the first cycle: (0, context) or (exit code, {})."""
    if args.cycle == "ladder":
        if args.repeats > 1:
            log_error("repeat", "--cycle ladder runs once (-n 1): the participant takes each key set once, and "
                      "Reset to Uncommissioned (7Eh) is refused over the bus; repeat with --cycle reprovision")
            return 2, {}
        return 0, {}
    keys = load_bootstrap_keys(args.keys_file)
    if keys is None:
        return 2, {}
    sync = read_sync_role(cfg, args.pid)
    if sync is None:
        log_error("repeat", "PID %d gives no Integrator Key session with the keys file's Integrator Key: the "
                  "reprovision cycle needs a provisioned participant (an uncommissioned one: --cycle ladder -n 1)",
                  args.pid)
        return 1, {}
    log_warning("repeat", "every cycle erases the configuration of PID %d (Participant ID, Secure Heartbeat timing, "
                "Sync role, CAN bit rate)%s", args.pid,
                "; its Sync role is written back after each cycle" if sync else "")
    return 0, {"keys": keys, "sync_role": sync}


def run_cycle(args, cfg, ctx: dict, phases: dict) -> int:
    """One cycle; phases gets the reprovision phase durations in ms."""
    if args.cycle == "ladder":
        return ladder_cycle(cfg, args.pid)
    return reprovision_cycle(cfg, args.pid, ctx["keys"], ctx["sync_role"], args.boot_timeout, phases)


def reprovision_cycle(cfg, pid: int, keys: dict, sync_role: bool, boot_timeout_s: float, phases: dict) -> int:
    t0 = time.perf_counter()
    ret = configurator_factory_reset(cfg, pid)
    if ret < 0:
        return ret
    ret = configurator_device_reset(cfg, pid)
    if ret < 0:
        return ret
    t1 = time.perf_counter()
    phases["reset_ms"] = (t1 - t0) * 1000.0
    ret = wait_for_restart(cfg, pid, boot_timeout_s)
    t2 = time.perf_counter()
    phases["boot_ms"] = (t2 - t1) * 1000.0
    if ret < 0:
        return ret
    ret = configurator_bootstrap_device(cfg, pid, keys["integrator_key"], keys["integrator_salt"],
                                        keys["integrator_key_id"], keys["seed_key"], keys["seed_salt"],
                                        keys["seed_key_id"])
    if ret < 0:
        return ret
    if sync_role:
        ret = configurator_start_session(cfg, pid, SPSEC_KEY_SELECTOR_INTEGRATOR_KEY, SESSION_TIMEOUT_S)
        if ret < 0:
            log_error("repeat", "PID %d: no Integrator Key session to write the Sync role back: %d", pid, ret)
            return ret
        try:
            ret = configurator_set_sync_role(cfg, pid, True)
        finally:
            configurator_terminate_session(cfg, pid)
        if ret < 0:
            log_error("repeat", "PID %d: Sync role not written back: %d", pid, ret)
            return ret
    phases["provision_ms"] = (time.perf_counter() - t2) * 1000.0
    log_info("repeat", "PID %d reprovisioned (reset %.0f ms, restart %.0f ms, provisioning %.0f ms)", pid,
             phases["reset_ms"], phases["boot_ms"], phases["provision_ms"])
    return 0
