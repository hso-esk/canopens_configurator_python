# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.

"""Key log file for the Wireshark SPsec dissector (like TLS's SSLKEYLOGFILE).

Off by default. It is enabled only by the environment variable SPSEC_KEYLOGFILE
or the keylog_file parameter of configurator_init(). The file holds secrets that
decrypt the bus: whoever reads it can decrypt the session (SPSEC_SESSION) or the
data plane (SPSEC_COMM) it describes.

Format: one line per secret, hex values, whitespace separated, '#' starts a
comment, readers ignore unknown labels:

    SPSEC_SESSION <client_random> <server_random> <session_key> <salt>
    SPSEC_COMM    <csalt> <epoch_decimal> <comm_key> <salt>
    SPSEC_TIME    <csalt> <tim_decimal> <host_ns_decimal>

The configurator writes SPSEC_SESSION for every session it establishes. It writes SPSEC_COMM
when it has a Seed Key (keys file) and has seen a Parameter Authentication Response, which
carries the csalt and the synchronized time in the clear: the CLI sends a Time Sync request
once at the end of a run (configurator_keylog_time, one frame, only with a key log) and
configurator_receive also takes any response it sees. It then writes the Communication Keys
of the epochs around that time (1 before, 6 after: an epoch is about 28 minutes). A later
epoch, or a network with a new csalt, needs another response (run it again). The Seed Key
leaves the file only as these derived keys, but the keys decrypt Sync, Heartbeat and the data
plane of their epochs.
"""

from __future__ import annotations

import os
import threading
from typing import Optional

from .logging_util import log_warning

ENV_VAR = "SPSEC_KEYLOGFILE"
_LOG = "keylog"


class KeyLog:
    """Append-only key log. Every line is written with one write(2) and is
    therefore on disk (page cache) when the call returns."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.mode_ok = self._enforce_mode()
        log_warning(
            _LOG,
            "SPsec key log enabled: %s. This file contains secrets that decrypt the bus. "
            "Protect it and delete it after use.",
            path,
        )
        if not self.mode_ok:
            log_warning(
                _LOG,
                "key log %s is accessible by group/others (mode %o) and the file system "
                "does not honour chmod (e.g. fuseblk/ntfs/vfat). Keep it on a private file system.",
                path,
                self.mode(),
            )

    def mode(self) -> int:
        return os.fstat(self._fd).st_mode & 0o777

    def _enforce_mode(self) -> bool:
        if self.mode() & 0o077:
            try:
                os.fchmod(self._fd, 0o600)
            except OSError:
                pass
        return (self.mode() & 0o077) == 0

    def _write_line(self, line: str) -> None:
        data = (line + "\n").encode("ascii")
        with self._lock:
            if self._fd < 0:
                return
            os.write(self._fd, data)

    def write_session(self, client_random: bytes, server_random: bytes,
                      session_key: bytes, salt: bytes) -> None:
        self._write_line("SPSEC_SESSION %s %s %s %s" % (
            bytes(client_random).hex(), bytes(server_random).hex(),
            bytes(session_key).hex(), bytes(salt).hex()))

    def write_comm(self, csalt: bytes, epoch: int, comm_key: bytes, salt: bytes) -> None:
        if epoch < 0:
            raise ValueError("epoch must be >= 0")
        self._write_line("SPSEC_COMM %s %d %s %s" % (
            bytes(csalt).hex(), epoch, bytes(comm_key).hex(), bytes(salt).hex()))

    def write_time(self, csalt: bytes, tim: int, host_ns: int) -> None:
        """csalt and synchronized time of the network at a host time (nanoseconds since the Unix epoch,
        the receive time of the frame). Public values, no secret: with a Seed Key Wireshark derives
        every Communication Key from them and anchors the time from the first frame on."""
        if tim < 0 or host_ns < 0:
            raise ValueError("tim and host_ns must be >= 0")
        self._write_line("SPSEC_TIME %s %d %d" % (bytes(csalt).hex(), tim, host_ns))

    def close(self) -> None:
        with self._lock:
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1


def keylog_open(path: Optional[str] = None) -> Optional[KeyLog]:
    """Open the key log named by path, else by SPSEC_KEYLOGFILE; None when
    neither is set (the default) or the file cannot be opened."""
    path = path or os.getenv(ENV_VAR) or None
    if not path:
        return None
    try:
        return KeyLog(path)
    except OSError as exc:
        log_warning(_LOG, "cannot open key log %s: %s (key log disabled)", path, exc)
        return None
