# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.

"""spsec-timesync: send a Time Sync request and print csalt and time of the network.

For captures: run it when the capture starts, so that a Parameter Authentication
Response (csalt, time) is in the capture from the first moment and the Wireshark
dissector can decrypt Sync, Heartbeat and the data plane without waiting for a
participant to synchronize. With --keylog (or SPSEC_KEYLOGFILE) and a Seed Key in
the keys file it also writes the SPSEC_COMM lines for Wireshark. With --every it
repeats, which keeps the key log current for captures that run for hours.

    spsec-timesync -i can0                          # print csalt and time
    spsec-timesync -i can0 -k keys.txt --keylog k.log --every 1200
    spsec-timesync -i can0 --keylog k.log --listen  # never transmits: logs every response it hears

The key log gets SPSEC_TIME (csalt, time, receive time: public values, enough for Wireshark with a
Seed Key, from the first frame on) and, with a Seed Key here, SPSEC_COMM lines (Wireshark without one).

Needs a Sync participant in SECURE state; sends one frame per request.
"""

from __future__ import annotations

import argparse
import sys
import time

from ..core.configurator import configurator_destroy, configurator_init, configurator_receive, configurator_request_time
from ..core.logging_util import configure_logging, log_error


def _show(res) -> None:
    tim, csalt = res
    print("time %d ticks (0.1 ms)  epoch %d  csalt %s" % (tim, tim >> 24, csalt.hex()), flush=True)


def _listen(cfg, timeout: float | None) -> int:
    """Passive: never transmits. The key log lines are written by configurator_receive."""
    seen = 0
    end = None if timeout is None else time.time() + timeout
    last = None
    try:
        while end is None or time.time() < end:
            configurator_receive(cfg, 200)
            if cfg.last_time_response is not None and cfg.last_time_response != last:
                last = cfg.last_time_response
                seen += 1
                _show(last)
    except KeyboardInterrupt:
        pass
    return 0 if seen else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-i", "--interface", default="can0")
    p.add_argument("-k", "--keys_file", default=None, help="keys file with the Seed Key (for SPSEC_COMM lines)")
    p.add_argument("--keylog", default=None, help="Wireshark key log file (default: SPSEC_KEYLOGFILE)")
    p.add_argument("--timeout", type=float, default=None, help="seconds to wait for the answer (default 2), "
                   "with --listen how long to listen (default: until interrupted)")
    p.add_argument("--every", type=float, default=0.0, help="repeat every N seconds until interrupted (default: once)")
    p.add_argument("--listen", action="store_true",
                   help="do not transmit: print and log every Parameter Authentication Response heard "
                        "(for --timeout seconds, default until interrupted)")
    p.add_argument("-l", "--log-level", default="WARNING")
    args = p.parse_args(argv if argv is not None else sys.argv[1:])
    configure_logging(args.log_level)

    cfg = configurator_init(args.interface, args.keys_file, keylog_file=args.keylog)
    answered = False
    try:
        if args.listen:
            return _listen(cfg, args.timeout)
        while True:
            res = configurator_request_time(cfg, args.timeout if args.timeout is not None else 2.0)
            if res is None:
                log_error("timesync", "no Time Sync response (is a Sync participant in SECURE state?)")
            else:
                answered = True
                _show(res)
            if args.every <= 0:
                return 0 if answered else 1
            time.sleep(args.every)
    except KeyboardInterrupt:
        return 0 if answered else 1
    finally:
        configurator_destroy(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
