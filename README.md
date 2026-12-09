# SPsec Configurator

## Quickstart

1. **Clone** the repository. The configurator itself is plain Python: no submodule is needed for AES-GCM and
   ChaCha20-Poly1305.
2. **Python packages** in a virtual environment (`setup_env.sh` creates `.venv`, installs `requirements.txt` and this package in editable mode):
   ```bash
   bash ./setup_env.sh
   source .venv/bin/activate
   ```
3. **Optional, only for ASCON-128:** the wolfSSL library. Initialise that one submodule first (not `--recursive`), then build it:
   ```bash
   git submodule update --init external/wolfssl     # about 1.1 GB with history
   bash ./build_deps.sh wolfssl
   ```
4. **Keys.** `keys.txt` is not tracked; start from the public example keys:
   ```bash
   cp keys.txt.example keys.txt
   ```
   These are public test vectors. Use your own keys for anything but a test bench.
5. **Configure a participant** (here PID 123 on the secure bus `vcan0`):
   ```bash
   python ./spsec_cli.py -i vcan0 -k ./keys.txt -l DEBUG -p 123
   ```

The GUI (`python ./spsec_gui.py`) turns the X input method (ibus and the like) off for its own window: with it, the
window takes about a minute to appear. Dead keys and Compose sequences therefore do not work in it;
`SPSEC_GUI_INPUT_METHOD=1` turns the input method back on.

Text and window are scaled by 1.25 by default: `--scale` or `SPSEC_GUI_SCALE` changes it. The Tk of
conda draws rough text (it has no Xft); a Python with a system Tk draws it smoothly.

## Building external crypto backend

This repo vendors crypto libraries as git submodules under `external/`. Initialise only the one you build, never
`--recursive` at the top level:

- WolfSSL (default, needed for ASCON-128):

  `git submodule update --init external/wolfssl && ./build_deps.sh wolfssl`

- MbedTLS (alternative; version 4 needs its own nested submodules, so here the nested update is wanted):

  `git submodule update --init external/mbedtls && git -C external/mbedtls submodule update --init --recursive && ./build_deps.sh mbedtls`

  `external/mbedtls` is the public upstream https://github.com/Mbed-TLS/mbedtls at tag v4.1.0.

The backend selection is implemented in `external/CMakeLists.txt` via the CMake cache option `SPSEC_CRYPTO_BACKEND`.

Note: ASCON-128 support in the configurator is provided via the WolfSSL/wolfCrypt wrapper (`wolfssl_ascon.py`) and is disabled automatically when `SPSEC_CRYPTO_BACKEND=mbedtls`.

## Wireshark key log (SPSEC_KEYLOGFILE)

Off by default. With `SPSEC_KEYLOGFILE=<file>` (or the `keylog_file` parameter of
`configurator_init`) the configurator appends one line per session, written as soon as the session key is
derived (before Client Finished is sent, so that a live Wireshark can decrypt the
handshake; a session whose Server Finished fails to verify is logged too),
like TLS's `SSLKEYLOGFILE`, so that the Wireshark SPsec dissector can decrypt
the capture without any long-term key:

    SPSEC_SESSION <client_random> <server_random> <session_key> <salt>

All values are hex. The file is created with mode 0600, opened append-only and
every line is written immediately. A warning is logged when it is enabled
because the file decrypts the bus. File systems that ignore chmod (fuseblk,
vfat) cannot keep the mode: the configurator warns in that case. The
`SPSEC_COMM <csalt> <epoch> <comm_key> <salt>` line (Sync, Heartbeat and data plane) is
written when the keys file has a Seed Key: the CLI sends one Time Sync request at the end of
a run, the Sync participant answers with csalt and time in the clear, and the configurator
writes the Communication Keys of the epochs around that time (an epoch is about 28 minutes;
1 before and 6 after). It needs a Sync participant in SECURE state; without an answer the
file holds only the sessions. See
`src/spsec_configurator/core/keylog.py` for the format and the Wireshark plugin
README for how `spsec.keylog_file` uses it.

### spsec-timesync

`spsec-timesync -i can0 [-k keys.txt --keylog k.log] [--every 1200] [--listen]` sends one Time Sync
request and prints csalt and time of the network. With a key log it writes `SPSEC_TIME` (csalt, time and
the kernel receive time: no secret, and with a Seed Key in Wireshark that is all it needs, from the first
frame on and with no Parameter Authentication Response in the capture) and, with a Seed Key in the keys
file, `SPSEC_COMM` lines. The answer to our own request is checked against the Seed Key first; a wrong tag
is ignored. `--every N` repeats for captures that run for hours; `--listen` never transmits and logs every
response it hears (a participant that synchronizes during the capture is enough). It needs a Sync
participant in SECURE state (exit code 1 without an answer).

## Tests

`python -m unittest discover -s tests` in the environment of `setup_env.sh` (without it: `PYTHONPATH=src python -m unittest discover -s tests`) runs every test of this repository; the GUI panel tests need tkinter and a display
(`xvfb-run -a` without one). None of them needs a participant or another repository. The two live
suites that drive a running Linux participant (the GUI end to end, the fault-injection suite) are in the Linux participant
repository (canopens_participant_linux, tests/live).
