# CLI Reference

The SPsec Configurator provides several command-line interfaces for scripting and automation. This document summarizes the most common commands.

## Environment Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Use the `-i` flag to select the SocketCAN interface (`vcan0`, `can0`, etc.) and `-k` to specify the keys file (`keys.txt`). The command-line tools read plain text keys files only: export an encrypted key store first (`python -m spsec_configurator.cli.keys_cli export keys.enc keys.txt`), or use it in the GUI. A `.enc` file given to `-k` is refused with that hint.

Key IDs: each key written gets the Key ID of that key (32 bits of a SHA-256 over the key), so the same key has the same ID on every device and a Key ID read back tells which key of the keys file a device holds. `provision-discovered` and `rekey-seed` take other IDs with `--integrator-key-id` and `--seed-key-id`.

## generic CLI `main.py` (via wrapper)

General-purpose configurator CLI.

```bash
./spsec_cli.py -i vcan0 -k keys.txt -p 120 --read-info
```

Common flags:

| Flag               | Description                                                     |
| ------------------ | --------------------------------------------------------------- |
| `-i / --interface` | CAN interface (default `vcan0`).                                |
| `-k / --keys_file / --keys-file` | Plain text keys file (`keys.txt`).              |
| `-p / --pid`       | Target participant ID.                                          |
| `-S / --start-session` | Start a secure session (choose the key via `-s`).          |
| `-s / --key`       | Session key index into `SESSION_KEY_SELECTORS`: 0=Zero, 1=Provisioning, 2=Integrator. The Seed key cannot open a session. |
| `--hb-monitor`     | Configure secure heartbeat.                                     |
| `--read-info`      | Read device info registers.                                     |
| `--tx-delay-us`    | Inject delay between frames.                                    |

## `group_cli.py`

High-level group management, device provisioning, and discovery. The options `-i`, `-k`, `-c`, `-l` and `-d` belong to `group_cli` itself and go before the command.

### Groups

```bash
python -m spsec_configurator.cli.group_cli create-group 1 "Production"
python -m spsec_configurator.cli.group_cli list-groups
python -m spsec_configurator.cli.group_cli -k keys.txt add-device 1 120
```

### Key Distribution & Verification

```bash
python -m spsec_configurator.cli.group_cli -k keys.txt distribute-keys 1
python -m spsec_configurator.cli.group_cli -k keys.txt verify-keys 1
```

### Device Discovery

```bash
python -m spsec_configurator.cli.group_cli discover --start-pid 100 --end-pid 120 --register
```

### Bootstrap / Factory Reset

```bash
python -m spsec_configurator.cli.group_cli -k keys.txt bootstrap 120
python -m spsec_configurator.cli.group_cli -k keys.txt factory-reset 120
python -m spsec_configurator.cli.group_cli -k keys.txt device-reset 120
```

`factory-reset` writes Reset to Default (7Fh) in an Integrator Key session. It takes effect at the next start, so
`device-reset` (7Dh) follows: the device then erases its Integrator and Seed sets and its configuration (Participant
ID, Secure Heartbeat timing, Sync role, CAN bit rate) and keeps the Provisioning set, and `bootstrap` provisions it
again. `reset-uncommissioned` (7Eh) would erase the Provisioning set too; the SPsec participants refuse it over the
bus (a manufacturer procedure).

### Config Export/Import

```bash
python -m spsec_configurator.cli.group_cli export-config backup.json
python -m spsec_configurator.cli.group_cli import-config backup.json --merge
```

## `keys_cli.py`

Manage encrypted key stores (see `docs/key_management.md` for details).

```bash
python -m spsec_configurator.cli.keys_cli create keys.enc --generate
python -m spsec_configurator.cli.keys_cli list keys.enc
python -m spsec_configurator.cli.keys_cli show keys.enc seed_key
python -m spsec_configurator.cli.keys_cli set keys.enc integrator_key --generate --size 32
```

## `repeat_cli.py` / `only_repeat_cli.py`

Provision one participant again and again and record the time of each cycle (CSV: duration, status and return code
of each cycle, the phases `reset_ms`, `boot_ms`, `provision_ms`, and a summary). `only_repeat_cli` is the same with a
simpler serial log.

```bash
python -m spsec_configurator.cli.repeat_cli -i vcan0 -k keys.txt -p 120 -n 50 --repeat-delay-ms 1000
python -m spsec_configurator.cli.repeat_cli -i vcan0 -k keys.txt -p 120 -n 1 --cycle ladder
```

A participant takes each key set once ("register already set", -109, for a second write), so a cycle starts from the
factory state. `--cycle reprovision` (the default, a provisioned participant): Reset to Default (7Fh), Device Reset
(7Dh), wait for the restart (`--boot-timeout`, 30 s), bootstrap (Integrator and Seed set of the keys file); a Sync
role the participant had before the first cycle is written back after each one. The other configuration (a Participant
ID or CAN bit rate set over the bus, the Secure Heartbeat timing) is not: it is erased by every cycle. `--cycle ladder`
writes the chain from the Device Claim Token (Provisioning, Integrator, Seed set) once, on an uncommissioned
participant (`-n 1`).

### Key Selectors

`spsec_cli.py` (`spsec-cli`) takes the session key with `-s` as an index; `group_cli` names it with `--key` (`discover`, `code-update`):

| `spsec_cli.py -s` | `group_cli --key` | Key (key selector)          |
| ----------------- | ----------------- | --------------------------- |
| 0 (default)       | `zero`            | Device Claim Token (1)      |
| 1                 | `provisioning`    | Provisioning key (15)       |
| 2                 | `integrator`      | Integrator key (14)         |
| -                 | -                 | Seed key (13): derives the Communication Keys; **not** usable for a session |

## Tips

- Run with `-l DEBUG` (or `--debug` for the GUI) to enable verbose logging.
- Use encrypted key stores (`keys.enc`) whenever possible. The GUI loads them (Settings > Keys); the command-line tools need a plain text export.
- Combine discovery with group management to automatically register devices and distribute group keys.

Refer to `docs/gui_usage.md` for GUI workflows and `docs/key_management.md` for secure key handling.
