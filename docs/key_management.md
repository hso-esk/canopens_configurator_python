# Key Management Guide

This guide describes the recommended workflows for managing cryptographic material in the SPsec Configurator, including encrypted key storage, sequential key establishment, and CLI support.

## Secure Key Storage (`secure_keys.py`)

### Encrypted Store Format

- AES-256-GCM authenticated encryption
- PBKDF2-HMAC-SHA256 with 600,000 iterations
- Magic header `SPSECKEY`, version byte, salt (32 bytes), nonce (12 bytes), ciphertext
- JSON payload storing metadata, active profile, and per-key metadata

### Creating a Store

```bash
python -m spsec_configurator.cli.keys_cli create keys.enc --generate
# prompts for password, generates provisioning/integrator/seed keys
```

### Importing Existing Keys

```bash
python -m spsec_configurator.cli.keys_cli import keys.txt keys.enc
```

### Listing / Viewing Keys

```bash
python -m spsec_configurator.cli.keys_cli list keys.enc
python -m spsec_configurator.cli.keys_cli show keys.enc integrator_key --format base64
```

### Changing Passwords

```bash
python -m spsec_configurator.cli.keys_cli change-password keys.enc
```

### Plain Text Export (for workers)

The GUI automatically exports encrypted keys to a temporary `.keys_temp.txt` file when required by background workers. Manual export is also available:

```bash
python -m spsec_configurator.cli.keys_cli export keys.enc keys_plain.txt
```

> !!! Plain text exports contain sensitive material. Secure or delete them immediately after use.

## Sequential Key Establishment

Sequential key establishment ensures that provisioning, integrator, and seed keys are written in order, each using a brand-new session authenticated by the previously written key.

### Key Sequence

| Initial Session Key | Keys Written                     |
| ------------------- | -------------------------------- |
| Zero (1)            | Provisioning → Integrator → Seed |
| Provisioning (15)   | Integrator → Seed                |
| Integrator (14)     | Seed only                        |
| Seed (13)           | Cannot open a session; rotate with `rekey-seed` |

### Implementation Highlights (`configurator_establish_keys_sequential`)

- Validates required key material (key, salt, key ID) based on starting key.
- Uses `configurator_start_session` and `configurator_write_register` to write key, salt, and key ID.
- Between each key write, terminates the session and starts a new one using the freshly written key.
- Provides detailed logging for each step and verifies success by reading the SPsec status register.

### GUI Workflow

1. Go to **Operations → Bootstrap**.
2. Select the target PID.
3. Choose the **Initial Session Key** from the dropdown (*Auto (installed keys)* is the default: it starts from the highest installed key).
4. Choose the key source (encrypted store, manual input, random generation).
5. Click **Bootstrap Device**.

The GUI uses `SequentialKeyEstablishmentWorker` to execute the sequence, with live progress reporting.

### CLI Workflow

`spsec_cli.py` without `-S`, `-R` or `-M` runs `configurator_establish_keys_sequential` from the session key given with `-s` (default 0, Zero):

```bash
./spsec_cli.py -i vcan0 -k keys.txt -p 120 -s 1
```

`group_cli` has `provision-discovered` (scans the bus; starts from the Device Claim Token, or from the Provisioning Key when the device holds one) and `rekey-seed` (Seed set in an Integrator Key session) on the same function, and `bootstrap` / `batch-bootstrap` for devices that already hold a Provisioning Key (`configurator_bootstrap_device`: Integrator set in a Provisioning Key session, then Seed set in a session on the new Integrator Key). `distribute-keys` does not start from Zero: it reads each member's Key IDs and writes the Seed set (and, with only a Provisioning Key installed, the Integrator set) in the session they allow; a factory-fresh member is refused (see `docs/gui_usage.md`).

## Discovery + Establishment

- Under **Settings → Discovery**, enable *“Establish keys after discovery”* to automatically provision devices after they are found.
- Select the initial session key to determine which keys need to be written.
- Upon discovery completion, the GUI calls `_establish_keys_for_devices`, which iterates over discovered PIDs and runs `SequentialKeyEstablishmentWorker` for each.

## Best Practices

1. **Use Encrypted Stores** – Always load `keys.enc` instead of `keys.txt` in production.
2. **Rotate Keys Periodically** – Generate new integrator/seed keys and re-run sequential establishment as part of maintenance.
3. **Restrict Access** – Limit access to key store passwords and plain text exports.
4. **Log Monitoring** – Run with `--debug` to capture detailed logs during provisioning; store them securely for audit purposes.
5. **Zero-Key Only on Factory-Fresh Devices** – Only use Zero-key establishment on uncommissioned devices (no Provisioning Key). A Factory Reset (7Fh) keeps the Provisioning set, so start such a device from the Provisioning key.

## Troubleshooting

| Issue                               | Cause                                       | Resolution                                                                  |
| ----------------------------------- | ------------------------------------------- | --------------------------------------------------------------------------- |
| `Failed to export keys for workers` | The temporary `.keys_temp.txt` could not be written next to the key store | Make the key store's directory writable and load the store again in Settings → Keys. |
| `Invalid key length`                | Manual hex entry length mismatch            | Ensure 64 hex chars (32 bytes) for keys, 32 hex chars (16 bytes) for salts. |
| Session start errors                | Wrong initial key selector for device state | Choose the key that matches the currently installed key on the device.      |

Refer to `docs/gui_usage.md` for GUI instructions and `docs/cli_reference.md` for scriptable workflows.
