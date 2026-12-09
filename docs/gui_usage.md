# GUI Usage Guide

The Tkinter-based GUI (`./spsec_gui.py` or `python -m spsec_configurator.gui.main`) provides an interactive workflow for managing CANopen(SPsec) devices. This guide explains the main areas and secure-operation best practices.

## Launching the GUI

```bash
# Launch generic GUI
./spsec_gui.py --interface vcan0 --keys-file keys.txt
# add --debug for verbose logging
```

The GUI window contains:

1. **Toolbar** – quick actions for discovery, refresh, and group creation.
2. **Device Panel** – tree view of discovered devices with status, context menu, and device details.
3. **Notebook (right panel)** – tabs for Groups, Operations, and Settings.
4. **Status Bar** – shows connection state, operation progress, and device/group counts.

## Secure Key Management

Open **Settings → Keys** to configure key storage:

1. **Key Storage Type**
   - *Plain text (`keys.txt`)* – simple but not encrypted (legacy compatibility).
   - *Encrypted store (`keys.enc`)* – AES-256-GCM with PBKDF2 password derivation (recommended).

2. **Key Store Actions**
   - *Load Key Store* – open an existing `.enc` file (prompts for password).
   - *Create New Store* – generate a store with optional random key generation.
   - *Import from Plain Text* – convert `keys.txt` to encrypted storage.
   - *View / Export / Change Password* – inspect or maintain key store contents.

3. **No keys file**
   - When the configured keys file does not exist and no key store is loaded, an operation that needs keys stops with a message. `keys.txt.example` is never used in its place: its keys are public test vectors.

4. **Status Indicators**
   - Green check mark indicates an encrypted store is loaded and a temporary `.keys_temp.txt` export is available for workers.
   - Orange warning indicates plain text keys are in use.

## Device Discovery

Navigate to **Settings → Discovery** or use the toolbar:

- Configure PID range, timeout per device, and discovery key selector (Zero, Provisioning, Integrator).
- Optional: enable *“Establish keys after discovery”* and select the initial session key for sequential establishment. *Auto (installed keys)*, the default, reads each device's Key IDs and starts from the highest installed key; Zero, Provisioning or Integrator start every device there.
- The toolbar and **Settings → Discovery** show the same PID range, timeout and interface: a change in one is taken over by the other.

During discovery, progress is shown in the status bar. Discovered devices populate the Device panel with core/mapping version info and status codes.

## Sequential Key Establishment

From the **Operations → Bootstrap** tab:

1. Enter the participant ID.
2. Choose the initial session key (*Auto (installed keys)*, the default; Zero, Provisioning, Integrator).
3. Choose the key source:
   - *From file / key store* (default)
   - *Manual entry* (enter hex values)
   - *Generate random keys* (32-byte keys, 16-byte salts); see *Generated keys* below
4. Click **Bootstrap Device** to start sequential key establishment:
   - If starting from Zero, provisioning key/salt/id are written first, then integrator, then seed.
   - Each key is written in a new session authenticated by the previously written key.

Progress is reported per session, and detailed logs are available when running with `--debug`.

## Generated keys

When the keys come from *Generate random keys* (Bootstrap tab) or *Generate random* (Batch Operations tab), the GUI saves them before it writes anything, in a new file `keys_generated_<UTC time>.txt` next to the group configuration (`groups_config.json`), and shows its path. The file has the format of `keys.txt`; key sets the operation takes from the keys file as they are (for example the Provisioning Key of a batch bootstrap) are copied into it. The devices written can only be managed with these keys: keep the file, or import it into an encrypted key store, and select it under **Settings → Keys** for later operations on these devices. If the file cannot be written, nothing is written to the devices.

## Group Management

Use the **Groups** tab to:

- Create/delete groups with optional auto-generated keys.
- *Generate New Keys*: a group without keys gets a full set; a group with keys keeps its Integrator Key (the members hold it, and it is write-once) and gets a new Seed set, which *Distribute Keys* then writes.
- Add/remove devices (with optional factory reset on removal).
- Distribute or verify group keys.
- View member details and key status.

*Distribute Keys* reads each member's Key IDs first and writes in the session they allow: a member with the group's Integrator Key gets the Seed set in an Integrator Key session (this also finishes a member that got the Integrator Key but not the Seed Key in an earlier run, and rotates the Seed Key); a member with only a Provisioning Key gets the Integrator set and then the Seed set. A factory-fresh member (no Provisioning Key) or one with another Integrator Key is not written, and the result lists it with the reason: the first is provisioned with *Bootstrap* or *Provision discovered* (from the Device Claim Token, in a trusted environment), the second needs Reset to Default first.

Group operations rely on `group_manager.py` persistence (`groups_config.json` by default). To switch configs, use **Settings → Files**.

## Operations Tab Summary

| Operation        | Description                                                                 |
| ---------------- | --------------------------------------------------------------------------- |
| Bootstrap Device | Sequential key establishment with configurable initial key and key sources. |
| Factory Reset    | Reset to Default (7Fh): at the next start the device erases its Integrator and Seed sets and configuration; the Provisioning set stays. |
| Batch Bootstrap  | Manual batch helper (currently sequential).                                 |
| Batch Factory Reset | Resets every PID of the list, one after the other, in one operation.    |

An operation on several devices reports a failure when any of them failed, with the PIDs and the reasons.

## Logging & Diagnostics

- Launch with `--debug` to enable verbose logging across configurator, workers, and key store.
- **Settings → Connection → TX Delay (µs)** is the minimum gap between two frames the GUI sends.
- Logs include session establishment, key write steps, discovery progress, and errors.
- When using encrypted keys, temp exports are logged (`.keys_temp.txt`). Ensure the directory is secure and clean up when finished.

## Best Practices

- Always prefer encrypted key stores for production deployments.
- Use Zero-key establishment only for factory-fresh (uncommissioned) devices; otherwise, start with Provisioning or Integrator as appropriate. A Factory Reset keeps the Provisioning set, so such a device starts from Provisioning.
- Enable “Establish keys after discovery” only when scanning trusted networks to avoid unintended provisioning.
- Back up `groups_config.json` and encrypted key stores regularly using the CLI export/import tools.

Refer to `docs/key_management.md` for deeper details on sequential key establishment and key profiles.
