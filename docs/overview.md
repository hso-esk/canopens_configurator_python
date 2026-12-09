# SPsec Configurator Overview

This document provides a high-level overview of the SPsec Configurator project. The toolset manages secure provisioning, group management, and diagnostics for CANopen(SPsec) devices on Linux using SocketCAN.

## Project Goals

- Provide a Python implementation of the CANopen SPsec configurator.
- Extend the configurator with secure group management, device discovery, and GUI.
- Support both CLI-based automation and interactive workflows.

## Components

| Component         | Path                                                 | Description                                                                                      |
| ----------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| CLI entry points  | `src/spsec_configurator/cli/main.py`, `spsec_cli.py` | Provide scripting and automation interfaces for device management.                               |
| Core configurator | `src/spsec_configurator/core/`                       | Implement the SPsec session handling, register reads/writes, and cryptographic helpers.          |
| Group management  | `src/spsec_configurator/core/group_*.py`             | Manage logical groups, key distribution, and persistence.                                        |
| Secure key store  | `src/spsec_configurator/core/secure_keys.py`         | AES-256-GCM encrypted key storage with PBKDF2 password derivation.                               |
| GUI               | `src/spsec_configurator/gui/`                        | Tkinter application providing dashboards for devices, groups, operations, and configuration.     |
| Documentation     | `docs/`                                              | Detailed guides for GUI usage, CLI usage, and key management.                                    |

## Feature Summary

- **Secure Sessions:** All configurator sessions use SPsec with HKDF-derived session keys and AEAD message protection (AES-GCM by default; ChaCha20-Poly1305 and ASCON-128 are selectable).
- **Group Management:** Create, delete, and update device groups with automatic provisioning and key distribution.
- **Factory Reset & Bootstrap:** Reset to Default (7Fh) erases a device's Integrator and Seed sets and its configuration (the Provisioning set stays); bootstrap then provisions it again with integrator/seed keys.
- **Sequential Key Establishment:** Write provisioning, integrator, and seed keys in sequence, each using a new session authenticated by the previously written key.
- **Secure Key Store:** Password-protected, AES-256 encrypted key store with optional plain-text import/export for interoperability.
- **Device Discovery:** Scan PID ranges with selectable session key (Zero, Provisioning, Integrator) and optional post-discovery key establishment.
- **GUI Enhancements:** Interactive dashboards, secure key workflows, discovery controls, and operations panel with random key generation.

## Code Organization

```
canopens_configurator_python/
├── docs/                             # Detailed user/developer documentation
├── external/                         # wolfSSL / MbedTLS submodules (optional crypto backends)
├── src/                              # Source code
│   └── spsec_configurator/        # Root package
│       ├── core/                     # Shared business logic and crypto
│       ├── cli/                      # CLI tools and entry points
│       └── gui/                      # Tkinter GUI application
├── spsec_cli.py                   # CLI wrapper script
├── spsec_gui.py                   # GUI wrapper script
├── spsec_timesync.py                 # Time Sync wrapper script
├── tests/                            # Unit tests (python -m unittest discover -s tests)
├── setup_env.sh                      # Creates .venv and installs the package
├── build_deps.sh                     # Builds the optional wolfSSL / MbedTLS backend
├── setup.py                          # Package installation script
├── requirements.txt                  # Python dependencies
└── README.md                         # Quick-start instructions
```

## Runtime Requirements

- Linux with SocketCAN support (`vcan0`, `can0`, etc.).
- Python 3.9+
- Dependencies listed in `requirements.txt`:
  - `python-can`
  - `cryptography`
  - `pycryptodome`
  - `pyserial`

## Next Steps

- Review the GUI usage guide (`docs/gui_usage.md`) for interactive workflows.
- Review `docs/key_management.md` for secure key storage, sequential establishment, and integration guidance.
- Use `docs/cli_reference.md` for scripting and automation scenarios.
