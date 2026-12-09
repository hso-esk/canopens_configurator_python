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

"""docs/cli_reference.md: every documented spsec_cli.py, group_cli and repeat_cli command
line is accepted by the parser; group_cli bootstrap writes one Key ID per key."""

import os
import re
import secrets
import shlex
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from spsec_configurator.cli import group_cli, main as cli_main, repeat_cli
from spsec_configurator.core import configurator as C
from spsec_configurator.core.keys import key_id_for

DOC = os.path.join(os.path.dirname(__file__), "..", "docs", "cli_reference.md")


class Parsed(Exception):
    """The command line parsed; the command itself is not run."""


def _documented(prefix):
    with open(DOC) as f:
        text = f.read()
    blocks = re.findall(r"```bash\n(.*?)```", text, re.S)
    return [shlex.split(line)[len(shlex.split(prefix)):] for block in blocks
            for line in block.splitlines() if line.startswith(prefix)]


class DocumentedCommandsParse(unittest.TestCase):

    def test_spsec_cli(self):
        lines = _documented("./spsec_cli.py")
        self.assertTrue(lines)
        for argv in lines:
            with self.subTest(argv=argv), patch.object(cli_main, "configurator_init", side_effect=Parsed):
                self.assertRaises(Parsed, cli_main.main, argv)
        with patch.object(cli_main, "configurator_init", side_effect=Parsed) as init:
            self.assertRaises(Parsed, cli_main.main, ["--keys-file", "k.txt", "-s", "2", "-p", "5", "-S"])
        self.assertEqual(init.call_args[0][1], "k.txt")

    def test_group_cli(self):
        lines = _documented("python -m spsec_configurator.cli.group_cli")
        self.assertGreater(len(lines), 8)
        handlers = {name: MagicMock(return_value=0) for name in dir(group_cli) if name.startswith("cmd_")}
        with patch.multiple(group_cli, GroupManager=MagicMock(), configure_logging=MagicMock(), **handlers):
            for argv in lines:
                with self.subTest(argv=argv):
                    self.assertEqual(group_cli.main(argv), 0)
        args = handlers["cmd_distribute_keys"].call_args[0][0]
        self.assertEqual(args.keys_file, "keys.txt")

    def test_repeat_cli(self):
        for argv in _documented("python -m spsec_configurator.cli.repeat_cli"):
            with self.subTest(argv=argv), patch.object(repeat_cli, "configurator_init", side_effect=Parsed), \
                 patch.object(repeat_cli, "configure_logging"), patch.object(repeat_cli, "_ensure_parent_dir"):
                self.assertRaises(Parsed, repeat_cli.main, argv)


class EncryptedStore(unittest.TestCase):
    """A .enc keys file is refused with the export hint, before anything else runs."""

    def test_group_cli_refuses_it(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keys.enc")
            with open(path, "wb") as f:
                f.write(C.ENCRYPTED_KEY_STORE_MAGIC + b"\x01rest")
            with patch.object(group_cli, "cmd_bootstrap") as bootstrap, \
                 patch.object(group_cli, "log_error") as error, patch.object(group_cli, "configure_logging"):
                self.assertEqual(group_cli.main(["-k", path, "bootstrap", "5"]), -1)
        bootstrap.assert_not_called()
        self.assertIn("spsec-keys export", error.call_args[0][3])


class BootstrapKeyIds(unittest.TestCase):
    """REQ-CFG-006: group_cli bootstrap no longer writes the fixed Key IDs 1 and 2."""

    def test_key_ids_come_from_the_keys(self):
        keys = {n: secrets.token_bytes(32) for n in ("integrator_key", "seed_key")}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keys.txt")
            with open(path, "w") as f:
                for name, value in keys.items():
                    f.write(f"{name}:{value.hex()}\n{name[:-4]}_salt:{secrets.token_bytes(16).hex()}\n")
            with patch.object(group_cli, "configurator_init", return_value=SimpleNamespace(tx_delay_us=0)), \
                 patch.object(group_cli, "configurator_destroy"), \
                 patch.object(C, "configurator_bootstrap_device", return_value=0) as bootstrap:
                args = SimpleNamespace(keys_file=path, interface="vcan0", tx_delay_us=0, pid=5)
                self.assertEqual(group_cli.cmd_bootstrap(args, MagicMock()), 0)
        call = bootstrap.call_args[0]
        self.assertEqual((call[4], call[7]), (key_id_for(keys["integrator_key"]), key_id_for(keys["seed_key"])))


if __name__ == "__main__":
    unittest.main()
