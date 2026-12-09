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

"""Group key distribution against the session key policy (ADR 0009): the Seed set
is written in a session on the Integrator Key just written, a member left with
the Integrator Key but no Seed Key is finished on the next run, a factory-fresh
member is refused, and a failed member is reported as a failure."""

import secrets
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from spsec_configurator.core import configurator as C
from spsec_configurator.core import group_operations as G
from spsec_configurator.core.device_discovery import DiscoveredDevice
from spsec_configurator.core.group_manager import GroupKeys, GroupManager
from spsec_configurator.core.keys import communication_keys_init, generate_key_id, key_id_for, spseckey_new, spsecsalt_new
from spsec_configurator.core.spsec_definitions import (
    KEY_LEN,
    SALT_LEN,
    SPSEC_KEY_SELECTOR_INTEGRATOR_KEY,
    SPSEC_KEY_SELECTOR_PROVISIONING_KEY,
    SPSEC_REG_SEED_KEY,
)


def _keys() -> GroupKeys:
    return GroupKeys(
        integrator_key=secrets.token_bytes(KEY_LEN), integrator_salt=secrets.token_bytes(SALT_LEN),
        integrator_key_id=generate_key_id(),
        seed_key=secrets.token_bytes(KEY_LEN), seed_salt=secrets.token_bytes(SALT_LEN),
        seed_key_id=generate_key_id(),
    )


def _cfg_with_keys_file_keys():
    """A Configurator stand-in holding other Provisioning and Integrator keys, as a keys file does."""
    comm = communication_keys_init()
    for idx in (1, 2):
        comm.spsec_keys[idx] = spseckey_new(idx, secrets.token_bytes(KEY_LEN))
        comm.spsec_salt[idx] = spsecsalt_new(secrets.token_bytes(SALT_LEN))
    return SimpleNamespace(comm_keys=comm)


class BootstrapSessionKeys(unittest.TestCase):
    """configurator_bootstrap_device opens the Seed session on the new Integrator Key."""

    def test_seed_session_runs_on_the_integrator_key_just_written(self):
        cfg = _cfg_with_keys_file_keys()
        keys = _keys()
        sessions, writes = [], []

        def start(cfg_, pid, selector, timeout):
            idx = {SPSEC_KEY_SELECTOR_PROVISIONING_KEY: 1, SPSEC_KEY_SELECTOR_INTEGRATOR_KEY: 2}[selector]
            sessions.append((selector, bytes(cfg_.comm_keys.spsec_keys[idx].key)))
            return 0

        with patch.object(C, "configurator_start_session", side_effect=start), \
             patch.object(C, "configurator_write_register",
                          side_effect=lambda c, pid, reg, val, n: writes.append(reg) or 0), \
             patch.object(C, "configurator_read_register", return_value=0), \
             patch.object(C, "configurator_terminate_session"):
            ret = C.configurator_bootstrap_device(
                cfg, 5, keys.integrator_key, keys.integrator_salt, keys.integrator_key_id,
                keys.seed_key, keys.seed_salt, keys.seed_key_id)

        self.assertEqual(ret, 0)
        self.assertEqual([s for s, _ in sessions], [SPSEC_KEY_SELECTOR_PROVISIONING_KEY, SPSEC_KEY_SELECTOR_INTEGRATOR_KEY])
        self.assertEqual(sessions[1][1], keys.integrator_key, "the keys file's Integrator key opened the Seed session")
        self.assertIn(SPSEC_REG_SEED_KEY, writes)
        self.assertEqual(cfg.comm_keys.spsec_keys[2].key_id, keys.integrator_key_id)


class ProvisionMember(unittest.TestCase):
    """provision_member_with_group_keys picks the session from the installed Key IDs."""

    def setUp(self):
        self.keys = _keys()
        self.cfg = _cfg_with_keys_file_keys()
        self.bootstrap = patch.object(G, "configurator_bootstrap_device", return_value=0).start()
        self.ladder = patch.object(G, "configurator_establish_keys_sequential", return_value=0).start()
        self.addCleanup(patch.stopall)

    def _member(self, **ids):
        return patch.object(G, "discover_device", return_value=None if ids.get("silent") else
                            DiscoveredDevice(participant_id=5, reachable=True,
                                             provisioning_key_id=ids.get("p", 0xFFFFFFFF),
                                             integrator_key_id=ids.get("i", 0xFFFFFFFF),
                                             seed_key_id=ids.get("s", 0xFFFFFFFF)))

    def test_provisioning_key_only_is_bootstrapped(self):
        with self._member(p=7):
            self.assertEqual(G.provision_member_with_group_keys(self.cfg, 5, self.keys), 0)
        self.bootstrap.assert_called_once()
        self.ladder.assert_not_called()

    def test_integrator_without_seed_gets_the_seed_set_in_an_integrator_session(self):
        """The retry path: a member that took the Integrator set but not the Seed set."""
        with self._member(p=7, i=self.keys.integrator_key_id):
            self.assertEqual(G.provision_member_with_group_keys(self.cfg, 5, self.keys), 0)
        self.bootstrap.assert_not_called()
        args, kwargs = self.ladder.call_args
        self.assertEqual(args[2], SPSEC_KEY_SELECTOR_INTEGRATOR_KEY)
        self.assertEqual(kwargs["integrator_key"], self.keys.integrator_key)
        self.assertEqual(kwargs["seed_key"], self.keys.seed_key)
        self.assertEqual(kwargs["seed_key_id"], self.keys.seed_key_id)

    def test_operating_member_gets_the_seed_set_in_an_integrator_session(self):
        """Secure or Warning refuse the Device Claim Token handshake."""
        with self._member(silent=True):
            self.assertEqual(G.provision_member_with_group_keys(self.cfg, 5, self.keys), 0)
        self.assertEqual(self.ladder.call_args[0][2], SPSEC_KEY_SELECTOR_INTEGRATOR_KEY)

    def test_factory_fresh_member_is_refused(self):
        with self._member():
            self.assertEqual(G.provision_member_with_group_keys(self.cfg, 5, self.keys), G.NO_PROVISIONING_KEY)
        self.bootstrap.assert_not_called()
        self.ladder.assert_not_called()

    def test_member_with_another_integrator_key_is_refused(self):
        with self._member(p=7, i=self.keys.integrator_key_id ^ 1):
            self.assertEqual(G.provision_member_with_group_keys(self.cfg, 5, self.keys), G.OTHER_INTEGRATOR_KEY)
        self.bootstrap.assert_not_called()
        self.ladder.assert_not_called()

    def test_the_reasons_are_explained(self):
        self.assertIn("Provisioning Key", G.DISTRIBUTE_ERRORS[G.NO_PROVISIONING_KEY])
        self.assertIn("Reset to Default", G.DISTRIBUTE_ERRORS[G.OTHER_INTEGRATOR_KEY])


class DistributeResults(unittest.TestCase):
    """distribute_group_keys reports each member's code, and the worker a failure as one."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.config = f"{self._dir.name}/groups.json"
        gm = GroupManager(self.config)
        gm.create_group(1, "g")
        gm.set_group_keys(1, _keys())
        for pid in (5, 6):
            gm.add_device_to_group(1, pid)
        self.gm = gm

    def test_member_codes(self):
        codes = {}
        with patch.object(G, "provision_member_with_group_keys", side_effect=lambda c, pid, k: 0 if pid == 5 else -10):
            self.assertEqual(G.distribute_group_keys(object(), self.gm, 1, codes), -4)
        self.assertEqual(codes, {5: 0, 6: -10})

    def test_worker_reports_failed_members(self):
        from spsec_configurator.gui.workers import KeyDistributionWorker
        with patch.object(C, "configurator_init", return_value=SimpleNamespace(tx_delay_us=0)), \
             patch.object(C, "configurator_destroy"), \
             patch.object(G, "provision_member_with_group_keys", side_effect=lambda c, pid, k: 0 if pid == 5 else -10):
            result = KeyDistributionWorker("vcan0", "keys.txt", 1, self.config).do_work()
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["failed_pids"], [6])
        self.assertEqual(result["errors"], {6: -10})
        self.assertEqual(result["successful"], 1)
        self.assertLess(result["result_code"], 0)


class KeyIds(unittest.TestCase):
    """REQ-CFG-006: one Key ID per key, not 1/2/3 for the three slots."""

    def test_key_id_is_per_key(self):
        a, b = secrets.token_bytes(KEY_LEN), secrets.token_bytes(KEY_LEN)
        self.assertEqual(key_id_for(a), key_id_for(a))
        self.assertNotEqual(key_id_for(a), key_id_for(b))
        for key in (a, b, bytes(KEY_LEN)):
            self.assertTrue(1 <= key_id_for(key) <= 0xFFFFFFFE)

    def test_configurator_init_gives_the_keys_their_ids(self):
        with tempfile.TemporaryDirectory() as d:
            path = f"{d}/keys.txt"
            keys = {name: secrets.token_bytes(KEY_LEN) for name in ("provisioning_key", "integrator_key", "seed_key")}
            with open(path, "w") as f:
                for name, value in keys.items():
                    f.write(f"{name}:{value.hex()}\n{name[:-4]}_salt:{secrets.token_bytes(SALT_LEN).hex()}\n")
            with patch.object(C, "can_channel_init", return_value=None):
                cfg = C.configurator_init("vcan0", path)
        ids = [cfg.comm_keys.spsec_keys[i].key_id for i in (1, 2, 3)]
        self.assertEqual(ids, [key_id_for(keys[n]) for n in ("provisioning_key", "integrator_key", "seed_key")])
        self.assertEqual(len(set(ids)), 3)

    def test_encrypted_key_store_is_refused_with_a_hint(self):
        with tempfile.TemporaryDirectory() as d:
            path = f"{d}/keys.enc"
            with open(path, "wb") as f:
                f.write(C.ENCRYPTED_KEY_STORE_MAGIC + b"\x01rest")
            with patch.object(C, "can_channel_init") as can:
                with self.assertRaises(ValueError) as err:
                    C.configurator_init("vcan0", path)
            can.assert_not_called()
        self.assertIn("spsec-keys export", str(err.exception))


if __name__ == "__main__":
    unittest.main()
