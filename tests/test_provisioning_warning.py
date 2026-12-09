"""ADR 0010: writing the Provisioning Key in a Device Claim Token session is said out loud, once per run."""
import unittest
from types import SimpleNamespace
from unittest import mock

from spsec_configurator.core import configurator as C
from spsec_configurator.core.spsec_definitions import (
    SPSEC_KEY_SELECTOR_INTEGRATOR_KEY,
    SPSEC_KEY_SELECTOR_PROVISIONING_KEY,
    SPSEC_KEY_SELECTOR_SEED_KEY,
    SPSEC_KEY_SELECTOR_ZERO_KEY,
)


def session_on(selector):
    return SimpleNamespace(session_auth_tag_data=SimpleNamespace(key_selector=[selector, 0xFF, 0xFF, 0xFF]))


class ProvisioningWarning(unittest.TestCase):
    def setUp(self):
        C._warned_in_band_provisioning = False
        patcher = mock.patch.object(C, "log_warning")
        self.warning = patcher.start()
        self.addCleanup(patcher.stop)

    def test_warns_in_a_device_claim_token_session(self):
        C._warn_in_band_provisioning(session_on(SPSEC_KEY_SELECTOR_ZERO_KEY), SPSEC_KEY_SELECTOR_PROVISIONING_KEY)
        self.warning.assert_called_once()
        self.assertIn("trusted environment", self.warning.call_args[0][1])

    def test_once_per_run(self):
        for _ in range(3):
            C._warn_in_band_provisioning(session_on(SPSEC_KEY_SELECTOR_ZERO_KEY), SPSEC_KEY_SELECTOR_PROVISIONING_KEY)
        self.warning.assert_called_once()

    def test_silent_for_the_other_keys_and_sessions(self):
        C._warn_in_band_provisioning(session_on(SPSEC_KEY_SELECTOR_PROVISIONING_KEY), SPSEC_KEY_SELECTOR_INTEGRATOR_KEY)
        C._warn_in_band_provisioning(session_on(SPSEC_KEY_SELECTOR_INTEGRATOR_KEY), SPSEC_KEY_SELECTOR_SEED_KEY)
        self.warning.assert_not_called()


if __name__ == "__main__":
    unittest.main()
