"""Unit tests for custom_napalm.cumulus_linux.CumulusDriver."""

import logging
from pathlib import Path

from custom_napalm.cumulus_linux import CumulusDriver
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeCLIDevice


class TestCumulusDriver(BaseDriverTest):
    """Unit tests for CumulusDriver using file-based CLI mocks."""

    driver_cls = CumulusDriver
    fake_device_cls = FakeCLIDevice
    mock_data_root = Path(__file__).parent / "mock_data"

    def test_shared_addresses_are_logged(self, caplog) -> None:
        """The log names the shared addresses left out, and no interface that has none."""
        driver = self._build_driver(self._mock_dir("test_get_interfaces_ip", "vrr"))
        with caplog.at_level(logging.INFO, logger="custom_napalm.cumulus_linux"):
            driver.get_interfaces_ip()
        assert [record.getMessage() for record in caplog.records] == [
            "vlan20-v0: not emitting 203.0.113.1, 2001:db8:20::1, shared between routers by VRRP or VRR",
            "vlan20-v1: not emitting 203.0.113.60, shared between routers by VRRP or VRR",
            "bridge-30-v0: not emitting 203.0.113.65, shared between routers by VRRP or VRR",
            "vlan20-v2: not emitting 203.0.113.61, shared between routers by VRRP or VRR",
        ]
