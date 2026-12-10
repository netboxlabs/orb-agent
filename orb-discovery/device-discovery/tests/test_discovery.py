#!/usr/bin/env python
# Copyright 2024 NetBox Labs Inc
"""NetBox Labs - Discovery Unit Tests."""

import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from jnpr.junos.exception import ConnectAuthError as JunosConnectAuthError
from jnpr.junos.exception import ConnectTimeoutError as JunosConnectTimeoutError
from napalm.base.base import NetworkDriver
from napalm.base.exceptions import ConnectionException
from napalm.nxapi_plumbing.errors import NXAPIAuthError
from ncclient.transport.errors import AuthenticationError as NetconfAuthenticationError
from netmiko.exceptions import NetmikoAuthenticationException

from device_discovery.discovery import (
    _DRIVER_MISMATCH_MARKERS,
    _default_discovery_drivers,
    custom_napalm_driver_list,
    discover_device_driver,
    napalm_driver_list,
    set_napalm_logs_level,
    supported_drivers,
    walk_napalm_packages,
)


@pytest.fixture
def mock_get_network_driver():
    """Mock the get_network_driver function from napalm."""
    with patch("device_discovery.discovery.get_network_driver") as mock:
        yield mock


@pytest.fixture
def mock_packages_distributions():
    """Mock the importlib.metadata.packages_distributions function."""
    with patch("device_discovery.discovery.packages_distributions") as mock:
        yield mock


@pytest.fixture
def mock_loggers():
    """Mock the logging.getLogger function for various loggers."""
    with patch("device_discovery.discovery.logging.getLogger") as mock:
        yield mock


@pytest.fixture
def mock_import_module():
    """Fixture to mock import_module."""
    with patch("device_discovery.discovery.import_module") as mock_import:
        yield mock_import


@pytest.fixture
def mock_walk_packages():
    """Fixture to mock walk_packages."""
    with patch("device_discovery.discovery.walk_packages") as mock_import:
        yield mock_import


def test_discover_device_driver_success(mock_get_network_driver):
    """
    Test successful discovery of a NAPALM driver.

    Args:
    ----
        mock_get_network_driver: Mocked get_network_driver function.

    """
    mock_driver_instance = MagicMock()
    mock_driver_instance.get_facts.return_value = {"serial_number": "ABC123"}

    mock_get_network_driver.side_effect = [
        MagicMock(return_value=mock_driver_instance)
    ] * len(supported_drivers)

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)
    assert driver in supported_drivers, "Expected one of the supported drivers"


def test_discover_device_driver_no_serial_number(mock_get_network_driver):
    """
    Test discovery when no serial number is found.

    Args:
    ----
        mock_get_network_driver: Mocked get_network_driver function.

    """

    def side_effect():
        mock_driver_instance = MagicMock()
        mock_driver_instance.get_facts.return_value = {"serial_number": "Unknown"}
        return mock_driver_instance

    mock_get_network_driver.side_effect = side_effect

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)
    assert driver is None, "Expected no driver to be found"


def test_discover_device_driver_exception(mock_get_network_driver):
    """
    Test discovery when exceptions are raised.

    Args:
    ----
        mock_get_network_driver: Mocked get_network_driver function.

    """
    mock_get_network_driver.side_effect = Exception("Connection failed")

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)
    assert driver is None, "Expected no driver to be found due to exception"


def test_discover_device_driver_mixed_results(mock_get_network_driver):
    """
    Test discovery with mixed results from drivers.

    Args:
    ----
        mock_get_network_driver: Mocked get_network_driver function.

    """

    def side_effect(driver_name):
        if driver_name == "nxos":
            mock_driver_instance = MagicMock()
            mock_driver_instance.get_facts.return_value = {"serial_number": "ABC123"}
            return mock_driver_instance
        raise Exception("Connection failed")

    mock_get_network_driver.side_effect = side_effect

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)
    assert driver == "nxos", "Expected the 'ios' driver to be found"


def _make_driver_mock(mock_get_network_driver, facts: dict):
    """
    Configure mock_get_network_driver so device.get_facts() returns facts.

    The call chain in discover_device_driver is:
      np_driver = get_network_driver(name)   → class mock
      device = np_driver(host, ...)          → instance mock, opened and closed explicitly
      device_info = device.get_facts()
    """
    mock_class = MagicMock()
    mock_class.return_value.get_facts.return_value = facts
    mock_get_network_driver.return_value = mock_class


@pytest.mark.parametrize(
    "hostname,fqdn,marker",
    [
        ("% Invalid", "", "%"),
        ("", "^ bad fqdn", "^"),
        ("Invalid input detected", "", "Invalid input"),
        ("", "prefix-Invalid input-suffix", "Invalid input"),
    ],
)
def test_discover_device_driver_mismatch_marker_in_facts(
    mock_get_network_driver, hostname, fqdn, marker
):
    """Test that a driver is skipped when device facts contain a mismatch marker."""
    _make_driver_mock(mock_get_network_driver, {
        "serial_number": "ABC123",
        "hostname": hostname,
        "fqdn": fqdn,
    })

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)
    assert driver is None, f"Expected no driver when '{marker}' marker is in facts"


def test_discover_device_driver_mismatch_marker_falls_through_to_valid_driver(
    mock_get_network_driver,
):
    """Test that discovery succeeds on a later driver when an earlier one returns mismatch markers."""

    def side_effect(driver_name):
        mock_class = MagicMock()
        if driver_name == "eos":
            facts = {"serial_number": "ABC123", "hostname": "% invalid", "fqdn": ""}
        else:
            facts = {"serial_number": "ABC123", "hostname": "real-device", "fqdn": "real-device.example.com"}
        mock_class.return_value.get_facts.return_value = facts
        return mock_class

    mock_get_network_driver.side_effect = side_effect

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)
    assert driver is not None
    assert driver != "eos"


def test_driver_mismatch_markers_constant():
    """Test that _DRIVER_MISMATCH_MARKERS contains the expected markers."""
    assert "%" in _DRIVER_MISMATCH_MARKERS
    assert "^" in _DRIVER_MISMATCH_MARKERS
    assert "Invalid input" in _DRIVER_MISMATCH_MARKERS


def test_napalm_driver_list(mock_packages_distributions, mock_import_module):
    """
    Test the napalm_driver_list function to ensure it correctly lists available NAPALM drivers.

    Args:
    ----
        mock_packages_distributions: Mocked importlib.metadata.packages_distributions function.
        mock_import_module: Mocked import_module function.

    """
    mock_distributions = [
        "napalm_srl",
        "napalm_fake_driver",
    ]

    class MockDriver(NetworkDriver):
        pass

    mock_module = MagicMock()
    setattr(mock_module, "MockDriver", MockDriver)
    mock_import_module.return_value = mock_module

    mock_packages_distributions.return_value = mock_distributions

    expected_drivers = [
        "eos",
        "ios",
        "iosxr",
        "iosxr_netconf",
        "junos",
        "nxos",
        "nxos_ssh",
        "srl",
        "fake_driver",
    ]
    drivers = napalm_driver_list()
    assert drivers == expected_drivers, f"Expected {expected_drivers}, got {drivers}"


def test_napalm_driver_list_error(mock_packages_distributions, mock_import_module):
    """
    Test the napalm_driver_list function when an error occurs during driver import.

    Args:
    ----
        mock_packages_distributions: Mocked importlib.metadata.packages_distributions function.
        mock_import_module: Mocked import_module function.

    """
    mock_distributions = [
        "napalm_srl",
    ]

    mock_import_module.side_effect = Exception("Import failed")
    mock_packages_distributions.return_value = mock_distributions
    expected_drivers = ["eos", "ios", "iosxr", "iosxr_netconf", "junos", "nxos", "nxos_ssh"]

    with patch("device_discovery.discovery.logger") as mock_logger:
        drivers = napalm_driver_list()
        mock_logger.error.assert_called_once_with(
            f"Error importing module {mock_distributions[0]}: Import failed"
        )
        assert (
            drivers == expected_drivers
        ), f"Expected {expected_drivers}, got {drivers}"


def test_napalm_driver_list_nested(mock_packages_distributions, mock_import_module):
    """
    Test the napalm_driver_list function when a driver is found in a nested module.

    Args:
    ----
        mock_packages_distributions: Mocked importlib.metadata.packages_distributions function.
        mock_import_module: Mocked import_module function.

    """
    mock_distributions = [
        "napalm_srl",
    ]

    mock_module = MagicMock()
    mock_import_module.return_value = mock_module

    mock_packages_distributions.return_value = mock_distributions

    expected_drivers = ["ios", "eos", "junos", "nxos", "srl.nested"]

    with patch(
        "device_discovery.discovery.walk_napalm_packages", return_value=expected_drivers
    ):
        drivers = napalm_driver_list()
        assert (
            drivers == expected_drivers
        ), f"Expected {expected_drivers}, got {drivers}"


def test_walk_napalm_packages_success(mock_import_module, mock_walk_packages):
    """
    Test walk_napalm_packages function with valid modules.

    Args:
    ----
        mock_import_module: Mocked import_module function.
        mock_walk_packages: Mocked walk_packages function.

    """

    class MockDriver(NetworkDriver):
        pass

    mock_module = MagicMock()
    setattr(mock_module, "MockDriver", MockDriver)
    mock_module.__path__ = ["mock/path"]
    mock_module.__name__ = "napalm_test"
    mock_package = MagicMock()
    mock_package.name = "napalm_test.test_driver"

    mock_import_module.return_value = mock_module
    mock_walk_packages.return_value = [mock_package]

    result = walk_napalm_packages(mock_module, "napalm_", ["ios"])
    assert result == ["ios", "test.test_driver"]


def test_walk_napalm_packages_no_drivers(mock_import_module, mock_walk_packages):
    """
    Test walk_napalm_packages function when no valid drivers are found.

    Args:
    ----
        mock_import_module: Mocked import_module function.
        mock_walk_packages: Mocked walk_packages function.

    """
    mock_module = MagicMock()
    mock_module.__path__ = ["mock/path"]
    mock_module.__name__ = "napalm"
    mock_package = MagicMock()
    mock_package.name = "napalm.invalid_driver"

    mock_import_module.return_value = MagicMock()
    mock_walk_packages.return_value = [mock_package]

    with patch("device_discovery.discovery.inspect.getmembers", return_value=[]):
        result = walk_napalm_packages(mock_module, "napalm.", [])
        assert result == [], f"Expected an empty list, got {result}"


def test_walk_napalm_packages_exception_handling(
    mock_import_module, mock_walk_packages
):
    """
    Test walk_napalm_packages function with exceptions during module import.

    Args:
    ----
        mock_import_module: Mocked import_module function.
        mock_walk_packages: Mocked walk_packages function.

    """
    mock_module = MagicMock()
    mock_module.__path__ = ["mock/path"]
    mock_module.__name__ = "napalm"
    mock_package = MagicMock()
    mock_package.name = "napalm.error_driver"

    mock_import_module.side_effect = Exception("Import failed")
    mock_walk_packages.return_value = [mock_package]

    with patch("device_discovery.discovery.logger") as mock_logger:
        result = walk_napalm_packages(mock_module, "napalm.", [])
        mock_logger.error.assert_called_once_with(
            f"Error importing module {mock_package.name}: Import failed"
        )
        assert result == [], f"Expected an empty list, got {result}"


def test_set_napalm_logs_level(mock_loggers):
    """
    Test setting the logging level for NAPALM and related libraries.

    Args:
    ----
        mock_loggers: Mocked loggers for various libraries.

    """
    set_napalm_logs_level(logging.DEBUG)

    for logger in mock_loggers.values():
        logger.setLevel.assert_called_once_with(logging.DEBUG)


def test_custom_napalm_driver_list(mock_import_module, mock_walk_packages):
    """Test that custom_napalm_driver_list discovers drivers from the custom_napalm package."""
    class MockVRPDriver(NetworkDriver):
        pass

    mock_module = MagicMock()
    mock_module.__path__ = ["custom_napalm"]
    mock_module.__name__ = "custom_napalm"
    setattr(mock_module, "MockVRPDriver", MockVRPDriver)

    mock_package = MagicMock()
    mock_package.name = "custom_napalm.vrp"

    mock_import_module.return_value = mock_module
    mock_walk_packages.return_value = [mock_package]

    result = custom_napalm_driver_list()

    mock_import_module.assert_any_call("custom_napalm")
    assert "vrp" in result


def test_supported_drivers_includes_custom_napalm():
    """Test that supported_drivers contains drivers from custom_napalm."""
    pytest.importorskip("custom_napalm")
    for driver in ("paloalto_panos", "paloalto_panos_ssh", "huawei_vrp"):
        assert driver in supported_drivers, f"Expected '{driver}' in supported_drivers"


def test_default_discovery_drivers_excludes_custom_napalm():
    """Test that _default_discovery_drivers does not include custom_napalm drivers."""
    pytest.importorskip("custom_napalm")
    for driver in ("paloalto_panos", "paloalto_panos_ssh", "huawei_vrp"):
        assert driver not in _default_discovery_drivers, (
            f"Custom driver '{driver}' must not appear in default auto-discovery pool"
        )


def test_supported_drivers_has_no_duplicates():
    """
    Names that exist in both native NAPALM and custom_napalm must appear once.

    The list is the union of two sources (`napalm_driver_list()` plus
    `custom_napalm_driver_list()`); without dedup, every name we override
    (eos, ios, nxos, junos, iosxr_netconf, nxos_ssh) shows up twice. NAPALM's
    lookup picks the custom override regardless, but the visible drivers list
    used by validators and the /api/v1/drivers endpoint should be clean.
    """
    duplicates = [d for d in set(supported_drivers) if supported_drivers.count(d) > 1]
    assert not duplicates, f"supported_drivers contains duplicates: {duplicates}"


def test_discover_device_driver_uses_provided_drivers(mock_get_network_driver):
    """discover_device_driver only tries drivers from the provided list."""
    _make_driver_mock(mock_get_network_driver, {
        "serial_number": "XYZ999",
        "hostname": "mydevice",
        "fqdn": "mydevice.local",
    })

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info, drivers=["panos"])
    assert driver == "panos"
    mock_get_network_driver.assert_called_once_with("panos")


def test_discover_device_driver_defaults_to_standard_napalm_only(mock_get_network_driver):
    """discover_device_driver defaults to standard NAPALM drivers only (no custom_napalm) when drivers=None."""
    _make_driver_mock(mock_get_network_driver, {
        "serial_number": "ABC123",
        "hostname": "host",
        "fqdn": "host.local",
    })

    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args={},
    )

    driver = discover_device_driver(info)  # no drivers= arg
    assert driver in _default_discovery_drivers
    # custom_napalm-ONLY drivers (not also in the standard NAPALM list) must not
    # be tried by default.  Drivers like 'eos' and 'ios' appear in both lists
    # because custom_napalm ships subclasses that override the upstream driver;
    # those are intentionally included in _default_discovery_drivers.
    custom_drivers = set(custom_napalm_driver_list())
    custom_only_drivers = custom_drivers - set(_default_discovery_drivers)
    for call in mock_get_network_driver.call_args_list:
        assert call.args[0] not in custom_only_drivers, (
            f"Custom driver '{call.args[0]}' was tried during default auto-discovery"
        )


def _fake_driver(received, serial, pops=()):
    """A driver class that records its optional_args and pops keys, as iosxr_netconf does."""

    class FakeDriver:
        def __init__(self, hostname, username, password, timeout, optional_args):
            received.append(dict(optional_args))
            for key in pops:
                optional_args.pop(key, None)

        def open(self):
            pass

        def close(self):
            pass

        def get_facts(self):
            return {"serial_number": serial, "hostname": "sw1", "fqdn": "sw1"}

    return FakeDriver


def test_discover_device_driver_gives_each_driver_its_own_optional_args(mock_get_network_driver):
    """A driver that pops keys must not take them from the next driver or the target."""
    original = {"port": 2222, "key_file": "/opt/orb/key", "ssh_config_file": "/opt/orb/ssh.conf"}
    info = SimpleNamespace(
        hostname="testhost",
        username="testuser",
        password="testpass",
        timeout=10,
        optional_args=dict(original),
    )
    first, second = [], []
    drivers = {
        "first": _fake_driver(first, "Unknown", pops=("port", "key_file", "ssh_config_file")),
        "second": _fake_driver(second, "ABC123"),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(info, drivers=["first", "second"]) == "second"
    assert second == [original]
    assert info.optional_args == original


def _scripted_driver(calls, name, outcomes):
    """A driver class whose successive logins follow outcomes: an exception to raise, or facts."""

    class ScriptedDriver:
        def __init__(self, hostname, username, password, timeout, optional_args):
            calls.append(name)
            self.outcome = outcomes.pop(0)

        def open(self):
            if isinstance(self.outcome, BaseException):
                raise self.outcome

        def close(self):
            pass

        def get_facts(self):
            return self.outcome

    return ScriptedDriver


_IOS_FACTS = {"serial_number": "ABC123", "hostname": "sw1", "fqdn": "sw1"}
_NOT_THIS_PLATFORM = {"serial_number": "Unknown", "hostname": "sw1", "fqdn": "sw1"}
_TARGET = SimpleNamespace(
    hostname="192.0.2.10", username="admin", password="invalid", timeout=10, optional_args={}
)


@pytest.mark.parametrize(
    "refusal",
    [
        NetmikoAuthenticationException("Authentication to device failed."),
        JunosConnectAuthError(SimpleNamespace(hostname="192.0.2.10", port=830)),
        NetconfAuthenticationError("refused"),
        NXAPIAuthError("Authentication failed: 401"),
    ],
)
def test_discover_device_driver_retries_a_refused_driver_once_the_credentials_work(
    mock_get_network_driver, refusal
):
    """A login refused for a moment is retried once another driver reads the device with the same account."""
    calls = []
    drivers = {
        "ios": _scripted_driver(calls, "ios", [refusal, _IOS_FACTS]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "nxos_ssh"]) == "ios"
    assert calls == ["ios", "nxos_ssh", "ios"]


def test_discover_device_driver_does_not_retry_when_every_login_is_refused(mock_get_network_driver):
    """Wrong credentials cost one refused login per driver, never more."""
    calls = []
    drivers = {
        name: _scripted_driver(calls, name, [NetmikoAuthenticationException("refused")])
        for name in ("ios", "nxos_ssh")
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "nxos_ssh"]) is None
    assert calls == ["ios", "nxos_ssh"]


def test_discover_device_driver_retries_only_refused_drivers(mock_get_network_driver):
    """A driver that failed for another reason is not tried again."""
    calls = []
    drivers = {
        "nxos": _scripted_driver(calls, "nxos", [ValueError("Extra data: line 1 column 5")]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["nxos", "nxos_ssh"]) is None
    assert calls == ["nxos", "nxos_ssh"]


def test_discover_device_driver_names_the_policy_on_one_line_per_record(
    mock_get_network_driver, caplog
):
    """Every discovery record names the policy and stays on one line: the agent splits stderr per line."""
    calls = []
    refusal = NetmikoAuthenticationException(
        "Authentication to device failed.\n\nCommon causes of this problem are:\n"
        "1. Invalid username and password"
    )
    drivers = {
        "ios": _scripted_driver(calls, "ios", [refusal, _IOS_FACTS]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    with caplog.at_level(logging.INFO, logger="device_discovery.discovery"):
        assert discover_device_driver(_TARGET, drivers=["ios", "nxos_ssh"], policy="policy1") == "ios"

    messages = [r.getMessage() for r in caplog.records if r.name == "device_discovery.discovery"]
    assert len(messages) >= 5
    assert all(m.startswith("Policy policy1, Hostname 192.0.2.10: ") for m in messages)
    assert all("\n" not in m for m in messages)


def test_discover_device_driver_counts_facts_read_before_the_refusal(mock_get_network_driver):
    """Facts read by an earlier driver also show the account works."""
    calls = []
    drivers = {
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
        "ios": _scripted_driver(calls, "ios", [NetmikoAuthenticationException("refused"), _IOS_FACTS]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["nxos_ssh", "ios"]) == "ios"
    assert calls == ["nxos_ssh", "ios", "ios"]


def test_discover_device_driver_does_not_count_a_session_that_read_nothing(mock_get_network_driver):
    """A driver that opens without logging in, then fails to read facts, does not prove the account."""

    class LazyDriver:
        """Opens without I/O, as paloalto_panos does, and fails on the first request."""

        def __init__(self, *args):
            calls.append("lazy")

        def open(self):
            pass

        def close(self):
            pass

        def get_facts(self):
            raise RuntimeError("URLError: reason: timed out")

    calls = []
    drivers = {
        "ios": _scripted_driver(calls, "ios", [NetmikoAuthenticationException("refused")]),
        "lazy": LazyDriver,
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "lazy"]) is None
    assert calls == ["ios", "lazy"]


def test_discover_device_driver_restores_the_library_log_levels(mock_get_network_driver):
    """Library loggers are silenced while drivers are tried, then follow the root level again."""
    loggers = [logging.getLogger(name) for name in ("napalm", "ncclient", "paramiko", "pyeapi")]
    saved = [lg.level for lg in loggers]
    root = logging.getLogger()
    saved_root = root.level
    root.setLevel(logging.INFO)
    calls = []
    mock_get_network_driver.side_effect = {
        "ios": _scripted_driver(calls, "ios", [_IOS_FACTS]),
        "eos": _scripted_driver(calls, "eos", [_NOT_THIS_PLATFORM]),
    }.__getitem__
    try:
        discover_device_driver(_TARGET, drivers=["ios"])
        assert [lg.level for lg in loggers] == [logging.INFO] * 4
        discover_device_driver(_TARGET, drivers=["eos"])
        assert [lg.level for lg in loggers] == [logging.INFO] * 4
    finally:
        root.setLevel(saved_root)
        for lg, level in zip(loggers, saved, strict=True):
            lg.setLevel(level)


def test_discover_device_driver_retries_a_refusal_the_driver_wrapped(mock_get_network_driver):
    """Iosxr and iosxr_netconf wrap a refused login in ConnectionException and fail to close; it still counts."""

    class WrappingDriver:
        """Raises a wrapped refusal on the first open, as iosxr does, then logs in."""

        attempts = 0

        def __init__(self, *args):
            calls.append("iosxr")

        def open(self):
            WrappingDriver.attempts += 1
            if WrappingDriver.attempts == 1:
                try:
                    raise NetmikoAuthenticationException("Authentication to device failed.")
                except NetmikoAuthenticationException as e:
                    raise ConnectionException("Cannot connect to 192.0.2.10") from e

        def close(self):
            if WrappingDriver.attempts == 1:
                raise AttributeError("'NoneType' object has no attribute 'close_session'")

        def get_facts(self):
            return _IOS_FACTS

    calls = []
    drivers = {"iosxr": WrappingDriver, "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM])}
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["iosxr", "nxos_ssh"]) == "iosxr"
    assert calls == ["iosxr", "nxos_ssh", "iosxr"]


class _RefusingNapalmDriver(NetworkDriver):
    """A real NAPALM driver class whose login is refused, as netmiko reports it."""

    def __init__(self, hostname, username, password, timeout=60, optional_args=None):
        pass

    def open(self):
        raise NetmikoAuthenticationException("Authentication to device failed.")

    def close(self):
        pass


def test_discover_device_driver_prints_nothing_to_stdout(mock_get_network_driver, capsys):
    """NAPALM's context manager prints a bug-report request for a refused login; discovery must not use it."""
    mock_get_network_driver.return_value = _RefusingNapalmDriver

    assert discover_device_driver(_TARGET, drivers=["ios"]) is None
    assert capsys.readouterr().out == ""


def test_discover_device_driver_keeps_a_match_whose_close_fails(mock_get_network_driver, caplog):
    """A driver that identified the device is kept when its session fails to close."""

    class CloseFails(NetworkDriver):
        def __init__(self, hostname, username, password, timeout=60, optional_args=None):
            pass

        def open(self):
            pass

        def close(self):
            raise RuntimeError("close-session timed out")

        def get_facts(self):
            return _IOS_FACTS

    mock_get_network_driver.return_value = CloseFails

    with caplog.at_level(logging.WARNING, logger="device_discovery.discovery"):
        assert discover_device_driver(_TARGET, drivers=["ios"], policy="policy1") == "ios"
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == [
        "Policy policy1, Hostname 192.0.2.10: 'ios' driver: Error closing the session: close-session timed out"
    ]


def test_discover_device_driver_names_the_host_without_line_breaks(mock_get_network_driver, caplog):
    """A line break in the target's hostname must not split a discovery line."""
    mock_get_network_driver.return_value = _RefusingNapalmDriver
    target = SimpleNamespace(
        hostname="192.0.2.\n10", username="admin", password="invalid", timeout=10, optional_args={}
    )

    with caplog.at_level(logging.INFO, logger="device_discovery.discovery"):
        discover_device_driver(target, drivers=["ios"], policy="policy1")

    messages = [r.getMessage() for r in caplog.records if r.name == "device_discovery.discovery"]
    assert messages
    assert all(m.startswith("Policy policy1, Hostname 192.0.2.10: ") for m in messages)


@pytest.mark.parametrize("explicit", [False, True])
def test_discover_device_driver_follows_how_a_driver_chained_the_refusal(mock_get_network_driver, explicit):
    """Drivers chain a wrapped refusal implicitly, as iosxr, iosxr_netconf and nxos do, or explicitly."""

    def refuse():
        try:
            raise NetmikoAuthenticationException("Authentication to device failed.")
        except NetmikoAuthenticationException as e:
            if explicit:
                raise ConnectionException("Cannot connect to 192.0.2.10") from e
            raise ConnectionException("Cannot connect to 192.0.2.10")  # noqa: B904

    try:
        refuse()
    except ConnectionException as wrapped:
        refusal = wrapped

    calls = []
    drivers = {
        "iosxr": _scripted_driver(calls, "iosxr", [refusal, _IOS_FACTS]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["iosxr", "nxos_ssh"]) == "iosxr"
    assert calls == ["iosxr", "nxos_ssh", "iosxr"]


def test_discover_device_driver_counts_cli_errors_as_facts_read(mock_get_network_driver):
    """nxos_ssh on an IOS device reads the error text as its hostname and no serial: the account still works."""
    calls = []
    nxos_ssh_on_ios = {"serial_number": "", "hostname": "% Invalid input detected at '^' marker.", "fqdn": ""}
    drivers = {
        "ios": _scripted_driver(calls, "ios", [NetmikoAuthenticationException("refused"), _IOS_FACTS]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [nxos_ssh_on_ios]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "nxos_ssh"]) == "ios"
    assert calls == ["ios", "nxos_ssh", "ios"]


def test_discover_device_driver_tries_a_refused_driver_only_once_more(mock_get_network_driver):
    """A driver refused again on its retry is not tried a third time."""
    calls = []
    refused = NetmikoAuthenticationException("refused")
    drivers = {
        "ios": _scripted_driver(calls, "ios", [refused, refused]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "nxos_ssh"]) is None
    assert calls == ["ios", "nxos_ssh", "ios"]


@pytest.mark.parametrize(
    "facts",
    [
        {"serial_number": None, "hostname": "sw1", "fqdn": "sw1"},
        {"serial_number": "", "hostname": "", "fqdn": ""},
        {"serial_number": "None", "hostname": "None", "fqdn": "None"},
    ],
)
def test_discover_device_driver_does_not_pick_facts_collection_refuses(mock_get_network_driver, facts):
    """Facts with no serial, or no name and no serial, read the device but do not identify it."""
    calls = []
    drivers = {
        "ios": _scripted_driver(calls, "ios", [NetmikoAuthenticationException("refused"), _IOS_FACTS]),
        "first": _scripted_driver(calls, "first", [facts]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "first"]) == "ios"
    assert calls == ["ios", "first", "ios"]


def test_discover_device_driver_names_an_error_with_an_empty_message(mock_get_network_driver, caplog):
    """Napalm's junos driver re-raises a PyEZ timeout with no message; the line names the timeout."""

    def timeout():
        try:
            raise JunosConnectTimeoutError(SimpleNamespace(hostname="192.0.2.10", port=830))
        except JunosConnectTimeoutError as cte:
            raise ConnectionException(cte.msg) from cte

    try:
        timeout()
    except ConnectionException as e:
        failure = e

    calls = []
    mock_get_network_driver.side_effect = {"junos": _scripted_driver(calls, "junos", [failure])}.__getitem__

    with caplog.at_level(logging.INFO, logger="device_discovery.discovery"):
        assert discover_device_driver(_TARGET, drivers=["junos"]) is None

    assert any(
        r.getMessage().endswith("Exception: ConnectionException: ConnectTimeoutError(192.0.2.10)")
        for r in caplog.records
    )


def test_discover_device_driver_ignores_a_refusal_suppressed_with_from_none(mock_get_network_driver):
    """A refusal the driver discarded with `from None` is not this failure's cause."""

    def unrelated_failure():
        try:
            raise NetmikoAuthenticationException("stale refusal")
        except NetmikoAuthenticationException:
            raise ConnectionException("Cannot connect to 192.0.2.10") from None

    try:
        unrelated_failure()
    except ConnectionException as e:
        failure = e

    calls = []
    drivers = {
        "ios": _scripted_driver(calls, "ios", [failure]),
        "nxos_ssh": _scripted_driver(calls, "nxos_ssh", [_NOT_THIS_PLATFORM]),
    }
    mock_get_network_driver.side_effect = drivers.__getitem__

    assert discover_device_driver(_TARGET, drivers=["ios", "nxos_ssh"]) is None
    assert calls == ["ios", "nxos_ssh"]


def test_set_napalm_logs_level_covers_the_part_number_helper(preserve_root_logging):
    """A driver probe must not warn that a device of another platform has no chassis part number."""
    set_napalm_logs_level(logging.CRITICAL)
    assert logging.getLogger("custom_napalm._part_number").level == logging.CRITICAL
