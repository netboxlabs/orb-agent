"""Tests for the NXOSSSHDriver subclass — VLAN-association coverage only."""

import json
import logging
from pathlib import Path

import pytest
from napalm.nxos_ssh.nxos_ssh import NXOSSSHDriver as NapalmNXOSSSHDriver

from custom_napalm import _part_number, nxos_ssh
from custom_napalm.nxos_ssh import NXOSSSHDriver, _json_document, classify_module_type_nexus_ssh
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeCLIDevice


@pytest.mark.parametrize("pid,name,expected", [
    ("N9K-SUP-A", "Slot 1", "supervisor"),
    ("N7K-SUP2E", "Slot 5", "supervisor"),
    ("N77-SUP2E", "Slot 1", "supervisor"),  # Nexus 7700 sup — form N77-, no K
    ("N77-SUP3E", "Slot 2", "supervisor"),
    ("N9K-X9736C-FX", "Slot 3", "linecard"),
    ("N9K-C9508-FM-E", "Slot 21", "linecard"),  # fabric → linecard
    ("QDD-400G-DR4-S", "Ethernet1/1", "transceiver"),  # optic (Bug 1 fix)
])
def test_classify_module_type_nexus_ssh(pid, name, expected):
    """SSH-path classifier must stay in sync with the NX-API duplicate."""
    assert classify_module_type_nexus_ssh(pid, name) == expected


class TestNXOSSSHDriver(BaseDriverTest):
    """Tests for the Cisco NX-OS-SSH custom driver."""

    driver_cls = NXOSSSHDriver
    fake_device_cls = FakeCLIDevice
    mock_data_root = Path(__file__).parent / "mock_data"

    def test_get_facts(self, scenario):
        """Skip: inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver."""
        pytest.skip("inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver")

    def test_get_interfaces(self, scenario):
        """Skip: inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver."""
        pytest.skip("inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver")

    def test_get_config(self, scenario):
        """Skip: inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver."""
        pytest.skip("inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver")

    def test_get_config_sanitized(self, scenario):
        """Skip: inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver."""
        pytest.skip("inherited from napalm.nxos_ssh.nxos_ssh.NXOSSSHDriver")

    def test_get_interfaces_vlans_names_match_get_interfaces(self) -> None:
        """
        Keys use the names napalm's get_interfaces() reports.

        NX-OS prints ``port-channel10`` in ``show interface switchport`` while
        napalm canonicalizes it to ``Port-channel10``; the interface VLAN
        mapping matches on exact names, so a raw key leaves the port-channel
        without its VLANs.
        """
        driver = self._build_driver(self.mock_data_root / "test_get_interfaces_vlans" / "port_channel")
        vlans = driver.get_interfaces_vlans()
        assert "Port-channel10" in vlans
        assert set(vlans) <= set(driver.get_interfaces())

    def test_get_interfaces_ip_names_match_get_interfaces(self) -> None:
        """
        Addresses are keyed by the names napalm's get_interfaces() reports.

        ``show ip interface vrf all`` prints ``loopback0``, ``mgmt0`` and
        ``port-channel20``; get_interfaces() reports ``Loopback0``,
        ``Management0`` and ``Port-channel20``. A raw key put the address on a
        second, lowercase interface instead of the real one.
        """
        driver = self._build_driver(self.mock_data_root / "test_get_interfaces_ip" / "routed")
        addresses = driver.get_interfaces_ip()
        assert set(addresses) <= set(driver.get_interfaces())
        assert addresses["Loopback0"] == {
            "ipv4": {"192.0.2.1": {"prefix_length": 32}},
            "ipv6": {"2001:db8::1": {"prefix_length": 128}},
        }
        assert addresses["Management0"]["ipv4"] == {"203.0.113.10": {"prefix_length": 24}}
        assert addresses["Port-channel20"]["ipv4"] == {"198.51.100.5": {"prefix_length": 30}}

    def test_get_network_instances_names_match_get_interfaces(self) -> None:
        """VRF members are keyed by the names napalm's get_interfaces() reports."""
        driver = self._build_driver(self.mock_data_root / "test_get_network_instances" / "routed")
        members = {
            name
            for instance in driver.get_network_instances().values()
            for name in instance["interfaces"]["interface"]
        }
        assert members == {"Loopback0", "Management0", "Ethernet1/1", "Port-channel20"}
        assert members <= set(driver.get_interfaces())

    def test_nxos_ssh_driver_exposes_get_modules(self) -> None:
        """get_modules() must exist on NXOSSSHDriver after this batch lands."""
        assert hasattr(NXOSSSHDriver, "get_modules")
        assert callable(getattr(NXOSSSHDriver, "get_modules"))


def test_json_preamble_is_warned_once_per_host_and_command(monkeypatch, caplog) -> None:
    """The lines NX-OS prints ahead of a ``| json`` reply are logged at WARNING once, then at DEBUG."""
    monkeypatch.setattr(nxos_ssh, "_preamble_warned", set())
    scenario = Path(__file__).parent / "mock_data" / "test_get_vlans" / "reply_with_preamble"
    driver = TestNXOSSSHDriver()._build_driver(scenario)

    with caplog.at_level(logging.DEBUG, logger="custom_napalm.nxos_ssh"):
        driver.get_vlans()
        driver.get_vlans()

    records = [record for record in caplog.records if "before the JSON" in record.getMessage()]
    assert [record.levelno for record in records] == [logging.WARNING, logging.DEBUG]
    assert "drbg_instantiate failed" in records[0].getMessage()


def test_reply_without_json_is_left_to_fail() -> None:
    """A reply with no JSON line is passed on unchanged, so napalm fails on it as before."""
    reply = "% Invalid command at '^' marker."
    assert _json_document(reply, "show vlan brief | json", "test-host") == reply


def test_reply_opening_with_a_blank_line_is_not_reported(monkeypatch, caplog) -> None:
    """A blank line ahead of the JSON is dropped without a word: ``json.loads`` always accepted it."""
    monkeypatch.setattr(nxos_ssh, "_preamble_warned", set())
    reply = '\n{"TABLE_vrf": {"ROW_vrf": []}}\n'

    with caplog.at_level(logging.DEBUG, logger="custom_napalm.nxos_ssh"):
        document = _json_document(reply, "show vrf detail | json", "test-host")

    assert json.loads(document) == {"TABLE_vrf": {"ROW_vrf": []}}
    assert [record for record in caplog.records if "before the JSON" in record.getMessage()] == []


def test_blank_lines_around_the_device_line_are_not_counted(monkeypatch, caplog) -> None:
    """Only skipped lines with text are counted and quoted in the warning."""
    monkeypatch.setattr(nxos_ssh, "_preamble_warned", set())
    reply = '\nSB: Permission denied. drbg_instantiate failed\n\n{"TABLE_vrf": {"ROW_vrf": []}}\n'

    with caplog.at_level(logging.DEBUG, logger="custom_napalm.nxos_ssh"):
        _json_document(reply, "show vrf detail | json", "test-host")

    [record] = [record for record in caplog.records if "before the JSON" in record.getMessage()]
    assert record.levelno == logging.WARNING
    assert "opens with 1 line before the JSON, skipped: SB: Permission denied. drbg_instantiate failed" in record.getMessage()


# ---------------------------------------------------------------------------
# chassis part number as the get_facts model
# ---------------------------------------------------------------------------

_FIXED_SWITCH_INVENTORY = """\
NAME: "Chassis",  DESCR: "Nexus9000 C93180YC-FX Chassis"
PID: N9K-C93180YC-FX     ,  VID: V04 ,  SN: FDO00000001

NAME: "Slot 1",  DESCR: "48x10/25G + 6x40/100G Ethernet Module"
PID: N9K-C93180YC-FX     ,  VID: V04 ,  SN: FDO00000001

NAME: "Fan 1",  DESCR: "Nexus9000 C93180YC-FX Chassis Fan Module"
PID: NXA-FAN-30CFM-B     ,  VID: N/A ,  SN: N/A
"""


def _part_number_driver(mock_dir: Path) -> NXOSSSHDriver:
    driver = object.__new__(NXOSSSHDriver)
    driver.hostname = "test-host"
    driver.device = FakeCLIDevice(mock_dir)
    return driver


def _write_inventory(tmp_path: Path, text: str) -> Path:
    (tmp_path / "show_inventory.txt").write_text(text, encoding="utf-8")
    return tmp_path


def test_chassis_part_number_from_a_fixed_switch(tmp_path):
    """The Chassis row's PID, with the quotes NX-OS prints around names removed."""
    mock_dir = _write_inventory(tmp_path, _FIXED_SWITCH_INVENTORY)
    assert _part_number_driver(mock_dir)._read_chassis_part_number() == "N9K-C93180YC-FX"


def test_chassis_part_number_from_a_modular_chassis():
    """A modular chassis answers with the chassis PID, not a slot's."""
    mock_dir = Path(__file__).parent / "mock_data" / "test_get_modules" / "fabric_modules"
    assert _part_number_driver(mock_dir)._read_chassis_part_number() == "N9K-C9508"


def test_chassis_part_number_none_without_a_chassis_row(tmp_path):
    """An inventory that lists no chassis is a stable answer: None."""
    mock_dir = _write_inventory(
        tmp_path,
        'NAME: "Slot 1",  DESCR: "Supervisor Module"\nPID: N9K-SUP-A     ,  VID: V01 ,  SN: FOC00000002\n',
    )
    assert _part_number_driver(mock_dir)._read_chassis_part_number() is None


def test_chassis_part_number_ignores_fex_chassis_rows(tmp_path):
    """A FEX's own chassis row is not the switch's: its N2K PID is never sent as the switch model."""
    mock_dir = _write_inventory(
        tmp_path,
        'NAME: "FEX 101 CHASSIS",  DESCR: "Fabric Extender Module: 48x1GE, 4x10GE Supervisor"\n'
        "PID: N2K-C2248TP-1GE     ,  VID: V03 ,  SN: SSI00000001\n",
    )
    assert _part_number_driver(mock_dir)._read_chassis_part_number() is None


def test_chassis_part_number_none_when_the_chassis_pid_is_blank(tmp_path):
    """A Chassis row without a PID reads as no part number."""
    mock_dir = _write_inventory(
        tmp_path,
        'NAME: "Chassis",  DESCR: "Nexus9000 C93180YC-FX Chassis"\nPID:      ,  VID: V04 ,  SN: FDO00000001\n',
    )
    assert _part_number_driver(mock_dir)._read_chassis_part_number() is None


_DENIED_REPLIES = [
    "% Permission denied for the role\n",
    "SB: Permission denied. ... drbg_instantiate failed\n% Permission denied for the role\n",
    "SB: Permission denied. ... drbg_instantiate failed\n  \n\n% Permission denied for the role\n",
]
_DENIED_IDS = ["denied", "denied-after-sb-preamble", "denied-after-blank-lines"]


@pytest.mark.parametrize("reply", _DENIED_REPLIES, ids=_DENIED_IDS)
def test_chassis_part_number_raises_naming_the_denial(tmp_path, reply):
    """A role denial is unreadable, and the reason names the CLI's own denial line."""
    mock_dir = _write_inventory(tmp_path, reply)
    with pytest.raises(ValueError, match="show inventory denied: % Permission denied for the role$"):
        _part_number_driver(mock_dir)._read_chassis_part_number()


@pytest.mark.parametrize(
    "reply", ["", "Unexpected banner text\n", "% Invalid command at '^' marker.\n"]
)
def test_chassis_part_number_raises_when_nothing_parses(tmp_path, reply):
    """An empty or unrecognised reply means the inventory was not read."""
    mock_dir = _write_inventory(tmp_path, reply)
    with pytest.raises(ValueError, match="show inventory"):
        _part_number_driver(mock_dir)._read_chassis_part_number()


def test_chassis_part_number_raises_when_the_command_fails(tmp_path, monkeypatch):
    """A session error propagates, as from any getter."""
    driver = _part_number_driver(tmp_path)

    def broken(*args, **kwargs):
        raise OSError("session closed")

    monkeypatch.setattr(driver, "_send_command", broken)
    with pytest.raises(OSError, match="session closed"):
        driver._read_chassis_part_number()


_REPORTED_FACTS = {"vendor": "Cisco", "model": "Nexus9000 C93180YC-FX Chassis", "serial_number": "FDO00000001"}


def _facts_driver(monkeypatch, mock_dir: Path, hostname: str = "test-host") -> NXOSSSHDriver:
    """A driver whose NAPALM facts are fixed, so only the model override is exercised."""
    monkeypatch.setattr(NapalmNXOSSSHDriver, "get_facts", lambda self: dict(_REPORTED_FACTS))
    driver = _part_number_driver(mock_dir)
    driver.hostname = hostname
    return driver


def test_get_facts_sends_the_chassis_part_number_as_the_model(tmp_path, monkeypatch):
    """The model is the Chassis PID that catalog device types carry; the other facts are NAPALM's."""
    facts = _facts_driver(monkeypatch, _write_inventory(tmp_path, _FIXED_SWITCH_INVENTORY)).get_facts()
    assert facts == {**_REPORTED_FACTS, "model": "N9K-C93180YC-FX"}


@pytest.mark.parametrize("reply", _DENIED_REPLIES, ids=_DENIED_IDS)
def test_get_facts_keeps_the_reported_model_when_the_role_is_denied(tmp_path, monkeypatch, caplog, reply):
    """A denied inventory keeps the reported model, warned once per host rather than every run."""
    monkeypatch.setattr(_part_number, "_warned", set())
    mock_dir = _write_inventory(tmp_path, reply)
    first = _facts_driver(monkeypatch, mock_dir, "sw-a")
    second = _facts_driver(monkeypatch, mock_dir, "sw-b")
    with caplog.at_level(logging.WARNING, logger="custom_napalm._part_number"):
        for driver in (first, second, first, second):
            assert driver.get_facts()["model"] == "Nexus9000 C93180YC-FX Chassis"
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2, "warn once per host, not every run"
    assert ["sw-a" in warnings[0], "sw-b" in warnings[1]] == [True, True]
    assert all("% Permission denied for the role" in w for w in warnings)


@pytest.mark.parametrize("reply", ["", "% Invalid command at '^' marker.\n"], ids=["empty", "invalid"])
def test_get_facts_keeps_the_reported_model_when_nothing_parses(tmp_path, monkeypatch, reply):
    """An unreadable inventory keeps the reported model rather than failing discovery."""
    monkeypatch.setattr(_part_number, "_warned", set())
    driver = _facts_driver(monkeypatch, _write_inventory(tmp_path, reply))
    assert driver.get_facts()["model"] == "Nexus9000 C93180YC-FX Chassis"


def test_get_facts_propagates_session_errors(tmp_path, monkeypatch):
    """A session error fails get_facts, as from any getter."""
    driver = _facts_driver(monkeypatch, tmp_path)

    def broken(*args, **kwargs):
        raise OSError("session closed")

    monkeypatch.setattr(driver, "_send_command", broken)
    with pytest.raises(OSError, match="session closed"):
        driver.get_facts()
