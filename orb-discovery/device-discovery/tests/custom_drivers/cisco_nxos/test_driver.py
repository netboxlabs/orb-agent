"""Tests for the NXOSDriver subclass — VLAN-association coverage only."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from napalm.nxos.nxos import NXOSDriver as NapalmNXOSDriver

from custom_napalm import _part_number
from custom_napalm.nxos import NXOSDriver, classify_module_type_nexus
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeJsonRpcDevice


@pytest.mark.parametrize("pid,name,expected", [
    ("N9K-SUP-A", "Slot 1", "supervisor"),
    ("N7K-SUP2E", "Slot 5", "supervisor"),
    ("N77-SUP2E", "Slot 1", "supervisor"),  # Nexus 7700 sup — form N77-, no K
    ("N77-SUP3E", "Slot 2", "supervisor"),
    ("N9K-X9736C-FX", "Slot 3", "linecard"),
    ("N9K-C9508-FM-E", "Slot 21", "linecard"),  # fabric → linecard
    ("QDD-400G-DR4-S", "Ethernet1/1", "transceiver"),  # optic (Bug 1 fix)
])
def test_classify_module_type_nexus(pid, name, expected):
    """Nexus PID classification incl. 7700 supervisors (N77-SUPxE)."""
    assert classify_module_type_nexus(pid, name) == expected


class TestNXOSDriver(BaseDriverTest):
    """Tests for the Cisco NX-OS custom driver."""

    driver_cls = NXOSDriver
    fake_device_cls = FakeJsonRpcDevice
    mock_data_root = Path(__file__).parent / "mock_data"

    def test_get_facts(self, scenario):
        """Skip: inherited from napalm.nxos.nxos.NXOSDriver."""
        pytest.skip("inherited from napalm.nxos.nxos.NXOSDriver")

    def test_get_interfaces(self, scenario):
        """Skip: inherited from napalm.nxos.nxos.NXOSDriver."""
        pytest.skip("inherited from napalm.nxos.nxos.NXOSDriver")

    def test_get_config(self, scenario):
        """Skip: inherited from napalm.nxos.nxos.NXOSDriver."""
        pytest.skip("inherited from napalm.nxos.nxos.NXOSDriver")

    def test_get_config_sanitized(self, scenario):
        """Skip: inherited from napalm.nxos.nxos.NXOSDriver."""
        pytest.skip("inherited from napalm.nxos.nxos.NXOSDriver")

    def test_get_vlans(self, scenario):
        """Skip: inherited from napalm.nxos.nxos.NXOSDriver."""
        pytest.skip("inherited from napalm.nxos.nxos.NXOSDriver")

    def test_nxos_driver_exposes_get_modules(self) -> None:
        """get_modules() must exist on NXOSDriver after this batch lands."""
        assert hasattr(NXOSDriver, "get_modules")
        assert callable(getattr(NXOSDriver, "get_modules"))


# ---------------------------------------------------------------------------
# chassis part number as the get_facts model
# ---------------------------------------------------------------------------


def _part_number_driver(mock_dir: Path) -> NXOSDriver:
    driver = object.__new__(NXOSDriver)
    driver.hostname = "test-host"
    driver.device = FakeJsonRpcDevice(mock_dir)
    return driver


def _write_inventory(tmp_path: Path, rows: list[dict]) -> Path:
    (tmp_path / "show_inventory.json").write_text(
        json.dumps({"TABLE_inv": {"ROW_inv": rows}}), encoding="utf-8"
    )
    return tmp_path


def test_chassis_part_number_is_the_chassis_row_pid():
    """The PID of the inventory's Chassis row, without NX-API's quotes."""
    mock_dir = Path(__file__).parent / "mock_data" / "test_get_modules" / "normal"
    assert _part_number_driver(mock_dir)._read_chassis_part_number() == "N9K-C9504"


def test_chassis_part_number_single_row_inventory():
    """NX-API sends a one-row table as a mapping, quotes the name but not the PID, and is asked for JSON."""
    driver = _part_number_driver(Path("unused"))
    driver.device = MagicMock()
    driver.device.show.return_value = {
        "TABLE_inv": {
            "ROW_inv": {
                "name": '"Chassis"',
                "desc": '"Nexus9000 C93180YC-FX Chassis"',
                "productid": "N9K-C93180YC-FX",
                "vendorid": "V04",
                "serialnum": "FDO00000001",
            }
        }
    }
    assert driver._read_chassis_part_number() == "N9K-C93180YC-FX"
    driver.device.show.assert_called_once_with("show inventory", raw_text=False)


_CHASSIS_ROW = {"name": '"Chassis"', "productid": "N9K-C93180YC-FX", "serialnum": "FDO00000001"}


@pytest.mark.parametrize(
    "reply",
    [
        {"TABLE_inv": [{"ROW_inv": [_CHASSIS_ROW]}]},
        {"TABLE_inv": [{"ROW_inv": _CHASSIS_ROW}]},
        json.dumps({"TABLE_inv": {"ROW_inv": [_CHASSIS_ROW]}}),
    ],
    ids=["list-table", "list-table-single-row", "json-string-body"],
)
def test_chassis_part_number_reads_every_reply_shape_napalm_reads(reply):
    """get_facts reads the same reply through NAPALM's tolerant parser, so this reader must not be stricter."""
    driver = _part_number_driver(Path("unused"))
    driver.device = MagicMock()
    driver.device.show.return_value = reply
    assert driver._read_chassis_part_number() == "N9K-C93180YC-FX"


@pytest.mark.parametrize("reply", ["", "   ", "not json"], ids=["empty", "blank", "bad-json"])
def test_chassis_part_number_raises_value_error_on_an_unreadable_string_body(reply):
    """An unreadable body is the expected failure (ValueError), not a crash with a traceback."""
    driver = _part_number_driver(Path("unused"))
    driver.device = MagicMock()
    driver.device.show.return_value = reply
    with pytest.raises(ValueError):
        driver._read_chassis_part_number()


def test_chassis_part_number_none_without_a_chassis_row(tmp_path):
    """An inventory that lists no chassis is a stable answer: None."""
    mock_dir = _write_inventory(tmp_path, [{"name": '"Slot 1"', "productid": '"N9K-SUP-A"'}])
    assert _part_number_driver(mock_dir)._read_chassis_part_number() is None


def test_chassis_part_number_ignores_fex_chassis_rows(tmp_path):
    """A FEX's own chassis row is not the switch's: its N2K PID is never sent as the switch model."""
    mock_dir = _write_inventory(tmp_path, [{"name": '"FEX 101 CHASSIS"', "productid": '"N2K-C2248TP-1GE"'}])
    assert _part_number_driver(mock_dir)._read_chassis_part_number() is None


def test_chassis_part_number_none_when_the_chassis_pid_is_blank(tmp_path):
    """A Chassis row without a PID reads as no part number."""
    mock_dir = _write_inventory(tmp_path, [{"name": '"Chassis"', "productid": '""'}])
    assert _part_number_driver(mock_dir)._read_chassis_part_number() is None


def test_chassis_part_number_raises_on_an_empty_reply(tmp_path):
    """No inventory rows at all means it was not read, not that there is no chassis."""
    with pytest.raises(ValueError, match="show inventory"):
        _part_number_driver(tmp_path)._read_chassis_part_number()


def test_chassis_part_number_raises_when_the_command_fails(tmp_path):
    """NX-API errors propagate, as from any getter."""
    driver = _part_number_driver(tmp_path)
    driver.device = MagicMock()
    driver.device.show.side_effect = RuntimeError("NX-API down")
    with pytest.raises(RuntimeError, match="NX-API down"):
        driver._read_chassis_part_number()


_REPORTED_FACTS = {"vendor": "Cisco", "model": "Nexus9000 C93180YC-FX Chassis", "serial_number": "FDO00000001"}


def _facts_driver(monkeypatch, reply=None) -> NXOSDriver:
    """A driver whose NAPALM facts are fixed, so only the model override is exercised."""
    monkeypatch.setattr(NapalmNXOSDriver, "get_facts", lambda self: dict(_REPORTED_FACTS))
    monkeypatch.setattr(_part_number, "_warned", set())
    driver = _part_number_driver(Path("unused"))
    driver.device = MagicMock()
    driver.device.show.return_value = reply
    return driver


def test_get_facts_sends_the_chassis_part_number_as_the_model(monkeypatch):
    """The model is the Chassis PID that catalog device types carry; the other facts are NAPALM's."""
    facts = _facts_driver(monkeypatch, {"TABLE_inv": {"ROW_inv": _CHASSIS_ROW}}).get_facts()
    assert facts == {**_REPORTED_FACTS, "model": "N9K-C93180YC-FX"}


@pytest.mark.parametrize(
    "reply",
    ["not json", {"TABLE_inv": {"ROW_inv": [{"name": '"Slot 1"', "productid": "N9K-SUP-A"}]}}],
    ids=["unreadable", "no-chassis-row"],
)
def test_get_facts_keeps_the_reported_model_without_a_part_number(monkeypatch, reply):
    """Without a readable Chassis PID the device keeps the model NAPALM reports."""
    assert _facts_driver(monkeypatch, reply).get_facts()["model"] == "Nexus9000 C93180YC-FX Chassis"


def test_get_facts_propagates_nxapi_errors(monkeypatch):
    """A failed inventory command fails get_facts, as it fails NAPALM's own get_facts."""
    driver = _facts_driver(monkeypatch)
    driver.device.show.side_effect = RuntimeError("NX-API down")
    with pytest.raises(RuntimeError, match="NX-API down"):
        driver.get_facts()


def test_get_facts_propagates_an_nxapi_error_page(monkeypatch):
    """NX-API decodes every HTTP body as JSON: an error page is a transport error, not an unreadable inventory."""
    driver = _facts_driver(monkeypatch)
    driver.device.show.side_effect = json.JSONDecodeError("Expecting value", "<html>502 Bad Gateway</html>", 0)
    with pytest.raises(Exception) as excinfo:
        driver.get_facts()
    assert not isinstance(excinfo.value, ValueError)


def test_get_facts_warning_names_the_host(monkeypatch, caplog):
    """The once-per-host warning is keyed and worded by this device's hostname."""
    import logging

    driver = _facts_driver(monkeypatch, "not json")
    with caplog.at_level(logging.WARNING, logger="custom_napalm._part_number"):
        driver.get_facts()
    assert [r.getMessage().split(": ")[1] for r in caplog.records] == ["test-host"]


def test_flatten_table_reads_every_table_shape():
    """A table as a mapping or a list of mappings, a row as a mapping or a list; anything else has no rows."""
    from custom_napalm.nxos import _flatten_table

    a, b, c = {"x": 1}, {"x": 2}, {"x": 3}
    assert _flatten_table({"TABLE_t": {"ROW_t": [a, b]}}, "TABLE_t", "ROW_t") == [a, b]
    assert _flatten_table({"TABLE_t": {"ROW_t": a}}, "TABLE_t", "ROW_t") == [a]
    assert _flatten_table({"TABLE_t": [{"ROW_t": [a, b]}, {"ROW_t": c}]}, "TABLE_t", "ROW_t") == [a, b, c]
    assert _flatten_table("not a table", "TABLE_t", "ROW_t") == []
