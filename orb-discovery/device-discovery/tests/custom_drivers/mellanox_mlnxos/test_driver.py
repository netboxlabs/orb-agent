"""Unit tests for custom_napalm.mellanox_mlnxos.MLNXOSDriver."""

from pathlib import Path

import pytest

from custom_napalm.mellanox_mlnxos import MLNXOSDriver, _mlnxos_chassis_part_number
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeCLIDevice


class TestMLNXOSDriver(BaseDriverTest):
    """Unit tests for MLNXOSDriver using file-based CLI mocks."""

    driver_cls = MLNXOSDriver
    fake_device_cls = FakeCLIDevice
    mock_data_root = Path(__file__).parent / "mock_data"


# ---------------------------------------------------------------------------
# chassis part number as the get_facts model
# ---------------------------------------------------------------------------
# Layouts follow real output: Onyx 3.6+ (no Type column), MLNX-OS 3.3 (Type
# column, "Part number"), a paste with collapsed spacing, and an Onyx 3.9 table
# with no rows. Serial numbers are synthetic.

_PN_DIR = Path(__file__).parent / "mock_data" / "chassis_part_number"


def _sample(name: str) -> str:
    return (_PN_DIR / f"{name}.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("sample", "expected"),
    [("onyx_36", "MSN2700-CS2F"), ("mlnxos_33", "MSX1036B-1SFR"), ("collapsed", "MSN2700-CS2F")],
    ids=["onyx-3.6", "mlnx-os-3.3-type-column", "collapsed-spacing"],
)
def test_chassis_part_number_is_the_chassis_row_part_number(sample, expected):
    """The CHASSIS row's Part Number column, found by its header, never the Type column."""
    assert _mlnxos_chassis_part_number(_sample(sample)) == expected


@pytest.mark.parametrize(
    "row",
    ["CHASSIS          N/A                MT0000X00031         N/A          A6", "MGMT  MSN2700-CS2F  MT0000X00032  0  A6"],
    ids=["chassis-part-number-na", "no-chassis-row"],
)
def test_chassis_part_number_none_without_a_chassis_part_number(row):
    """A CHASSIS row without a part number, or no CHASSIS row, reads as no part number."""
    assert _mlnxos_chassis_part_number(_sample("header_only") + row + "\n") is None


@pytest.mark.parametrize(
    "output",
    [
        "",
        "% Unrecognized command \"inventory\".\n",
        _sample("header_only"),
        _sample("header_only") + "CHASSIS  MSN2700-CS2F\n",
    ],
    ids=["empty", "unrecognized", "header-only", "chassis-row-misaligned"],
)
def test_chassis_part_number_raises_when_the_table_cannot_be_read(output):
    """No header, no rows, or a CHASSIS row that does not line up with the header."""
    with pytest.raises(ValueError, match="show inventory"):
        _mlnxos_chassis_part_number(output)


def _facts_driver(tmp_path: Path, inventory: str) -> MLNXOSDriver:
    normal = Path(__file__).parent / "mock_data" / "test_get_facts" / "normal"
    for f in normal.glob("*.txt"):
        (tmp_path / f.name).write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "show_inventory.txt").write_text(inventory, encoding="utf-8")
    driver = object.__new__(MLNXOSDriver)
    driver.hostname = "onyx-sw1"
    driver.device = FakeCLIDevice(tmp_path)
    return driver


def test_get_facts_sends_the_chassis_part_number_as_the_model(tmp_path):
    """The CHASSIS part number replaces show version's platform name (x86onie)."""
    assert _facts_driver(tmp_path, _sample("onyx_36")).get_facts()["model"] == "MSN2700-CS2F"


def test_get_facts_keeps_the_reported_model_when_the_inventory_is_unreadable(tmp_path):
    """An unreadable inventory keeps the model show version reports."""
    assert _facts_driver(tmp_path, _sample("header_only")).get_facts()["model"] == "x86onie"


def test_get_facts_warning_names_the_host(tmp_path, monkeypatch, caplog):
    """The once-per-host warning is keyed and worded by this device's hostname."""
    import logging

    from custom_napalm import _part_number

    monkeypatch.setattr(_part_number, "_warned", set())
    with caplog.at_level(logging.WARNING, logger="custom_napalm._part_number"):
        _facts_driver(tmp_path, "").get_facts()
    assert [r.getMessage().split(": ")[1] for r in caplog.records] == ["onyx-sw1"]


def test_get_facts_propagates_session_errors(tmp_path, monkeypatch):
    """A session error reading the inventory fails get_facts, as from any getter."""
    driver = _facts_driver(tmp_path, "")
    real = driver.device.send_command

    def send(command, **kwargs):
        if command == "show inventory":
            raise OSError("session closed")
        return real(command, **kwargs)

    monkeypatch.setattr(driver.device, "send_command", send)
    with pytest.raises(OSError, match="session closed"):
        driver.get_facts()
