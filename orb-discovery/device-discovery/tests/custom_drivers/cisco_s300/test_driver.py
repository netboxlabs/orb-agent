"""Unit tests for custom_napalm.cisco_s300.S300Driver."""

from pathlib import Path

import pytest

from custom_napalm.cisco_s300 import (
    S300Driver,
    _expand_interface_range,
    _maybe_int,
    _parse_vlan_ports_raw,
    _s300_chassis_part_number,
)
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeCLIDevice


def test_s300_maybe_int_rejects_bool_true():
    """Reject ``bool`` (int subclass) so it does not coerce to VID 1."""
    assert _maybe_int(True) is None


def test_s300_maybe_int_rejects_bool_false():
    """Mirrors True case: False must not coerce to VID 0."""
    assert _maybe_int(False) is None


def test_s300_maybe_int_passes_through_string_int():
    """Plain string-int still coerces normally."""
    assert _maybe_int("42") == 42


def test_s300_expand_interface_range_skips_oversized_ranges():
    """Oversized device-provided ranges must not be materialized."""
    assert _expand_interface_range("fa1-129,gi1") == ["gi1"]


def test_s300_parse_vlan_ports_raw_skips_oversized_ranges():
    """Malicious show vlan ranges must not exhaust memory during parsing."""
    raw = """
Vlan       Name               Ports              Created by
---- ----------------- --------------------------- ----------------
1    default           fa1-100000000,gi1           Static
"""
    assert _parse_vlan_ports_raw(raw) == {"1": ["gi1"]}


class TestS300Driver(BaseDriverTest):
    """Unit tests for S300Driver using file-based CLI mocks."""

    driver_cls = S300Driver
    fake_device_cls = FakeCLIDevice
    mock_data_root = Path(__file__).parent / "mock_data"

    def test_get_interfaces_vlans_malformed_trunk_does_not_promote(self, caplog) -> None:
        """Junk Trunking VLANs Enabled value must NOT silently widen the trunk."""
        import logging

        from custom_napalm._vlan import classify_switchport
        from custom_napalm.cisco_s300 import _s300_block_to_switchport_info
        block = {
            "Switchport": "enable",
            "Administrative Mode": "trunk",
            "Access Mode VLAN": "1",
            "Trunking Native Mode VLAN": "99",
            "Trunking VLANs Enabled": "not-a-vlan",
        }
        with caplog.at_level(logging.WARNING, logger="custom_napalm.cisco_s300"):
            result = classify_switchport(_s300_block_to_switchport_info(block))
        # NOT trunk-all — fall back to plain trunk with empty tagged list.
        assert result == {"mode": "trunk", "tagged": [], "untagged": 99}
        assert any("could not be parsed" in r.message for r in caplog.records)

    def test_get_interfaces_vlans_explicit_all_still_trunk_all(self) -> None:
        """Sanity: literal "all" still maps to trunk-all after the typed-signal refactor."""
        from custom_napalm._vlan import classify_switchport
        from custom_napalm.cisco_s300 import _s300_block_to_switchport_info
        block = {
            "Switchport": "enable",
            "Administrative Mode": "trunk",
            "Access Mode VLAN": "1",
            "Trunking Native Mode VLAN": "99",
            "Trunking VLANs Enabled": "all",
        }
        result = classify_switchport(_s300_block_to_switchport_info(block))
        assert result == {"mode": "trunk-all", "tagged": [], "untagged": 99}


# ---------------------------------------------------------------------------
# chassis part number as the get_facts model
# ---------------------------------------------------------------------------
# Inventory layouts follow real captures (SG300, SG350X stack, CBS350, C1300);
# serial numbers are synthetic.


def _inventory(name: str) -> str:
    return (Path(__file__).parent / "mock_data" / "chassis_part_number" / f"{name}.txt").read_text(encoding="utf-8")



_SG300_INVENTORY = _inventory("sg300")

_UNQUOTED_INVENTORY = _inventory("unquoted")

_C1300_INVENTORY = _inventory("c1300")

_SFP_FIRST_INVENTORY = _inventory("sfp_rows_first")

_MIXED_STACK_INVENTORY = _inventory("mixed_stack")

_UNIFORM_STACK_INVENTORY = _inventory("uniform_stack")

# Comma-separated fields, as Cisco's Sx350X / CBS350 CLI guide also prints them:
# the comma right after the PID, and after a space.
_COMMAS_INVENTORY = _inventory("commas")

_COMMAS_SPACED_INVENTORY = _inventory("commas_spaced")


@pytest.mark.parametrize(
    ("inventory", "description", "expected"),
    [
        (_SG300_INVENTORY, "SG300-10 10-Port Gigabit Managed Switch", "SRW2008-K9"),
        (_UNQUOTED_INVENTORY, "CBS350-24P-4G 24-Port Gigabit PoE Managed Switch", "CBS350-24P-4G"),
        (
            _C1300_INVENTORY,
            "Catalyst 1300 Series Managed Switch, 8-port GE, Full PoE, 2x1G Combo (C1300-8FP-2G)",
            "C1300-8FP-2G",
        ),
        (_SFP_FIRST_INVENTORY, "SG350X-48P 48-Port Gigabit PoE Stackable Managed Switch", "SG350X-48P-K9"),
        (_MIXED_STACK_INVENTORY, "SG350X-24 24-Port Gigabit Stackable Managed Switch", "SG350X-24-K9"),
        (_UNIFORM_STACK_INVENTORY, "Unknown", "SG550X-48P-K9"),
        (_SG300_INVENTORY, "Unknown", "SRW2008-K9"),
        (
            _COMMAS_INVENTORY,
            "Catalyst 1300 Series Managed Switch, 8-port GE, Full PoE, 2x1G Combo (C1300-8FP-2G)",
            "C1300-8FP-2G",
        ),
        (_COMMAS_SPACED_INVENTORY, "SG350X-24 24-Port Gigabit Stackable Managed Switch", "SG350X-24-K9"),
    ],
    ids=["sg300-legacy-pid", "unquoted", "c1300-commas", "sfp-rows-first", "mixed-stack-unit-show-system-describes",
         "uniform-stack", "single-unit-no-description", "comma-separated-fields", "comma-separated-fields-spaced"],
)
def test_chassis_part_number_is_the_described_unit_pid(inventory, description, expected):
    """The PID of the unit show system describes, or of the only unit, never an optic's."""
    assert _s300_chassis_part_number(inventory, description) == expected


@pytest.mark.parametrize("inventory", [_COMMAS_INVENTORY, _COMMAS_SPACED_INVENTORY], ids=["pid-comma", "pid-space-comma"])
def test_inventory_entries_drop_field_separators(inventory):
    """Commas between fields are separators; a comma inside a quoted description is kept."""
    from custom_napalm.cisco_s300 import _s300_inventory_entries

    entries = _s300_inventory_entries(inventory)
    assert [name for name, _descr, _pid in entries] in (["1", "GigabitEthernet9"], ["1", "2"])
    assert all("," not in pid and " " not in pid for _name, _descr, pid in entries)
    assert entries[0][1] in (
        "Catalyst 1300 Series Managed Switch, 8-port GE, Full PoE, 2x1G Combo (C1300-8FP-2G)",
        "SG350X-48P 48-Port Gigabit PoE Stackable Managed Switch",
    )


def test_chassis_part_number_refuses_a_mixed_stack_it_cannot_place():
    """Units of different models and no unit matching show system: which PID is the device's is unknown."""
    with pytest.raises(ValueError, match="stack"):
        _s300_chassis_part_number(_MIXED_STACK_INVENTORY, "Unknown")


@pytest.mark.parametrize("output", ["", "% missing mandatory parameter\n", "Unexpected text\n"], ids=["empty", "error", "garbage"])
def test_chassis_part_number_raises_when_nothing_parses(output):
    """An empty or unrecognised reply means the inventory was not read."""
    with pytest.raises(ValueError, match="show inventory"):
        _s300_chassis_part_number(output, "SG300-10 10-Port Gigabit Managed Switch")


def test_chassis_part_number_none_when_the_unit_pid_is_blank():
    """A unit row without a PID reads as no part number."""
    inventory = 'NAME: "1"   DESCR: "SG300-10 10-Port Gigabit Managed Switch"\nPID:    VID: V05   SN: PSN00000031\n'
    assert _s300_chassis_part_number(inventory, "SG300-10 10-Port Gigabit Managed Switch") is None


def test_chassis_part_number_none_without_a_unit_row():
    """Optics alone list no unit: no part number."""
    inventory = 'NAME: "gi1/0/1"   DESCR: "SFP-1000Base-LX"\nPID: GLC-LH-SMD   VID: V01   SN: PSN00000032\n'
    assert _s300_chassis_part_number(inventory, "SG300-10 10-Port Gigabit Managed Switch") is None


def _facts_driver(tmp_path: Path, inventory: str) -> S300Driver:
    normal = Path(__file__).parent / "mock_data" / "test_get_facts" / "normal"
    for f in normal.glob("*.txt"):
        (tmp_path / f.name).write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "show_inventory.txt").write_text(inventory, encoding="utf-8")
    driver = object.__new__(S300Driver)
    driver.hostname = "sb-sw1"
    driver.device = FakeCLIDevice(tmp_path)
    return driver


def test_get_facts_sends_the_chassis_part_number_as_the_model(tmp_path):
    """The unit's PID replaces the show system description as the model."""
    inventory = 'NAME: "1"   DESCR: "24-Port 10/100 PoE Managed Switch"\nPID: SF300-24P-K9   VID: V02   SN: PSN00000041\n'
    assert _facts_driver(tmp_path, inventory).get_facts()["model"] == "SF300-24P-K9"


def test_get_facts_keeps_the_description_when_the_inventory_is_unreadable(tmp_path):
    """Firmware that cannot answer show inventory keeps the model it reports today."""
    facts = _facts_driver(tmp_path, "% missing mandatory parameter\n").get_facts()
    assert facts["model"] == "24-Port 10/100 PoE Managed Switch"


def test_get_facts_sends_the_pid_of_the_unit_show_system_describes(tmp_path):
    """On a mixed stack the model is the PID of the unit whose description show system reports."""
    inventory = (
        'NAME: "1"   DESCR: "SG350X-48 48-Port Gigabit Stackable Managed Switch"\n'
        "PID: SG350X-48-K9   VID: V02   SN: PSN00000051\n\n"
        'NAME: "2"   DESCR: "24-Port 10/100 PoE Managed Switch"\n'
        "PID: SF300-24P-K9   VID: V02   SN: PSN00000052\n"
    )
    assert _facts_driver(tmp_path, inventory).get_facts()["model"] == "SF300-24P-K9"


def test_get_facts_warning_names_the_host(tmp_path, monkeypatch, caplog):
    """The once-per-host warning is keyed and worded by this device's hostname."""
    import logging

    from custom_napalm import _part_number

    monkeypatch.setattr(_part_number, "_warned", set())
    with caplog.at_level(logging.WARNING, logger="custom_napalm._part_number"):
        _facts_driver(tmp_path, "").get_facts()
    assert [r.getMessage().split(": ")[1] for r in caplog.records] == ["sb-sw1"]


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
