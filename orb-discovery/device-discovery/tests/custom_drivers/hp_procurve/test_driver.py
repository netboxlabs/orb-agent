"""Unit tests for custom_napalm.hp_procurve.ProcurveDriver."""

from pathlib import Path

import pytest

from custom_napalm.hp_procurve import (
    _EMPTY_FIELD_RE,
    HEAVY_COMMAND_READ_TIMEOUT,
    ProcurveDriver,
    _parse_procurve_intf_mac_addresses,
    _parse_show_system,
    _procurve_chassis_part_number,
)
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeCLIDevice


class TestProcurveDriver(BaseDriverTest):
    """Unit tests for ProcurveDriver using file-based CLI mocks."""

    driver_cls = ProcurveDriver
    fake_device_cls = FakeCLIDevice
    mock_data_root = Path(__file__).parent / "mock_data"


# ---------------------------------------------------------------------------
# _parse_procurve_intf_mac_addresses — parser unit tests
# ---------------------------------------------------------------------------


def test_parse_procurve_intf_mac_addresses_typical_multi_block():
    """Two-port ``show interfaces <port-list>`` output → {port: normalised mac}."""
    text = """\
 Status and Counters - Port Counters for port 1

  Name (intended)                  : Uplink
  MAC Address                      : 001234-567801
  Link Status                      : Up

 Status and Counters - Port Counters for port 2

  Name (intended)                  :
  MAC Address                      : 001234-567802
  Link Status                      : Down
"""
    # napalm.mac() converts ProCurve dashed-pair form to canonical colon form.
    assert _parse_procurve_intf_mac_addresses(text) == {
        "1": "00:12:34:56:78:01",
        "2": "00:12:34:56:78:02",
    }


def test_parse_procurve_intf_mac_addresses_module_port_id():
    """Module-style port IDs like ``A1`` parse the same as plain numeric ports."""
    text = """\
 Status and Counters - Port Counters for port A1

  MAC Address                      : 001234-5678A1
  Link Status                      : Up
"""
    assert _parse_procurve_intf_mac_addresses(text) == {"A1": "00:12:34:56:78:A1"}


def test_parse_procurve_intf_mac_addresses_skips_block_without_mac():
    """A port block missing the MAC Address row is silently skipped (e.g. logical ports)."""
    text = """\
 Status and Counters - Port Counters for port 99

  Name (intended)                  :
  Link Status                      : Up

 Status and Counters - Port Counters for port 100

  MAC Address                      : 001234-567064
"""
    assert _parse_procurve_intf_mac_addresses(text) == {"100": "00:12:34:56:70:64"}


def test_parse_procurve_intf_mac_addresses_empty_and_none():
    """Empty / None input → empty dict, never raises."""
    assert _parse_procurve_intf_mac_addresses("") == {}
    assert _parse_procurve_intf_mac_addresses(None) == {}  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Heavy-command read timeouts (issue #484)
# ---------------------------------------------------------------------------


class _RecordingDevice:
    """CLI fake that records the read_timeout each command was sent with."""

    def __init__(self, responses: dict[str, str]):
        self._responses = responses
        self.calls: list[tuple[str, float | None]] = []

    def send_command(self, command: str, **kwargs) -> str:
        self.calls.append((command, kwargs.get("read_timeout")))
        return self._responses.get(command, "")

    def timeout_for(self, command: str) -> float | None:
        return next(t for c, t in self.calls if c == command)


def _driver_with(device) -> ProcurveDriver:
    drv = ProcurveDriver("host", "user", "pw")
    drv.device = device
    return drv


def test_show_tech_fallback_gets_an_explicit_read_timeout():
    """
    ``show tech`` must not run on Netmiko's 10s default read timeout.

    Devices that omit the model banner (e.g. ProCurve 2510G) fall back to
    ``show tech``, which emits thousands of lines on real hardware and blows
    past the default, aborting get_facts() and taking the whole driver down.
    """
    # show system without a model banner -> forces the show tech fallback.
    system = " Status and Counters - General System Information\n\n  System Name        : sw1\n"
    dev = _RecordingDevice({"show system": system, "show tech": "Name:      HP ProCurve Switch 2510G-48\n"})
    facts = _driver_with(dev).get_facts()

    assert dev.timeout_for("show tech") == HEAVY_COMMAND_READ_TIMEOUT
    assert HEAVY_COMMAND_READ_TIMEOUT >= 60
    # The model still comes from show tech, not a placeholder.
    assert facts["model"] == "HP ProCurve Switch 2510G-48"


def test_banner_model_skips_show_tech_entirely():
    """When the banner carries the model, the heavy command is never sent."""
    system = "HP ProCurve Switch 2650\n\n Status and Counters - General System Information\n\n  System Name : sw1\n"
    dev = _RecordingDevice({"show system": system})
    facts = _driver_with(dev).get_facts()

    assert "show tech" not in [c for c, _ in dev.calls]
    assert facts["model"] == "HP ProCurve Switch 2650"


def test_config_commands_get_an_explicit_read_timeout():
    """Full-config retrieval is also far too large for the 10s default."""
    dev = _RecordingDevice({"show running-config": "cfg\n", "show config": "cfg\n"})
    _driver_with(dev).get_config(retrieve="all")

    assert dev.timeout_for("show running-config") == HEAVY_COMMAND_READ_TIMEOUT
    assert dev.timeout_for("show config") == HEAVY_COMMAND_READ_TIMEOUT


# ---------------------------------------------------------------------------
# `show system` robustness: unset fields must not abort the parse (issue #484)
# ---------------------------------------------------------------------------


# Real 2510G-48 body (issue #484) with System Location left unset. The
# ntc-templates >= 9.2 template requires a non-empty value there and ends its
# Start state in `^. -> Error`, so this exact shape used to raise TextFSMError
# straight out of get_facts().
_SHOW_SYSTEM_EMPTY_LOCATION = """ Status and Counters - General System Information

  System Name        : 2510G-48-1
  System Contact     : netops@example.com
  System Location    :

  MAC Age Time (sec) : 300

  Time Zone          : -300
  Daylight Time Rule : Continental-US-and-Canada


  Software revision  : Y.11.52          Base MAC Addr      : 001122-334455
  ROM Version        : N.10.02          Serial Number      : SG00XX0000

  Up Time            : 6 hours          Memory   - Total   : 23,546,528
  CPU Util (%)       : 11                          Free    : 15,295,568

  IP Mgmt  - Pkts Rx : 28,953           Packet   - Total   : 3022
             Pkts Tx : 12,243           Buffers    Free    : 2787
                                                   Lowest  : 2660
                                                   Missed  : 0
"""


def test_empty_field_re_matches_only_valueless_lines():
    """The filter targets `key :` with nothing after it, and nothing else."""
    assert _EMPTY_FIELD_RE.match("  System Location    : ")
    assert _EMPTY_FIELD_RE.match("  System Location    :")
    # A populated field, a header and a blank line must all survive.
    assert not _EMPTY_FIELD_RE.match("  System Name        : 2510G-48-1")
    assert not _EMPTY_FIELD_RE.match(" Status and Counters - General System Information")
    assert not _EMPTY_FIELD_RE.match("")


def test_parse_show_system_survives_unset_location():
    """An unset System Location still yields hostname, version and serial."""
    lines = [
        ln
        for ln in _SHOW_SYSTEM_EMPTY_LOCATION.splitlines()
        if not _EMPTY_FIELD_RE.match(ln)
    ]
    rows = _parse_show_system(lines)
    assert rows, "expected a parsed row, got nothing"
    row = rows[0]
    assert row.get("name") == "2510G-48-1"
    assert row.get("software_version") == "Y.11.52"
    assert row.get("serial") == "SG00XX0000"


def test_parse_show_system_falls_back_when_template_rejects_output():
    """
    A body the template cannot parse degrades instead of raising.

    Passing the unfiltered text (System Location still unset) drives the
    template into its Error state. The driver must recover the three fields it
    needs rather than let the exception escape and cost us the whole device.
    """
    rows = _parse_show_system(_SHOW_SYSTEM_EMPTY_LOCATION.splitlines())
    assert rows, "fallback should still produce a row"
    row = rows[0]
    assert row.get("name") == "2510G-48-1"
    assert row.get("software_version") == "Y.11.52"
    assert row.get("serial") == "SG00XX0000"


def test_parse_show_system_returns_empty_for_unusable_output():
    """Nothing recognizable at all → empty list, never an exception."""
    assert _parse_show_system(["total garbage", "no fields here"]) == []


def test_parse_show_system_leaves_valueless_fields_unset():
    r"""
    A configured-but-empty field must not absorb the next field's label.

    Post-colon whitespace has to stay horizontal: with ``\s*`` the match runs
    past the newline and captures the following line's label as the value, so a
    blank ``System Name :`` yields the hostname ``System`` from the
    ``System Contact`` line under it, and a blank serial yields ``Up`` from
    ``Up Time``. Both would reach NetBox as real values.
    """
    body = """ Status and Counters - General System Information

  System Name        :
  System Contact     :
  Software revision  : Y.11.16
  ROM Version        : Y.11.03   Serial Number :
  Up Time            : 64 days
"""
    rows = _parse_show_system(body.splitlines())
    row = rows[0] if rows else {}

    assert row.get("name") is None, f"blank System Name leaked {row.get('name')!r}"
    assert row.get("serial") is None, f"blank Serial Number leaked {row.get('serial')!r}"
    # The field that does have a value is still recovered.
    assert row.get("software_version") == "Y.11.16"


# ---------------------------------------------------------------------------
# chassis part number as the get_facts model
# ---------------------------------------------------------------------------
# Running-config headers follow real configs (H.10, WC.16 standalone, WC.16 VSF).


_PN_DIR = Path(__file__).parent / "mock_data" / "chassis_part_number"


@pytest.mark.parametrize(
    ("sample", "expected"),
    [("aruba_os_switch", "JL322A"), ("procurve_h10", "J4899B"), ("vsf_stack", None)],
    ids=["arubaos-switch-16", "procurve-h10", "vsf-stack-names-no-product"],
)
def test_chassis_part_number_is_the_configuration_editor_product_number(sample, expected):
    """The product number the config header names; a stack header names none."""
    assert _procurve_chassis_part_number((_PN_DIR / f"{sample}.txt").read_text(encoding="utf-8")) == expected


def test_chassis_part_number_accepts_r_prefixed_product_numbers():
    """Later HPE product numbers start with R (R0M67A, a 2930M)."""
    assert _procurve_chassis_part_number("; R0M67A Configuration Editor; Created on release #WC.16.11.0028\n") == "R0M67A"


@pytest.mark.parametrize(
    "output",
    ["", "Invalid input: running-config\n", "; J4899B Configuration Editr; garbled\n"],
    ids=["empty", "invalid-input", "no-header"],
)
def test_chassis_part_number_raises_without_a_config_header(output):
    """No Configuration Editor header means the config was not read."""
    with pytest.raises(ValueError, match="running-config"):
        _procurve_chassis_part_number(output)


class _RecordingCLIDevice(FakeCLIDevice):
    def __init__(self, mock_dir: Path) -> None:
        super().__init__(mock_dir)
        self.commands: list[str] = []

    def send_command(self, command: str, **kwargs) -> str:
        self.commands.append(command)
        return super().send_command(command, **kwargs)


def _facts_driver(tmp_path: Path, scenario: str, running_config: str | None) -> ProcurveDriver:
    src = Path(__file__).parent / "mock_data" / "test_get_facts" / scenario
    for f in src.glob("*.txt"):
        (tmp_path / f.name).write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
    if running_config is not None:
        (tmp_path / "show_running-config.txt").write_text(running_config, encoding="utf-8")
    driver = object.__new__(ProcurveDriver)
    driver.hostname = "pc-sw1"
    driver.device = _RecordingCLIDevice(tmp_path)
    return driver


def test_get_facts_sends_the_product_number_as_the_model(tmp_path):
    """The J-number replaces the banner model."""
    driver = _facts_driver(tmp_path, "normal", (_PN_DIR / "procurve_h10.txt").read_text(encoding="utf-8"))
    assert driver.get_facts()["model"] == "J4899B"


def test_get_facts_skips_show_tech_when_the_product_number_is_known(tmp_path):
    """Without a banner the heavy show tech fallback only runs when no product number was read."""
    driver = _facts_driver(tmp_path, "no_banner", (_PN_DIR / "procurve_h10.txt").read_text(encoding="utf-8"))
    assert driver.get_facts()["model"] == "J4899B"
    assert "show tech" not in driver.device.commands


@pytest.mark.parametrize(
    ("facts_scenario", "expected"),
    [("normal", "HP ProCurve Switch 2650"), ("no_banner", "HP ProCurve Switch 2650")],
    ids=["banner", "show-tech-fallback"],
)
def test_get_facts_keeps_the_reported_model_without_a_product_number(tmp_path, facts_scenario, expected):
    """An unreadable config or a stack header keeps the banner model, else the show tech one."""
    for running_config in ("", (_PN_DIR / "vsf_stack.txt").read_text(encoding="utf-8")):
        assert _facts_driver(tmp_path, facts_scenario, running_config).get_facts()["model"] == expected


def test_get_facts_warning_names_the_host(tmp_path, monkeypatch, caplog):
    """The once-per-host warning is keyed and worded by this device's hostname."""
    import logging

    from custom_napalm import _part_number

    monkeypatch.setattr(_part_number, "_warned", set())
    with caplog.at_level(logging.WARNING, logger="custom_napalm._part_number"):
        _facts_driver(tmp_path, "normal", "").get_facts()
    assert [r.getMessage().split(": ")[1] for r in caplog.records] == ["pc-sw1"]


def test_get_facts_propagates_session_errors(tmp_path, monkeypatch):
    """A session error reading the config fails get_facts, as from any getter."""
    driver = _facts_driver(tmp_path, "normal", None)
    real = driver.device.send_command

    def send(command, **kwargs):
        if command == "show running-config":
            raise OSError("session closed")
        return real(command, **kwargs)

    monkeypatch.setattr(driver.device, "send_command", send)
    with pytest.raises(OSError, match="session closed"):
        driver.get_facts()
