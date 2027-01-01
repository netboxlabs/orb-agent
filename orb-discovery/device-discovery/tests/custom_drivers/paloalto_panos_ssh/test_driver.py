"""Unit tests for custom_napalm.paloalto_panos_ssh.PANOSSHDriver."""

import time
from pathlib import Path

import pytest

from custom_napalm._panos import HaState
from custom_napalm.paloalto_panos_ssh import PANOSSHDriver, _ha_state_from_text, _parse_logical_interfaces
from tests.custom_drivers.base_test import BaseDriverTest
from tests.custom_drivers.mock_device import FakeCLIDevice


class TestPANOSSHDriver(BaseDriverTest):
    """Unit tests for PANOSSHDriver using file-based CLI mocks."""

    driver_cls = PANOSSHDriver
    fake_device_cls = FakeCLIDevice
    mock_data_root = Path(__file__).parent / "mock_data"


def test_driver_exposes_get_modules():
    """PANOSSHDriver MUST expose a callable get_modules method."""
    assert hasattr(PANOSSHDriver, "get_modules")
    assert callable(PANOSSHDriver.get_modules)


def _run_both_panos_drivers(scenario: str, method: str = "get_modules"):
    """Run XML and SSH drivers against the same scenario; return their envelopes."""
    from custom_napalm.paloalto_panos import PANOSDriver
    from tests.custom_drivers.mock_device import FakeXmlDevice

    xml_mock = (
        Path(__file__).parents[1] / "paloalto_panos" / "mock_data" / f"test_{method}" / scenario
    )
    xml_drv = object.__new__(PANOSDriver)
    xml_drv.hostname = xml_drv.username = xml_drv.password = "test"
    xml_drv.timeout = 60
    xml_drv.device = FakeXmlDevice(xml_mock)
    xml_envelope = getattr(xml_drv, method)()

    ssh_mock = Path(__file__).parent / "mock_data" / f"test_{method}" / scenario
    ssh_drv = object.__new__(PANOSSHDriver)
    ssh_drv.hostname = ssh_drv.username = ssh_drv.password = "test"
    ssh_drv.timeout = 60
    ssh_drv.device = FakeCLIDevice(ssh_mock)
    ssh_envelope = getattr(ssh_drv, method)()

    return xml_envelope, ssh_envelope


def test_get_modules_parity_pa7080_modular():
    """PA-7080: XML API and SSH envelopes must match."""
    xml, ssh = _run_both_panos_drivers("pa7080_modular")
    assert xml == ssh


def test_get_modules_parity_pa7500_modular():
    """PA-7500: XML API and SSH envelopes must match."""
    xml, ssh = _run_both_panos_drivers("pa7500_modular")
    assert xml == ssh


def test_get_modules_parity_pa5450_modular():
    """PA-5450: XML API and SSH envelopes must match."""
    xml, ssh = _run_both_panos_drivers("pa5450_modular")
    assert xml == ssh


def test_get_modules_parity_pa7050_single_smc():
    """PA-7050 single-SMC scenario: both transports must match."""
    xml, ssh = _run_both_panos_drivers("pa7050_single_smc")
    assert xml == ssh


def test_get_modules_parity_pa3220_fixed():
    """Both transports return None on fixed-config models."""
    xml, ssh = _run_both_panos_drivers("pa3220_fixed")
    assert xml is None
    assert ssh is None


def test_classify_module_type_panos_ssh_sku_substrings():
    """SSH-side classifier mirrors the XML side."""
    from custom_napalm.paloalto_panos_ssh import classify_module_type_panos_ssh
    assert classify_module_type_panos_ssh("PA-7000-100G-NPC-A") == "linecard"
    assert classify_module_type_panos_ssh("PA-7080-SMC") == "supervisor"
    assert classify_module_type_panos_ssh("PA-7050-SMC") == "supervisor"
    assert classify_module_type_panos_ssh("PA-5400-MPC-A") == "supervisor"
    assert classify_module_type_panos_ssh("PA-7500-SFC-A") == "linecard"
    assert classify_module_type_panos_ssh("PA-5400-NC-A") == "linecard"
    assert classify_module_type_panos_ssh("PA-5440-PSU") == "other"


def test_is_modular_panos_ssh_prefixes_and_variants():
    """Bare-prefix and suffixed model strings classify as modular."""
    from custom_napalm.paloalto_panos_ssh import _is_modular_panos_ssh
    assert _is_modular_panos_ssh("PA-7080") is True
    assert _is_modular_panos_ssh("PA-7050B") is True
    assert _is_modular_panos_ssh("PA-5450-AC") is True
    assert _is_modular_panos_ssh("PA-3220") is False
    assert _is_modular_panos_ssh("") is False


def test_panos_sku_classifier_tables_in_sync():
    """XML and SSH SKU classifier tables MUST be tuple-equal (Approach A guard)."""
    from custom_napalm.paloalto_panos import _PANOS_SKU_CLASSIFIER
    from custom_napalm.paloalto_panos_ssh import _PANOS_SSH_SKU_CLASSIFIER
    assert _PANOS_SKU_CLASSIFIER == _PANOS_SSH_SKU_CLASSIFIER


def test_panos_sku_classifier_ordering_invariant():
    """Any classifier token that is a substring of another must appear AFTER the longer one."""
    from custom_napalm.paloalto_panos import _PANOS_SKU_CLASSIFIER
    tokens = [t for t, _ in _PANOS_SKU_CLASSIFIER]
    for i, shorter in enumerate(tokens):
        for j, longer in enumerate(tokens):
            if i == j or shorter not in longer or shorter == longer:
                continue
            # shorter is a strict substring of longer → longer must come first
            assert j < i, (
                f"Ordering violation: {longer!r} (index {j}) contains "
                f"{shorter!r} (index {i}) as substring — the longer/more-specific "
                f"token must be checked first."
            )


def test_parse_chassis_inventory_text_accepts_empty_slot_for_bc_card():
    """PA-5450 Base Card row prints with a blank Slot column — parser tolerates it."""
    from custom_napalm.paloalto_panos_ssh import _parse_chassis_inventory_text
    text = """\
Slot  Component             Serial Number   Ports  Revision  Power(w)
-----------------------------------------------------------------------
      PAN-PA-5400-BC-A      007903555001    0      1.0       60
1     PA-5400-NC-A          007903111001    16     1.0       300
"""
    rows = _parse_chassis_inventory_text(text)
    assert rows == [
        # Empty slot column on the BC row — parsed through; builder synthesizes
        # the bay name from the SKU token downstream.
        {"slot": "", "pid": "PAN-PA-5400-BC-A", "sn": "007903555001"},
        {"slot": "1", "pid": "PA-5400-NC-A", "sn": "007903111001"},
    ]


def test_parse_chassis_inventory_text_accepts_pan_prefixed_pids_and_letter_slots():
    """Real PAN-OS column layout: Slot / Component / Serial / Ports / Revision / Power(w)."""
    from custom_napalm.paloalto_panos_ssh import _parse_chassis_inventory_text
    text = """\
Slot  Component               Serial Number   Ports  Revision  Power(w)
-----------------------------------------------------------------------
1     PAN-PA-7000-100G-NPC-A  007901111001    28     1.4       430
BSC   PAN-PA-5400-BC-A        007903555001    0      1.0       60
2     PA-7080-SMC             007901333001    0      1.0       40
"""
    rows = _parse_chassis_inventory_text(text)
    assert rows == [
        # `PAN-PA-...` prefix from PaloAlto compat docs
        {"slot": "1", "pid": "PAN-PA-7000-100G-NPC-A", "sn": "007901111001"},
        # Alphanumeric slot label (PA-5450 base / system slot variant)
        {"slot": "BSC", "pid": "PAN-PA-5400-BC-A", "sn": "007903555001"},
        # Terminal SKU (no trailing hyphen) parses cleanly
        {"slot": "2", "pid": "PA-7080-SMC", "sn": "007901333001"},
    ]


def test_panos_modular_prefixes_in_sync():
    """The XML and SSH model-prefix tables must stay tuple-equal (Approach A guard)."""
    from custom_napalm.paloalto_panos import _MODULAR_PANOS_PREFIXES
    from custom_napalm.paloalto_panos_ssh import _MODULAR_PANOS_PREFIXES_SSH
    assert _MODULAR_PANOS_PREFIXES == _MODULAR_PANOS_PREFIXES_SSH


def test_mgmt_ipv6_from_system_info_parses_addr_and_prefix():
    """Mgmt IPv6 with an explicit prefix is parsed to (addr, prefix_length)."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_ipv6_from_system_info
    text = "hostname: fw1\nip-address-v6: 2001:db8:abcd::5/64\noperational-mode: normal\n"
    assert _mgmt_ipv6_from_system_info(text) == ("2001:db8:abcd::5", 64)


def test_mgmt_ipv6_from_system_info_skips_unknown_link_local_and_no_prefix():
    """Unknown / link-local / prefix-less / empty mgmt IPv6 all yield None."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_ipv6_from_system_info
    assert _mgmt_ipv6_from_system_info("ip-address-v6: unknown\n") is None
    assert _mgmt_ipv6_from_system_info("ip-address-v6: fe80::1/64\n") is None
    assert _mgmt_ipv6_from_system_info("ip-address-v6: 2001:db8::9\n") is None
    assert _mgmt_ipv6_from_system_info("") is None


def test_mgmt_ipv6_from_system_info_skips_out_of_range_prefix():
    """An IPv6 prefix outside 0..128 is rejected."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_ipv6_from_system_info
    assert _mgmt_ipv6_from_system_info("ip-address-v6: 2001:db8::1/999\n") is None


def test_netmask_to_prefix_rejects_non_contiguous_and_malformed():
    """Non-contiguous / wrong-length / out-of-range netmasks return None."""
    from custom_napalm.paloalto_panos_ssh import _netmask_to_prefix
    assert _netmask_to_prefix("255.255.255.0") == 24
    assert _netmask_to_prefix("255.0.255.0") is None
    assert _netmask_to_prefix("255.255.255.255.255") is None


def test_mgmt_ipv6_from_system_info_skips_non_fe80_link_local():
    """Link-local beyond fe80 (fe80::/10) is rejected, not just the fe80 prefix."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_ipv6_from_system_info
    assert _mgmt_ipv6_from_system_info("ip-address-v6: fe9c::1/64\n") is None
    assert _mgmt_ipv6_from_system_info("ip-address-v6: feaf::2/64\n") is None


def test_mgmt_interface_skipped_when_netmask_unparseable():
    """Valid IPv4 + unparseable/0.0.0.0 netmask (no IPv6) emits no mgmt interface, mirroring get_interfaces_ip()."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_interface_from_system_info

    # Non-contiguous netmask, no IPv6 -> no management interface.
    assert _mgmt_interface_from_system_info(
        [{"ip_address": "10.0.0.5", "netmask": "255.0.255.0", "mac_address": "0e:0c:29:aa:bb:00"}],
        "ip-address-v6: unknown\n",
    ) == {}
    # 0.0.0.0 netmask, no IPv6 -> no management interface.
    assert _mgmt_interface_from_system_info(
        [{"ip_address": "10.0.0.5", "netmask": "0.0.0.0", "mac_address": "0e:0c:29:aa:bb:00"}],
        "",
    ) == {}
    # Sanity: valid netmask still emits.
    assert "management" in _mgmt_interface_from_system_info(
        [{"ip_address": "10.0.0.5", "netmask": "255.255.255.0", "mac_address": "0e:0c:29:aa:bb:00"}],
        "",
    )


def test_mgmt_ipv6_from_system_info_accepts_both_field_labels():
    """Both `ip-address-v6:` and the XML-style `ipv6-address:` labels are parsed."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_ipv6_from_system_info
    assert _mgmt_ipv6_from_system_info("ip-address-v6: 2001:db8::5/64\n") == ("2001:db8::5", 64)
    assert _mgmt_ipv6_from_system_info("ipv6-address: 2001:db8::5/64\n") == ("2001:db8::5", 64)
    # The separate link-local field must never be picked up by the global-address regex.
    assert _mgmt_ipv6_from_system_info("ipv6-link-local-address: fe80::1/64\n") is None


def test_mgmt_ipv6_from_system_info_skips_malformed_and_scoped():
    """A non-IPv6 / malformed value or a zone-index address is rejected."""
    from custom_napalm.paloalto_panos_ssh import _mgmt_ipv6_from_system_info
    assert _mgmt_ipv6_from_system_info("ipv6-address: not-an-addr/64\n") is None
    assert _mgmt_ipv6_from_system_info("ipv6-address: 10.0.0.5/24\n") is None  # IPv4, not v6
    assert _mgmt_ipv6_from_system_info("ipv6-address: 2001:db8::1%mgmt/64\n") is None  # zone index


def test_usable_mgmt_ipv4_rejects_invalid_addresses():
    """_usable_mgmt_ipv4 returns None for malformed / non-IPv4 / junk values."""
    from custom_napalm.paloalto_panos_ssh import _usable_mgmt_ipv4
    assert _usable_mgmt_ipv4("not-an-ip", "255.255.255.0") is None
    assert _usable_mgmt_ipv4("2001:db8::5", "255.255.255.0") is None  # IPv6, not v4
    assert _usable_mgmt_ipv4("10.0.0.5", "255.0.255.0") is None       # non-contiguous netmask
    assert _usable_mgmt_ipv4("0.0.0.0", "255.255.255.0") is None      # junk address
    assert _usable_mgmt_ipv4("10.0.0.5", "255.255.255.0") == 24       # valid


_LOGICAL = """\
total configured logical interfaces: 10

name                id    vsys zone             forwarding               tag    address
------------------- ----- ---- ---------------- ------------------------ ------ ------------------
ethernet1/1         16    1    trust            vr:Main Router           0      192.0.2.1/28
ethernet1/1.10      256   1    Guest Wifi       vr:Main Router           10     192.0.2.17/28
ethernet1/1.20      257   1    Zone 7           vr:default               20     192.0.2.33/28
ethernet1/1.30      258   1    trust            vr:Router 7              30
ethernet1/1.40      259   1    trust            vr:Router 7              40     dhcp
ethernet1/2         17    1                     N/A                      0      N/A
ethernet1/3         18    0                     ha                       0      198.51.100.1/30
hsci                8     0                     N/A                      0      198.51.100.5/30
ethernet1/4         19    1    edge             logical-router:Edge LR   0      203.0.113.1/29
                                                                                203.0.113.9/29
ethernet1/5         20    1    a-zone-name-of-thirty-one-chars vr:a-router-name-of-31-charactersx 0 203.0.113.17/29
"""


@pytest.mark.parametrize(
    ("name", "vsys", "forwarding", "tag", "addresses"),
    [
        ("ethernet1/1", "1", "vr:Main Router", "0", ["192.0.2.1/28"]),
        ("ethernet1/1.10", "1", "vr:Main Router", "10", ["192.0.2.17/28"]),
        ("ethernet1/1.20", "1", "vr:default", "20", ["192.0.2.33/28"]),
        ("ethernet1/1.30", "1", "vr:Router 7", "30", []),
        ("ethernet1/1.40", "1", "vr:Router 7", "40", []),
        ("ethernet1/2", "1", "", "0", []),
        ("ethernet1/3", "0", "ha", "0", ["198.51.100.1/30"]),
        ("hsci", "0", "", "0", ["198.51.100.5/30"]),
        ("ethernet1/4", "1", "logical-router:Edge LR", "0", ["203.0.113.1/29", "203.0.113.9/29"]),
        ("ethernet1/5", "1", "vr:a-router-name-of-31-charactersx", "0", ["203.0.113.17/29"]),
    ],
)
def test_parse_logical_interfaces_reads_each_row(name, vsys, forwarding, tag, addresses):
    """Names with spaces, digits or no room left in the column do not shift the other fields."""
    rows = {row.name: row for row in _parse_logical_interfaces(_LOGICAL)[0]}
    assert len(rows) == 10
    row = rows[name]
    assert (row.vsys, row.forwarding, row.tag, row.addresses) == (vsys, forwarding, tag, addresses)


def test_parse_logical_interfaces_returns_the_firewalls_count():
    """The count line is returned as is, or None when the output has none."""
    assert _parse_logical_interfaces(_LOGICAL)[1] == 10
    assert _parse_logical_interfaces("total 4 logical interfaces\n")[1] is None
    assert _parse_logical_interfaces("") == ([], None)


def test_parse_logical_interfaces_drops_an_address_after_an_unreadable_row():
    """An address-only line belongs to the row above it, never to an earlier one."""
    text = (
        "ethernet1/1  16  1  trust  vr:default  0  192.0.2.1/28\n"
        "a row nobody can read\n"
        "                                          192.0.2.9/28\n"
    )
    rows, _ = _parse_logical_interfaces(text)
    assert [(r.name, r.addresses) for r in rows] == [("ethernet1/1", ["192.0.2.1/28"])]


@pytest.mark.parametrize(
    ("zone", "column", "forwarding"),
    [("", "ha", "ha"), ("ha", "", ""), ("dmz ha", "", ""), ("trust", "vlan:lab ha", "")],
)
def test_parse_logical_interfaces_tells_an_ha_link_from_a_name(zone, column, forwarding):
    """An HA link has no zone; a zone or VLAN object can be called "ha" as well."""
    rows, _ = _parse_logical_interfaces(f"ethernet1/1         16    1    {zone:<16} {column:<24} 0      192.0.2.1/28\n")
    assert [(r.name, r.forwarding, r.addresses) for r in rows] == [("ethernet1/1", forwarding, ["192.0.2.1/28"])]


def test_parse_logical_interfaces_reads_both_address_families():
    """The lines below a row can mix IPv4 and IPv6."""
    text = (
        "ethernet1/1  16  1  trust  vr:default  0  192.0.2.1/28\n"
        "                                          2001:db8::1/64\n"
        "                                          192.0.2.9/28\n"
    )
    rows, _ = _parse_logical_interfaces(text)
    assert [(r.name, r.addresses) for r in rows] == [("ethernet1/1", ["192.0.2.1/28", "2001:db8::1/64", "192.0.2.9/28"])]


def test_parse_logical_interfaces_keeps_the_row_of_an_impossible_address():
    """The interface is real even when its address is not."""
    rows, _ = _parse_logical_interfaces("ethernet1/1  16  1  trust  vr:default  0  999.0.2.1/28\n")
    assert [(r.name, r.addresses) for r in rows] == [("ethernet1/1", [])]


@pytest.mark.parametrize("filler", [" " * 20000, "1 " * 10000, "a 1 " * 5000])
def test_parse_logical_interfaces_is_fast_on_a_long_line(filler):
    """The time to read a line grows with its length, not with its square."""
    start = time.perf_counter()
    _parse_logical_interfaces(f"ethernet1/1 16 1 {filler}x y")
    assert time.perf_counter() - start < 1


class _RecordingDevice(FakeCLIDevice):
    """A fake SSH session that notes each command, and can fail or answer some itself."""

    def __init__(self, mock_dir, replies=None):
        super().__init__(mock_dir)
        self.commands = []
        self._replies = replies or {}

    def send_command(self, command, **kwargs):
        """Return the canned reply for *command*, raise it if it is an error, else read the mock file."""
        self.commands.append(command)
        reply = self._replies.get(command)
        if isinstance(reply, Exception):
            raise reply
        return super().send_command(command, **kwargs) if reply is None else reply


def _ssh_driver(method, scenario="names_with_spaces", replies=None):
    """Return an SSH driver on a mock scenario, without opening a session."""
    driver = object.__new__(PANOSSHDriver)
    driver.hostname = "fw-a"
    driver.device = _RecordingDevice(Path(__file__).parent / "mock_data" / method / scenario, replies)
    return driver


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]


_TWO_ROWS = (
    "ethernet1/1      16   1  trust  vr:default  0    192.0.2.1/28\n"
    "ethernet1/1.100  256  1  trust  vr:default  100  192.0.2.17/28\n"
)


def _run_logical_getters(logical):
    """Call every getter that needs the logical table, as one run does."""
    driver = _ssh_driver("test_get_interfaces", replies={"show interface logical": logical})
    driver.get_interfaces()
    driver.get_interfaces_ip()
    driver.get_network_instances()
    return driver


def test_warns_once_when_rows_are_missing(caplog):
    """Rows the driver cannot read are reported once per run, not once per getter."""
    _run_logical_getters("total configured logical interfaces: 3\n" + _TWO_ROWS + "a row nobody can read\n")
    assert [w for w in _warnings(caplog) if "logical interfaces" in w] == [
        "paloalto_panos_ssh: fw-a: read 2 of the 3 logical interfaces the firewall lists; the others are missing from this run"
    ]


@pytest.mark.parametrize("header", ["total configured logical interfaces: 2\n", ""])
def test_does_not_warn_when_no_row_is_missing(caplog, header):
    """No warning when every row was read, or when the firewall gives no count."""
    _run_logical_getters(header + _TWO_ROWS)
    assert [w for w in _warnings(caplog) if "logical interfaces" in w] == []


def test_reads_the_logical_table_once_per_run():
    """The getters share one read of the table."""
    assert _run_logical_getters(_TWO_ROWS).device.commands.count("show interface logical") == 1


def test_a_failed_read_of_the_logical_table_is_not_kept():
    """After an error the next getter asks again."""
    driver = _ssh_driver("test_get_interfaces_ip", replies={"show interface logical": OSError("timed out")})
    with pytest.raises(OSError, match="timed out"):
        driver.get_interfaces_ip()
    driver.device = FakeCLIDevice(Path(__file__).parent / "mock_data" / "test_get_interfaces_ip" / "names_with_spaces")
    assert "ethernet1/1.100" in driver.get_interfaces_ip()


_HA_COMMAND = "show high-availability state"


def _ha_text(scenario):
    path = Path(__file__).parent / "mock_data" / "test_get_interfaces_ip" / scenario / "show_high-availability_state.txt"
    return path.read_text(encoding="utf-8")


def test_ha_state_reads_the_local_unit_not_the_peer():
    """The peer's state follows in the same output and must not be used."""
    assert _ha_state_from_text(_ha_text("ha_passive")) == HaState(True, "Active-Passive", "passive")
    assert _ha_state_from_text(_ha_text("ha_active")) == HaState(True, "Active-Passive", "active")


@pytest.mark.parametrize(
    ("pair", "unit", "mode"),
    [
        ("", "    Mode: Active-Passive\n", "Active-Passive"),
        ("  Mode: Active-Active\n", "    Mode: Active-Passive\n", "Active-Passive"),
        ("  Mode: Active-Passive\n", "    Mode:\n", "Active-Passive"),
        ("", "", ""),
    ],
)
def test_ha_state_takes_the_mode_of_the_unit_or_else_of_the_pair(pair, unit, mode):
    """The unit's own mode goes before the pair's; the peer's is never used."""
    text = f"Group 1:\n{pair}  Local Information:\n{unit}    State: passive\n  Peer Information:\n    Mode: Active-Active\n"
    assert _ha_state_from_text(text) == HaState(True, mode, "passive")


def test_ha_state_without_a_local_state_does_not_borrow_another_line():
    """A blank local field stays blank."""
    text = "Group 1:\n  Local Information:\n    Mode:\n    State:\n    Version: 1\n  Peer Information:\n    State: active\n"
    assert _ha_state_from_text(text) == HaState(True, "", "")


@pytest.mark.parametrize(
    ("text", "expected"),
    [("HA not enabled\n", False), ("", None), ("Invalid syntax.\n", None), ("Unknown command: show\n", None)],
)
def test_ha_state_off_or_unreadable(text, expected):
    """HA off is an answer; a refused command is not."""
    assert _ha_state_from_text(text) == HaState(enabled=expected)


@pytest.mark.parametrize(
    ("reply", "warning"),
    [
        (OSError("read\n timed out"), "paloalto_panos_ssh: fw-a: could not read the HA state: read timed out; sending every address"),
        ("Invalid syntax.\n", "paloalto_panos_ssh: fw-a: could not read the HA state; sending every address"),
    ],
)
def test_an_unknown_ha_state_keeps_every_address(caplog, reply, warning):
    """A failed or refused HA command costs one warning, never an address."""
    driver = _ssh_driver("test_get_interfaces_ip", "ha_passive", {_HA_COMMAND: reply})
    assert driver.get_interfaces_ip() == _ssh_driver("test_get_interfaces_ip", "ha_active").get_interfaces_ip()
    assert _warnings(caplog) == [warning]


def test_get_interfaces_ip_sends_each_address_under_its_family():
    """An interface can have an IPv6 address first, or no IPv4 address at all."""
    logical = (
        "ethernet1/1      16   1  trust  vr:default  0    192.0.2.1/28\n"
        "                                                 2001:db8::1/64\n"
        "ethernet1/2      17   1  trust  vr:default  0    2001:db8:0:1::1/64\n"
    )
    ips = _ssh_driver("test_get_interfaces_ip", "ha_off", {"show interface logical": logical}).get_interfaces_ip()
    assert ips["ethernet1/1"] == {
        "ipv4": {"192.0.2.1": {"prefix_length": 28}},
        "ipv6": {"2001:db8::1": {"prefix_length": 64}},
    }
    assert ips["ethernet1/2"] == {"ipv6": {"2001:db8:0:1::1": {"prefix_length": 64}}}


def test_the_ha_state_is_asked_last():
    """A reply that arrives late must not end up in another command's output."""
    driver = _ssh_driver("test_get_interfaces_ip", "ha_passive")
    driver.get_interfaces_ip()
    assert driver.device.commands[-1] == _HA_COMMAND


@pytest.mark.parametrize(
    ("pair", "messages"),
    [
        ("ha_off", []),
        ("ha_active", []),
        (
            "ha_passive",
            ["paloalto_panos_ssh: fw-a: this unit is passive in an active/passive pair; sending only its management and HA-link addresses"],
        ),
    ],
)
def test_ha_logging(caplog, pair, messages):
    """Only a unit that holds addresses back says so."""
    caplog.set_level("INFO")
    _ssh_driver("test_get_interfaces_ip", pair).get_interfaces_ip()
    assert [r.getMessage() for r in caplog.records] == messages


@pytest.mark.parametrize("pair", ["ha_active", "ha_passive", "ha_off"])
def test_get_interfaces_ip_parity(pair):
    """Both transports send the same addresses for the same unit."""
    xml, ssh = _run_both_panos_drivers(pair, "get_interfaces_ip")
    assert xml == ssh


def test_get_interfaces_vlans_parity():
    """Both transports report each sub-interface's tag, and nothing for its parent."""
    xml, ssh = _run_both_panos_drivers("tagged_subinterfaces", "get_interfaces_vlans")
    assert xml == ssh
    assert {name: info["tagged"] for name, info in ssh.items()} == {"ethernet1/1.100": [110], "ethernet1/1.200": [200]}


def test_get_network_instances_parity():
    """Both transports put the same interfaces in the same virtual routers."""
    xml, ssh = _run_both_panos_drivers("names_with_spaces", "get_network_instances")
    assert xml == ssh
