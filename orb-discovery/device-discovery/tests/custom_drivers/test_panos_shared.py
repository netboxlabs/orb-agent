"""Unit tests for custom_napalm._panos, the rules both PAN-OS drivers share."""

import pytest

from custom_napalm._panos import HaState, is_own_address, is_standby, subinterface_vlans


@pytest.mark.parametrize(
    ("ha", "expected"),
    [
        (HaState(enabled=False), False),
        (HaState(True, "Active-Passive", "active"), False),
        (HaState(True, "Active-Passive", "passive"), True),
        (HaState(True, "Active-Passive", "suspended"), True),
        (HaState(True, "Active-Passive", "non-functional"), True),
        (HaState(True, "Active-Passive", "initial"), True),
        (HaState(True, "active-passive", "tentative"), True),
        (HaState(True, "Active-Active", "active-secondary"), False),
        (HaState(True, "Active-Active", "suspended"), False),
        (HaState(enabled=None), None),
        (HaState(True, "Active-Passive", ""), None),
        (HaState(True, "", "passive"), None),
        (HaState(True, "Something-New", "passive"), None),
    ],
)
def test_is_standby(ha, expected):
    """Only a unit known to be the inactive half of an active/passive pair is a standby."""
    assert is_standby(ha) is expected


@pytest.mark.parametrize(
    ("forwarding", "vsys", "expected"),
    [
        ("ha", "0", True),
        ("ha", "1", True),
        ("N/A", "0", True),
        ("", "0", True),
        ("vr:default", "1", False),
        ("vr:default", "0", False),
        ("logical-router:default", "0", False),
        ("N/A", "1", False),
        ("", "", False),
    ],
)
def test_is_own_address(forwarding, vsys, expected):
    """HA links are addressed per unit; everything else is shared by the pair."""
    assert is_own_address(forwarding, vsys) is expected


def _tagged(vid):
    return {"mode": "trunk", "tagged": [vid], "untagged": None}


def test_subinterface_vlans_uses_the_tag_not_the_name():
    """The number after the dot is a label an operator picks; the tag is what goes on the wire."""
    assert subinterface_vlans([("ethernet1/1.100", "110"), ("ae1.20", 20)]) == {
        "ethernet1/1.100": _tagged(110),
        "ae1.20": _tagged(20),
    }


@pytest.mark.parametrize(
    ("name", "tag"),
    [
        ("ethernet1/1", "0"),
        ("ethernet1/1.5", None),
        ("ethernet1/1.5", ""),
        ("ethernet1/1.5", "4095"),
        ("ethernet1/1.5", "untagged"),
        ("vlan", "10"),
        ("vlan.10", "10"),
    ],
)
def test_subinterface_vlans_leaves_out(name, tag):
    """No tag, a tag that is no VLAN ID, and the firewall's own VLAN interfaces give nothing."""
    assert subinterface_vlans([(name, tag)]) == {}
