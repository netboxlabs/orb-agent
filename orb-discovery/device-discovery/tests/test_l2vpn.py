#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""Tests for L2VPN discovery: the runner's dispatch and the translation."""

import logging
from unittest.mock import MagicMock

import pytest

from device_discovery.l2vpn import build_discovered_l2vpns
from device_discovery.policy.models import Config, Defaults, Options, VlanParameters
from device_discovery.policy.runner import PolicyRunner
from device_discovery.translate import _build_vlan_cache, translate_data

_VLANS = {
    "10": {"name": "users", "interfaces": ["1/5"]},
    "20": {"name": "servers", "interfaces": []},
    "30": {"name": "voice", "interfaces": []},
}

_L2VPNS = {
    "10020": {"name": "servers", "type": "spb", "vlans": [20]},
    "10010": {"name": "users", "type": "spb", "vlans": [10]},
}


def _runner(discover_l2vpns: bool) -> PolicyRunner:
    runner = PolicyRunner()
    runner.name = "test-policy"
    runner.config = Config(defaults=Defaults(), options=Options(discover_l2vpns=discover_l2vpns))
    return runner


def _data(l2vpns=_L2VPNS, defaults=None, options=None):
    return {
        "driver": "fe",
        "device": {
            "hostname": "switch1",
            "model": "Model",
            "vendor": "Vendor",
            "serial_number": "SN1",
            "os_version": "9.4",
        },
        "interface": {"1/5": {"is_enabled": True, "speed": 1000}},
        "interface_ip": {},
        "vlan": _VLANS,
        "defaults": defaults or Defaults(),
        "options": options or Options(discover_l2vpns=True),
        "l2vpns": l2vpns,
    }


def _kinds(entities):
    return [entity.WhichOneof("entity") for entity in entities]


def test_collect_l2vpns_skips_when_off() -> None:
    """discover_l2vpns=False: no driver call, no data."""
    runner = _runner(False)
    device = MagicMock()
    data: dict = {}
    runner._collect_l2vpns(runner.config, device, data, "host")
    assert data == {}
    assert not device.get_l2vpns.called


def test_collect_l2vpns_skips_when_driver_lacks_method() -> None:
    """A driver without get_l2vpns: no data."""
    runner = _runner(True)
    data: dict = {}
    runner._collect_l2vpns(runner.config, MagicMock(spec=["get_vlans"]), data, "host")
    assert data == {}


def test_collect_l2vpns_calls_when_enabled() -> None:
    """discover_l2vpns=True: the payload is stored."""
    runner = _runner(True)
    device = MagicMock()
    device.get_l2vpns = MagicMock(return_value=_L2VPNS)
    data: dict = {}
    runner._collect_l2vpns(runner.config, device, data, "host")
    assert data["l2vpns"] == _L2VPNS


def test_collect_l2vpns_swallows_driver_exception(caplog) -> None:
    """A raising driver: WARNING, no data, no propagation."""
    runner = _runner(True)
    device = MagicMock()
    device.get_l2vpns = MagicMock(side_effect=RuntimeError("boom"))
    data: dict = {}
    with caplog.at_level(logging.WARNING, logger="device_discovery.policy.runner"):
        runner._collect_l2vpns(runner.config, device, data, "host")
    assert data == {}
    assert any("Error getting L2VPNs" in r.message and "boom" in r.message for r in caplog.records)


def test_l2vpns_and_terminations_are_emitted() -> None:
    """One L2VPN per service and one termination per VLAN, ordered by identifier."""
    entities = list(translate_data(_data()))
    l2vpns = [e.l2vpn for e in entities if e.HasField("l2vpn")]
    terminations = [e.l2vpn_termination for e in entities if e.HasField("l2vpn_termination")]

    assert [(v.name, v.type, v.identifier) for v in l2vpns] == [
        ("users", "spb", 10010),
        ("servers", "spb", 10020),
    ]
    assert l2vpns[0].slug == ""
    assert [(t.l2vpn.name, t.l2vpn.identifier, t.assigned_object_vlan.vid) for t in terminations] == [
        ("users", 10010, 10),
        ("servers", 10020, 20),
    ]
    kinds = _kinds(entities)
    assert kinds.index("l2vpn") > max(i for i, kind in enumerate(kinds) if kind == "vlan")


def test_termination_refers_to_the_emitted_vlan() -> None:
    """The termination's VLAN is the VLAN entity of the run, group included."""
    defaults = Defaults(site="DC1", tags=["discovered"], vlan=VlanParameters(group="fabric"))
    entities = list(translate_data(_data(defaults=defaults)))
    vlans = {e.vlan.vid: e.vlan for e in entities if e.HasField("vlan")}
    terminations = [e.l2vpn_termination for e in entities if e.HasField("l2vpn_termination")]
    assert terminations
    for termination in terminations:
        assert termination.assigned_object_vlan == vlans[termination.assigned_object_vlan.vid]
        assert termination.assigned_object_vlan.group.name == "fabric"
    l2vpn = next(e.l2vpn for e in entities if e.HasField("l2vpn"))
    assert [tag.name for tag in l2vpn.tags] == ["discovered"]


def test_nothing_is_emitted_when_off() -> None:
    """With discover_l2vpns off, a pre-populated payload emits nothing."""
    entities = list(translate_data(_data(options=Options())))
    assert "l2vpn" not in _kinds(entities)
    assert "l2vpn_termination" not in _kinds(entities)


def test_vlan_the_device_did_not_report_gets_no_termination() -> None:
    """Only VLANs of get_vlans() are terminated; the L2VPN is still emitted."""
    payload = {"10040": {"name": "printers", "type": "spb", "vlans": [40, 10]}}
    entities = list(translate_data(_data(l2vpns=payload)))
    terminations = [e.l2vpn_termination for e in entities if e.HasField("l2vpn_termination")]
    assert [t.assigned_object_vlan.vid for t in terminations] == [10]
    assert [e.l2vpn.name for e in entities if e.HasField("l2vpn")] == ["printers"]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"10010": {"name": "", "type": "spb", "vlans": [10]}}, "has no name"),
        ({"10010": {"name": "users", "type": "isid", "vlans": [10]}}, "unknown type"),
        ({"10010": {"name": "users", "vlans": [10]}}, "unknown type"),
        ({"users": {"name": "users", "type": "spb", "vlans": [10]}}, "not an L2VPN entry"),
        ({"-1": {"name": "users", "type": "spb", "vlans": [10]}}, "not an L2VPN entry"),
        ({"10010": ["users"]}, "not an L2VPN entry"),
        (["users"], "not a dict"),
    ],
)
def test_malformed_entries_are_skipped(payload, message, caplog) -> None:
    """Entries NetBox could not take are skipped with a warning."""
    cache = _build_vlan_cache(_VLANS, Defaults())
    with caplog.at_level(logging.WARNING, logger="device_discovery.l2vpn"):
        assert build_discovered_l2vpns(payload, cache, Defaults()) == []
    assert any(message in r.getMessage() for r in caplog.records)


def test_duplicate_name_keeps_the_first(caplog) -> None:
    """L2VPN names are unique in NetBox: a second entry of a name is skipped."""
    payload = {
        "10010": {"name": "users", "type": "spb", "vlans": [10]},
        "10011": {"name": " users ", "type": "spb", "vlans": [20]},
    }
    cache = _build_vlan_cache(_VLANS, Defaults())
    with caplog.at_level(logging.WARNING, logger="device_discovery.l2vpn"):
        entities = build_discovered_l2vpns(payload, cache, Defaults())
    assert [e.l2vpn.identifier for e in entities if e.HasField("l2vpn")] == [10010]
    assert [e.l2vpn_termination.assigned_object_vlan.vid for e in entities if e.HasField("l2vpn_termination")] == [10]
    assert any("Duplicate L2VPN name" in r.getMessage() for r in caplog.records)


def test_vlans_are_optional_and_cleaned() -> None:
    """No vlans: the L2VPN alone. Repeated and non-integer IDs are dropped."""
    cache = _build_vlan_cache(_VLANS, Defaults())
    payload = {
        10010: {"name": "users", "type": "spb"},
        10020: {"name": "servers", "type": "spb", "vlans": [20, 20, "30", True, None]},
    }
    entities = build_discovered_l2vpns(payload, cache, Defaults())
    assert _kinds(entities) == ["l2vpn", "l2vpn", "l2vpn_termination"]
    assert entities[2].l2vpn_termination.assigned_object_vlan.vid == 20
    assert build_discovered_l2vpns(None, cache, Defaults()) == []
    assert build_discovered_l2vpns({}, cache, Defaults()) == []


def _interface_terminations(entities):
    return [
        (e.l2vpn_termination.l2vpn.name, e.l2vpn_termination.assigned_object_interface.name)
        for e in entities
        if e.HasField("l2vpn_termination") and e.l2vpn_termination.HasField("assigned_object_interface")
    ]


def test_interfaces_terminate_their_l2vpn() -> None:
    """An interface attached to a service directly: a termination on the interface."""
    payload = {
        "20500": {"name": "cust-a", "type": "spb", "vlans": [], "interfaces": ["1/5", "1/5", "1/99", 7]},
        "10010": {"name": "users", "type": "spb", "vlans": [10], "interfaces": []},
    }
    entities = list(translate_data(_data(l2vpns=payload)))
    assert _interface_terminations(entities) == [("cust-a", "1/5")]
    termination = next(
        e.l2vpn_termination for e in entities if e.HasField("l2vpn_termination") and e.l2vpn_termination.l2vpn.name == "cust-a"
    )
    interface = next(e.interface for e in entities if e.HasField("interface"))
    assert termination.l2vpn.identifier == 20500
    assert termination.assigned_object_interface.device.name == interface.device.name == "switch1"
    assert termination.assigned_object_interface.type == interface.type
    assert [e.l2vpn.name for e in entities if e.HasField("l2vpn")] == ["users", "cust-a"]


def test_interface_of_two_l2vpns_gets_no_termination(caplog) -> None:
    """NetBox allows an interface one termination: none rather than one picked."""
    payload = {
        "20500": {"name": "cust-a", "type": "spb", "interfaces": ["1/5"]},
        "20501": {"name": "cust-b", "type": "spb", "interfaces": ["1/5"]},
    }
    with caplog.at_level(logging.WARNING, logger="device_discovery.l2vpn"):
        entities = list(translate_data(_data(l2vpns=payload)))
    assert _interface_terminations(entities) == []
    assert [e.l2vpn.name for e in entities if e.HasField("l2vpn")] == ["cust-a", "cust-b"]
    assert any("member of 2 L2VPNs (cust-a, cust-b)" in r.getMessage() for r in caplog.records)
