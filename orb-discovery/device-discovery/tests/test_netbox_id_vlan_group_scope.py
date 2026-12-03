#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""A netbox_id target sends no VLAN group scope that rests on the placeholder site."""

from netboxlabs.diode.sdk.diode.v1 import ingester_pb2 as pb

from device_discovery.policy.models import (
    UNDEFINED_PLACEHOLDER,
    Defaults,
    Options,
    VlanGroupParameters,
    VlanParameters,
)
from device_discovery.translate import translate_data

_IFACE = {
    "is_up": True,
    "is_enabled": True,
    "description": "",
    "last_flapped": 0.0,
    "mtu": 1500,
    "speed": 1000,
    "mac_address": "",
}


def _translate(defaults: Defaults, netbox_id: int | None) -> list[pb.Entity]:
    """Translate a switch with an access port, a trunk, a VLAN only the trunk names and an SVI."""
    data = {
        "driver": "ios",
        "device": {
            "hostname": "sw1",
            "vendor": "Acme",
            "model": "AX-1000",
            "os_version": "1.0",
            "serial_number": "SN0001",
            "uptime": 1000,
            "interface_list": ["Gi1/0/1", "Gi1/0/24", "Vlan10"],
            "fqdn": "sw1.example.com",
        },
        "interface": {"Gi1/0/1": dict(_IFACE), "Gi1/0/24": dict(_IFACE), "Vlan10": dict(_IFACE)},
        "interface_ip": {"Vlan10": {"ipv4": {"192.0.2.1": {"prefix_length": 24}}}},
        "vlan": {"1": {"name": "default"}, "10": {"name": "DATA"}},
        "interfaces_vlans": {
            "Gi1/0/1": {"mode": "access", "tagged": [], "untagged": 10},
            "Gi1/0/24": {"mode": "trunk", "tagged": [10, 99], "untagged": 1},
        },
        "defaults": defaults,
        "options": Options(emit_prefix_vlan="svi-name"),
        "netbox_id": netbox_id,
    }
    return list(translate_data(data))


def _groups(entities: list[pb.Entity]) -> list[pb.VLANGroup]:
    """Every VLAN group the payload carries: on the VLANs, the interfaces' refs and the SVI's prefix."""
    vlans = [e.vlan for e in entities if e.HasField("vlan")]
    for e in entities:
        if e.HasField("interface"):
            iface = e.interface
            if iface.HasField("untagged_vlan"):
                vlans.append(iface.untagged_vlan)
            vlans.extend(iface.tagged_vlans)
    prefix_vlans = [e.prefix.vlan for e in entities if e.HasField("prefix") and e.prefix.HasField("vlan")]
    assert prefix_vlans, "the SVI's prefix carries its VLAN"
    vlans.extend(prefix_vlans)
    groups = [v.group for v in vlans if v.HasField("group")]
    assert len(groups) >= 7, "the VLANs, the stub, the interfaces' refs and the prefix all carry the group"
    return groups


def _defaults(group, site: str | None = None) -> Defaults:
    defaults = Defaults(vlan=VlanParameters(group=group))
    if site:
        defaults.site = site
    return defaults


def test_netbox_id_vlan_group_goes_without_the_placeholder_site_scope():
    """
    A bare group name takes the device's site, the placeholder when none is set.

    With netbox_id the device keeps its own site, so the group goes without the
    placeholder: scoped to it, the group holds the VLANs that targets without
    netbox_id send there, as in snmp-discovery and gnmi-discovery.
    """
    for group in _groups(_translate(_defaults("G1"), 42)):
        assert group.name == "G1"
        assert group.WhichOneof("scope") is None, "no placeholder scope on the group"

    for group in _groups(_translate(_defaults("G1"), None)):
        assert group.scope_site.name == UNDEFINED_PLACEHOLDER, "without netbox_id the group stays in the device's site"

    for group in _groups(_translate(_defaults("G1", site="DC1"), 42)):
        assert group.scope_site.name == "DC1", "a configured site still scopes the group"


def test_netbox_id_vlan_group_goes_without_a_placeholder_location_scope():
    """
    A location is unique only within its site, so a location scope takes the device's site.

    Sent without that site, the location would be looked up by its name in any
    site and could not be created, so the group goes without a scope.
    """
    group = VlanGroupParameters(name="G1", scope_location="Row 1")
    for g in _groups(_translate(_defaults(group), 42)):
        assert g.WhichOneof("scope") is None, "no location in the placeholder site"

    for g in _groups(_translate(_defaults(group), None)):
        assert g.scope_location.name == "Row 1"
        assert g.scope_location.site.name == UNDEFINED_PLACEHOLDER

    for g in _groups(_translate(_defaults(group, site="DC1"), 42)):
        assert g.scope_location.name == "Row 1"
        assert g.scope_location.site.name == "DC1", "a configured site still places the location"


def test_netbox_id_vlan_group_keeps_a_real_scope():
    """A scope that never rests on the placeholder is sent as configured."""
    group = VlanGroupParameters(name="G1", scope_region="Europe")
    for g in _groups(_translate(_defaults(group), 42)):
        assert g.scope_region.name == "Europe"


def _translate_stack(defaults: Defaults, netbox_id: int | None) -> list[pb.Entity]:
    """Translate a two-member stack with an access port on the first member."""
    member = {"model": "AX-1000", "priority": 15, "state": "ready"}
    data = {
        "driver": "ios",
        "device": {
            "hostname": "stack1",
            "vendor": "Acme",
            "model": "AX-1000",
            "os_version": "1.0",
            "serial_number": "SN0001",
            "uptime": 1000,
            "fqdn": "stack1.example.com",
            "interface_list": [],
        },
        "interface": {"GigabitEthernet1/0/1": dict(_IFACE), "GigabitEthernet2/0/1": dict(_IFACE)},
        "interface_ip": {},
        "vlan": {"10": {"name": "DATA"}},
        "interfaces_vlans": {"GigabitEthernet1/0/1": {"mode": "access", "tagged": [], "untagged": 10}},
        "chassis_members": {
            "members": [
                {**member, "id": 1, "serial": "SN0001", "role": "active", "mac": "aabb.cc00.0001"},
                {**member, "id": 2, "serial": "SN0002", "role": "standby", "mac": "aabb.cc00.0002"},
            ],
            "domain": None,
        },
        "target_hostname": "stack1",
        "defaults": defaults,
        "options": Options(),
        "netbox_id": netbox_id,
    }
    entities = list(translate_data(data))
    assert any(e.HasField("virtual_chassis") for e in entities), "translated as a stack"
    return entities


def test_netbox_id_stack_vlan_group_goes_without_the_placeholder_site_scope():
    """A stack is translated on its own path, and drops the placeholder scope too."""
    def stack_groups(entities):
        groups = [e.vlan.group for e in entities if e.HasField("vlan")]
        groups += [e.interface.untagged_vlan.group for e in entities
                   if e.HasField("interface") and e.interface.HasField("untagged_vlan")]
        assert len(groups) == 2, "the VLAN and the access port's ref carry the group"
        return groups

    for group in stack_groups(_translate_stack(_defaults("G1"), 42)):
        assert group.WhichOneof("scope") is None, "no placeholder scope on the group"
    for group in stack_groups(_translate_stack(_defaults("G1"), None)):
        assert group.scope_site.name == UNDEFINED_PLACEHOLDER


def test_netbox_id_vlan_group_goes_without_a_siteless_location_scope():
    """
    A site set to nothing is no site, as the netbox_id placement checks hold.

    The location then goes without a site, so the group goes without a scope,
    as it does with the placeholder.
    """
    group = VlanGroupParameters(name="G1", scope_location="Row 1")
    for site in (None, "", " "):
        defaults = Defaults(site=site, vlan=VlanParameters(group=group))
        for g in _groups(_translate(defaults, 42)):
            assert g.WhichOneof("scope") is None, f"no site-less location scope with site={site!r}"

    defaults = Defaults(site=None, vlan=VlanParameters(group=group))
    for g in _groups(_translate(defaults, None)):
        assert g.scope_location.name == "Row 1", "without netbox_id the location scope is sent as before"


def test_netbox_id_vlan_group_goes_without_a_blank_site_scope():
    """A bare group name in a blank site rests on no site, so the group goes without a scope."""
    for site in ("", " "):
        defaults = Defaults(site=site, vlan=VlanParameters(group="G1"))
        for g in _groups(_translate(defaults, 42)):
            assert g.WhichOneof("scope") is None, f"no blank site scope with site={site!r}"
