"""Tests for vlan.names, the name sent for a VLAN ID whatever the device reports."""

import pytest
import yaml
from netboxlabs.diode.sdk.ingester import Device, Entity, Interface
from pydantic import ValidationError

from device_discovery.interface import build_interface_entities
from device_discovery.policy.manager import PolicyManager
from device_discovery.policy.models import Defaults, Options, VlanParameters
from device_discovery.policy.runner import merge_override_defaults
from device_discovery.translate import (
    _build_vlan_cache,
    _ensure_vlan,
    apply_interface_vlans,
    translate_vlan,
)


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        ({1: "default", 20: "users"}, {1: "default", 20: "users"}),
        # The agent re-encodes a policy from Fleet with string keys.
        ({"1": "default", "4094": "top"}, {1: "default", 4094: "top"}),
        ({1: "  default "}, {1: "default"}),
        ({100: "0100"}, {100: "0100"}),
        ({1: "ä" * 64}, {1: "ä" * 64}),
        ({}, None),
        (None, None),
    ],
)
def test_names_parse(names, expected):
    """VLAN IDs are integers or decimal strings, and names are trimmed text."""
    assert VlanParameters(names=names).names == expected


@pytest.mark.parametrize(
    ("names", "error"),
    [
        ([1, 2], "expected a mapping of VLAN ID to name"),
        ({0: "none"}, '"0" is not a VLAN ID (1-4094)'),
        ({4095: "none"}, '"4095" is not a VLAN ID (1-4094)'),
        ({-1: "none"}, '"-1" is not a VLAN ID (1-4094)'),
        ({"default": "one"}, '"default" is not a VLAN ID (1-4094)'),
        ({"+1": "one"}, '"+1" is not a VLAN ID (1-4094)'),
        ({" 1": "one"}, '" 1" is not a VLAN ID (1-4094)'),
        ({"²": "one"}, '"²" is not a VLAN ID (1-4094)'),
        ({1.0: "one"}, '"1.0" is not a VLAN ID (1-4094)'),
        ({True: "one"}, '"True" is not a VLAN ID (1-4094)'),
        ({1: "default", "1": "Default"}, "VLAN 1 is named twice"),
        ({100: 64}, "VLAN 100: the name must be text; quote it"),
        ({1: True}, "VLAN 1: the name must be text; quote it"),
        ({1: ["a"]}, "VLAN 1: the name must be text; quote it"),
        ({1: None}, "VLAN 1 has no name"),
        ({1: "  "}, "VLAN 1 has no name"),
        ({1: "a" * 65}, "VLAN 1: the name is longer than 64 characters"),
        ({1: "a\x00b"}, "VLAN 1: the name contains a control character"),
        ({1: "a\tb"}, "VLAN 1: the name contains a control character"),
        ({1: "a\nb"}, "VLAN 1: the name contains a control character"),
        ({1: "a\x7fb"}, "VLAN 1: the name contains a control character"),
        ({30: "users", 20: "users"}, 'VLAN 20 and VLAN 30 are both named "users"'),
    ],
)
def test_names_refused(names, error):
    """A map NetBox would refuse, or that YAML read differently than written, is refused."""
    with pytest.raises(ValidationError) as exc:
        VlanParameters(names=names)
    assert error in str(exc.value)


def test_names_from_yaml():
    """YAML integer and string keys both work; an unquoted 0100 or on is not a name."""
    parsed = yaml.safe_load("names:\n  1: default\n  '20': users\n")
    assert VlanParameters.model_validate(parsed).names == {1: "default", 20: "users"}
    with pytest.raises(ValidationError, match="VLAN 100: the name must be text; quote it"):
        VlanParameters.model_validate(yaml.safe_load("names:\n  100: 0100\n"))
    with pytest.raises(ValidationError, match="VLAN 1: the name must be text; quote it"):
        VlanParameters.model_validate(yaml.safe_load("names:\n  1: on\n"))


def test_override_names_replace_the_policy_map():
    """A target's map replaces the policy's whole map; without one, or with an empty one, the policy's stays."""
    base = Defaults(vlan=VlanParameters(names={1: "default", 20: "users"}))

    merged = merge_override_defaults(base, Defaults(vlan=VlanParameters(names={1: "Default"})))
    assert merged.vlan.names == {1: "Default"}

    merged = merge_override_defaults(base, Defaults(vlan=VlanParameters(description="d")))
    assert merged.vlan.names == {1: "default", 20: "users"}

    merged = merge_override_defaults(base, Defaults(vlan=VlanParameters(names={})))
    assert merged.vlan.names == {1: "default", 20: "users"}


def _defaults(names) -> Defaults:
    return Defaults(vlan=VlanParameters(names=names))


def test_translate_vlan_uses_the_configured_name():
    """The configured name replaces the device's; a VLAN ID outside the map keeps the device's name."""
    defaults = _defaults({1: "default"})
    assert translate_vlan("1", "Default", defaults).name == "default"
    assert translate_vlan("20", "users", defaults).name == "users"


def test_stub_uses_the_configured_name():
    """A VLAN known only from an interface reference gets the configured name instead of VLAN<vid>."""
    defaults = _defaults({30: "voice"})
    stubs = []
    assert _ensure_vlan(30, {}, defaults, Options(), stubs).name == "voice"
    assert _ensure_vlan(31, {}, defaults, Options(), stubs).name == "VLAN31"
    assert [s.name for s in stubs] == ["voice", "VLAN31"]


def test_names_add_no_vlan_create_unknown_vlans_leaves_out():
    """A configured name does not make a VLAN be sent that create_unknown_vlans leaves out."""
    stubs = []
    options = Options(create_unknown_vlans=False)
    assert _ensure_vlan(30, {}, _defaults({30: "voice"}), options, stubs) is None
    assert stubs == []


def _make_iface_entity(name: str) -> Entity:
    return Entity(interface=Interface(device=Device(name="sw1"), name=name, type="1000base-t"))


def test_interface_vlans_carry_the_configured_names():
    """An interface's untagged, tagged and stub VLANs all carry the configured names."""
    defaults = _defaults({1: "default", 30: "voice"})
    cache = _build_vlan_cache({"1": {"name": "Default"}, "20": {"name": "users"}}, defaults)
    entities = [_make_iface_entity("Gi1/0/24")]
    stubs = []
    apply_interface_vlans(
        entities,
        {"Gi1/0/24": {"mode": "trunk", "tagged": [20, 30], "untagged": 1}},
        cache, defaults, Options(), stubs,
    )
    iface = entities[0].interface
    assert (iface.untagged_vlan.vid, iface.untagged_vlan.name) == (1, "default")
    assert [(v.vid, v.name) for v in iface.tagged_vlans] == [(20, "users"), (30, "voice")]
    assert [s.name for s in stubs] == ["voice"]


def test_nameless_device_vlan_named_by_the_map_is_a_prefix_vlan():
    """A VLAN the device lists without a name, but the map names, is linked to its SVI's prefix."""
    defaults = Defaults(site="dc1", vlan=VlanParameters(names={10: "office"}))
    ents = build_interface_entities(
        device="sw1",
        interfaces={"Vlan10": {"is_up": True, "is_enabled": True, "mtu": 1500, "speed": 1000}},
        interfaces_ip={"Vlan10": {"ipv4": {"10.0.0.1": {"prefix_length": 24}}}},
        defaults=defaults,
        options=Options(emit_prefix_vlan="svi-name"),
        vlan_cache=_build_vlan_cache({"10": {"name": ""}}, defaults),
    )
    prefixes = [e.prefix for e in ents if e.HasField("prefix")]
    assert [(p.vlan.vid, p.vlan.name) for p in prefixes] == [(10, "office")]


def _policy(defaults: str, override: str = "") -> bytes:
    return (
        "policies:\n  p1:\n    config:\n      defaults:\n        vlan:\n          names:\n"
        + defaults
        + "    scope:\n      - driver: ios\n        hostname: 192.0.2.1\n"
        + "        username: u\n        password: p\n"
        + override
    ).encode()


def test_policy_with_invalid_names_is_refused():
    """The policy and a target's override_defaults are both checked when the policy is loaded."""
    manager = PolicyManager()
    parsed = manager.parse_policy(_policy("            '1': default\n            20: users\n"))
    assert parsed.policies["p1"].config.defaults.vlan.names == {1: "default", 20: "users"}

    with pytest.raises(ValidationError, match=r'"0" is not a VLAN ID \(1-4094\)'):
        manager.parse_policy(_policy("            0: none\n"))

    override = "        override_defaults:\n          vlan:\n            names:\n              2: ' '\n"
    with pytest.raises(ValidationError, match="VLAN 2 has no name"):
        manager.parse_policy(_policy("            1: default\n", override))
