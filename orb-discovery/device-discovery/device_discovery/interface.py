#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""Interface translation utilities for device discovery."""

import ipaddress
import logging
import re
from collections.abc import Iterable

from napalm.base.helpers import mac as normalize_mac
from netboxlabs.diode.sdk.diode.v1 import ingester_pb2 as pb
from netboxlabs.diode.sdk.ingester import Device, Entity, Interface, IPAddress, Location, Prefix

from device_discovery.defaults import DEFAULT_INTERFACE_PATTERNS
from device_discovery.interface_types import VALID_INTERFACE_TYPES
from device_discovery.policy.models import Defaults, Options
from device_discovery.proto_presence import blank_to_none
from device_discovery.stubs import vrf_match_key
from device_discovery.svi_vlan import svi_vlan_id

logger = logging.getLogger(__name__)

_IPV6_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")


# Speeds in Mbps and the types of the ports that run at them (ordered by speed)
_SPEED_TYPES = [
    (100, "100base-tx"),
    (1000, "1000base-t"),
    (2500, "2.5gbase-t"),
    (5000, "5gbase-t"),
    (10000, "10gbase-t"),
    (25000, "25gbase-x-sfp28"),
    (40000, "40gbase-x-qsfpp"),
    (50000, "50gbase-x-sfp56"),
    (100000, "100gbase-x-qsfp28"),
    (200000, "200gbase-x-qsfp56"),
    (400000, "400gbase-x-qsfpdd"),
    (800000, "800gbase-x-qsfpdd"),
]

# The rates in Mbps that the types of the built-in patterns state
_TYPE_RATES = {name: mbps for mbps, name in _SPEED_TYPES} | {"10gbase-x-sfpp": 10000}

# The cage of a 10G port, by the start of its optic's part number, where it is no SFP+
_CAGES_10G = {
    "XFP": "10gbase-x-xfp",
    "X2-": "10gbase-x-x2",
    "XENPAK-": "10gbase-x-xenpak",
}

# The part numbers of adapters and of optics for the cage of a faster port
_OTHER_CAGE_RE = re.compile(r"^CVR-|QSFP|OSFP|QDD|CFP")


def detect_type_by_speed(speed_mbps: float) -> str:
    """
    Determine interface type based on speed.

    Uses speed ranges from SNMP discovery reference implementation.
    Speed in Mbps (from NAPALM).

    Args:
    ----
        speed_mbps: Interface speed in Mbps

    Returns:
    -------
        NetBox interface type string

    """
    for threshold, interface_type in _SPEED_TYPES:
        if speed_mbps <= threshold:
            return interface_type

    # Default to the highest speed for anything above it
    return _SPEED_TYPES[-1][1]


def _type_by_speed(if_name: str, speed: float, module: pb.Module | None) -> str:
    """
    Return the type of a port that runs at this speed, in Mbps.

    At 10G the speed does not tell copper from a cage, but an optic in the port does.
    It is an SFP+ cage if the optic's part number names no other. The bay of an optic is
    named after its port, and that of a line card is not.
    """
    by_speed = detect_type_by_speed(speed)
    if by_speed != "10gbase-t" or module is None or module.module_bay.name != if_name:
        return by_speed
    part_number = module.module_type.model.upper()
    if _OTHER_CAGE_RE.search(part_number):
        return by_speed
    return next(
        (cage for start, cage in _CAGES_10G.items() if part_number.startswith(start)),
        "10gbase-x-sfpp",
    )


def merge_interface_patterns(
    user_patterns: list | None,
    include_defaults: bool = True
) -> list:
    """
    Merge user-defined patterns with built-in defaults.

    User patterns have priority and are checked first.
    Built-in patterns serve as intelligent fallback.

    Args:
    ----
        user_patterns: Patterns from policy configuration (or None)
        include_defaults: Whether to include built-in patterns (default: True)

    Returns:
    -------
        Merged list of patterns with user patterns first

    """
    if not include_defaults:
        return user_patterns or []

    merged = []

    # User patterns first (highest priority)
    if user_patterns:
        merged.extend(user_patterns)

    # Built-in patterns as fallback
    merged.extend(DEFAULT_INTERFACE_PATTERNS)

    return merged


def match_interface_type(
    interface_name: str,
    patterns: list | None,
    user_pattern_count: int = 0
) -> str | None:
    """
    Match interface name against patterns with priority-aware matching.

    When both user and built-in patterns are present, user patterns ALWAYS
    take priority. The "most specific match wins" rule (longest match) only
    applies within the same priority level:
    1. First, check all user patterns - if any match, return most specific
    2. Only if no user pattern matches, check built-in patterns

    Args:
    ----
        interface_name: The name of the interface to match.
        patterns: List of InterfacePattern objects to match against.
        user_pattern_count: Number of user patterns at the start of the list.

    Returns:
    -------
        The matched interface type, or None if no pattern matches.

    """
    if not patterns:
        return None

    # Separate user patterns from built-in patterns
    user_patterns = patterns[:user_pattern_count] if user_pattern_count > 0 else []
    builtin_patterns = patterns[user_pattern_count:] if user_pattern_count > 0 else patterns

    def find_best_match(pattern_list):
        """Find the most specific (longest) match in a pattern list."""
        best_match_length = 0
        best_match_type = None

        for pattern in pattern_list:
            try:
                compiled_pattern = re.compile(pattern.match)
                match = compiled_pattern.search(interface_name)

                if match:
                    match_length = len(match.group(0))
                    if match_length > best_match_length:
                        best_match_length = match_length
                        best_match_type = pattern.type

            except re.error as e:
                logger.warning(
                    f"Error compiling pattern '{pattern.match}': {e}. Skipping pattern."
                )
                continue

        return best_match_type

    # Priority 1: Check user patterns first
    if user_patterns:
        user_match = find_best_match(user_patterns)
        if user_match:
            return user_match

    # Priority 2: Check built-in patterns only if no user pattern matched
    return find_best_match(builtin_patterns)


def int32_overflows(number: int) -> bool:
    """
    Check if an integer is overflowing the int32 range.

    Args:
    ----
        number (int): The integer to check.

    Returns:
    -------
        bool: True if the integer is overflowing the int32 range, False otherwise.

    """
    INT32_MIN = -2147483648
    INT32_MAX = 2147483647
    return not (INT32_MIN <= number <= INT32_MAX)


def _correct_by_speed(
    if_name: str, named_type: str, speed: float | None, module: pb.Module | None
) -> str:
    """
    Return the type a built-in pattern gives a port, or a faster one the port reports.

    A port that runs faster than its name says is typed by its speed. A slower one
    keeps the type of its name: it may have negotiated less, hold an adapter, or have
    a bandwidth set by hand. One set above the rate of the port is taken for its speed.
    Junos calls a port of any rate "et-", so there a lower speed counts too. A speed
    of 10 Mbps or less, or above that of the fastest type, says nothing.
    """
    rate = _TYPE_RATES.get(named_type)
    if rate is None or not speed or not 10 < speed <= _SPEED_TYPES[-1][0]:
        return named_type
    if speed > rate or if_name.startswith("et-"):
        return _type_by_speed(if_name, speed, module)
    return named_type


def _resolve_non_subinterface_type(
    if_name: str,
    interface_info: dict,
    defaults: Defaults,
    module: pb.Module | None,
) -> str:
    """
    Resolve a non-subinterface type by descending priority.

    user patterns -> driver-provided type -> built-in patterns, corrected by the
    speed -> speed -> if_type. A driver-provided type is honored only when it is a
    valid NetBox interface type; an invalid value is ignored (with a warning) so an
    invalid type is never emitted.
    """
    # Tier 2: user-defined patterns (explicit operator override)
    user_patterns = defaults.interface_patterns or []
    if user_patterns:
        matched = match_interface_type(if_name, user_patterns, len(user_patterns))
        if matched:
            return matched

    # Tier 3: type asserted by the driver from device state
    driver_type = interface_info.get("type")
    if driver_type:
        if driver_type in VALID_INTERFACE_TYPES:
            return driver_type
        logger.warning(
            "Driver-provided interface type %r for %s is not a valid NetBox "
            "interface type; ignoring.",
            driver_type,
            if_name,
        )

    speed = interface_info.get("speed")

    # Tier 4: built-in patterns
    matched = match_interface_type(if_name, DEFAULT_INTERFACE_PATTERNS, 0)
    if matched:
        return _correct_by_speed(if_name, matched, speed, module)

    # Tier 4b: an SVI name, by the same predicate the prefix-VLAN resolver uses.
    # Keeping a second list of SVI spellings in DEFAULT_INTERFACE_PATTERNS let
    # the two drift: a name could be trusted enough to associate a VLAN with a
    # prefix while still being typed from its speed. Reuse the one definition,
    # so an interface whose name yields a VLAN id is virtual by construction.
    if svi_vlan_id(if_name) is not None:
        return "virtual"

    # Tier 5: speed-based detection
    if speed and speed > 0:
        return _type_by_speed(if_name, speed, module)

    # Tier 6: configured default
    return defaults.if_type


def _parseable_mac(value: object, if_name: str) -> str | None:
    """
    Return the driver's MAC normalized, or ``None`` when it is blank or does not parse.

    A parseable MAC goes out as colon-separated upper case: the form NetBox stores and
    most drivers already report. Spaces are removed before parsing, as NetBox does, so
    ``" 00:00:5e:00:53:01 "`` and ``"00 00 5e 00 53 01"`` are kept.

    napalm's junos driver stringifies a missing MAC, so every interface without one
    reports ``"None"``: logical units (``ae1.300``, ``lo0.0``) and pseudo interfaces
    (``dsc``, ``esi``, ``fti0``). The Diode plugin rejects the whole interface over such
    a value ("Invalid MAC address format"), so none of its changes reach NetBox;
    omitting the field is what a missing MAC means. Logged at DEBUG, with the interface
    name but not the value: on Junos it happens for those interfaces on every run.
    """
    value = blank_to_none(value)
    if not value:
        return None
    try:
        return normalize_mac(str(value).replace(" ", ""))
    except Exception:
        logger.debug("%s: dropping MAC - not a MAC address", if_name)
        return None


def translate_interface(
    device: Device,
    if_name: str,
    interface_info: dict,
    defaults: Defaults,
    parent: Interface | None = None,
    parent_excluded: bool = False,
    module: pb.Module | None = None,
) -> Interface:
    """
    Translate interface information from NAPALM format to Diode SDK Interface entity.

    Args:
    ----
        device (Device): The device to which the interface belongs.
        if_name (str): The name of the interface.
        interface_info (dict): Dictionary containing interface information.
        defaults (Defaults): Default configuration.
        parent (Interface | None): Parent interface, if any.
        parent_excluded (bool): The policy excludes the parent, so the interface
            is a subinterface without a reference to it.
        module (pb.Module | None): The module the interface is on, such as its optic.

    Returns:
    -------
        Interface: Translated Interface entity.

    """
    tags = list(defaults.tags) if defaults.tags else []
    description = None

    if defaults.interface:
        tags.extend(defaults.interface.tags or [])
        description = defaults.interface.description

    # NAPALM uses "" for "not available", and 17 of the custom drivers hardcode
    # `"description": ""` without ever reading a description off the box. A blank
    # driver value must therefore neither override the policy default nor reach the
    # wire, where the plugin would treat it as an explicit clear.
    driver_description = blank_to_none(interface_info.get("description"))
    if driver_description is not None:
        description = driver_description
    mac_address = _parseable_mac(interface_info.get("mac_address"), if_name)

    # Determine interface type by descending priority:
    # 1. Subinterface (has a parent, sent or excluded) -> "virtual" (structural)
    # 2. User-defined pattern match
    # 3. Driver-provided type (validated against NetBox interface types)
    # 4. Built-in pattern match
    # 5. Speed-based detection
    # 6. Fallback -> defaults.if_type
    if parent is not None:
        parent = Interface(
            device=device,
            name=parent.name,
            type=parent.type,
        )

    if parent is not None or parent_excluded:
        # Tier 1: Subinterfaces always get "virtual" type (structural)
        interface_type = "virtual"
    else:
        interface_type = _resolve_non_subinterface_type(
            if_name, interface_info, defaults, module
        )

    interface = Interface(
        device=device,
        name=if_name,
        enabled=interface_info.get("is_enabled"),
        primary_mac_address=mac_address,
        description=description,
        parent=parent,
        tags=tags,
        type=interface_type,
    )

    # Convert napalm interface speed from Mbps to Netbox Kbps
    speed = interface_info.get("speed")
    if speed is not None:
        speed_kbps = int(speed) * 1000
        if speed_kbps > 0 and not int32_overflows(speed_kbps):
            interface.speed = speed_kbps

    mtu = interface_info.get("mtu")
    if mtu is not None and mtu > 0 and not int32_overflows(mtu):
        interface.mtu = mtu

    return interface


def _resolve_prefix_scope_kwargs(
    defaults: Defaults,
    options: "Options | None",
) -> dict[str, str]:
    """
    Pick a single Prefix scope_* kwarg honoring the protobuf oneof.

    Reads the two explicit scope fields off ``defaults.prefix`` and, when
    ``options.propagate_defaults_to_prefix_scope`` is True, falls back to
    ``defaults.site`` (skipping the "undefined" placeholder) and
    ``defaults.location``. Explicit per-prefix scope always wins over the
    cascade.

    ``Prefix.scope_{site,location}`` is a protobuf oneof, so only one value
    travels on the wire — picks the most-specific non-empty candidate
    (location > site) so callers don't accidentally clobber a granular
    scope with a broader one.
    """
    prefix_scope_site: str | None = None
    prefix_scope_location: str | None = None

    if defaults.prefix:
        # getattr fallback so a caller that bypasses Pydantic and assigns
        # a bare IpamParameters (missing scope_*) to defaults.prefix
        # post-construction doesn't crash with AttributeError mid-discovery.
        # Normal YAML / Pydantic-validation paths get PrefixParameters with
        # the attributes already present — getattr is the no-op fast path.
        prefix_scope_site = getattr(defaults.prefix, "scope_site", None) or None
        prefix_scope_location = getattr(defaults.prefix, "scope_location", None) or None

    # Opt-in cascade: defaults.site / defaults.location → Prefix scope.
    # Any explicit defaults.prefix.scope_* puts the operator in "explicit
    # mode" and the cascade is skipped wholesale — otherwise a cascaded
    # more-specific scope (e.g. cascaded scope_location) could win the
    # oneof precedence over an operator's explicit less-specific choice
    # (e.g. explicit scope_site). The literal "undefined" placeholder for
    # defaults.site is treated as no-value (see Defaults model).
    any_explicit_prefix_scope = bool(prefix_scope_site or prefix_scope_location)
    if (
        options
        and options.propagate_defaults_to_prefix_scope
        and not any_explicit_prefix_scope
    ):
        if defaults.site and defaults.site != "undefined":
            prefix_scope_site = defaults.site
        if defaults.location:
            prefix_scope_location = defaults.location

    # NetBox Locations are unique within their parent site, not globally —
    # emit Location(name=..., site=...) when a site is available so the
    # Diode plugin can disambiguate "Floor-1 in DC-East" from "Floor-1 in
    # DC-West". Mirrors translate_device's Location(name=..., site=...).
    scope_kwargs: dict[str, str | Location] = {}
    for scope_name, scope_val in (
        ("scope_location", prefix_scope_location),
        ("scope_site", prefix_scope_site),
    ):
        if not scope_val:
            continue
        if scope_name == "scope_location" and prefix_scope_site:
            scope_kwargs[scope_name] = Location(name=scope_val, site=prefix_scope_site)
        else:
            scope_kwargs[scope_name] = scope_val
        break
    return scope_kwargs


def _is_ipv6_link_local(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """
    Report whether ``address`` is in fe80::/10.

    Tested by containment rather than ``is_link_local``, which is also true for
    169.254.0.0/16 and, on newer Python versions, for an IPv4-mapped IPv6
    address carrying one.
    """
    return address.version == 6 and address in _IPV6_LINK_LOCAL


def _undesirable_prefix_reason(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    emit_host_prefixes: bool = False,
) -> str | None:
    """
    Return why ``network`` must not be emitted as a Prefix, or None to emit it.

    A Prefix is derived from the network of every discovered interface IP, but
    two shapes carry no IPAM value and only add noise:

    - **Host prefixes** (IPv4 /32, IPv6 /128) restate the address itself. A
      router loopback of 10.0.0.1/32 yields the "prefix" 10.0.0.1/32, which
      duplicates the IPAddress entity that is emitted alongside it. Operators
      who do track loopback /32s as NetBox prefixes can set the
      ``emit_host_prefixes`` option to keep them.
    - **IPv6 link-locals** (fe80::/10) are per-link and not globally
      meaningful, so a prefix per link-local address is pure churn. There is
      no opt-in for these: an fe80:: prefix is never useful IPAM data, and
      ``emit_host_prefixes`` deliberately does not resurrect them.

    IPv4 link-local (169.254.0.0/16) and the loopback net (127.0.0.0/8) are
    deliberately NOT suppressed — they are ordinary networks by mask, so they
    keep the existing behavior.

    Suppression applies only to the derived Prefix. The IPAddress entity is
    still emitted, unless emit_ip_addresses is False, so the interface and its
    address stay documented. An IPv6 link-local address is the exception: it
    is sent only when emit_ipv6_link_local_addresses opts in (see
    ``_address_entities``).
    """
    # Link-local is judged on the ADDRESS, not the derived network. A mask
    # shorter than /10 widens the network out of fe80::/10 — fe80::1/9
    # normalizes to fe80::/9 and fe80::1/8 to fe00::/8, neither of which is
    # link-local by containment — so testing the network would emit a huge
    # container prefix for an address that is plainly link-local. Devices and
    # SNMP agents do report nonsense masks, which is why this is judged on the
    # address the device actually reported.
    #
    # The rule is not gated on emit_host_prefixes, which is what keeps an
    # fe80::x/128 address suppressed even when the opt-in is on: it is a
    # link-local that happens to carry host length, not a loopback an operator
    # wants tracked. Checked first only so the logged reason names link-local
    # rather than host length.
    if _is_ipv6_link_local(address):
        return "IPv6 link-local"
    if not emit_host_prefixes and network.prefixlen == network.max_prefixlen:
        return "host prefix"
    return None


def _resolve_prefix_vlan_candidate(
    interface_name: str,
    vlan_cache: dict[int, pb.VLAN] | None,
    iface_vlan_ids: dict[str, int | None] | None = None,
) -> pb.VLAN | None:
    """
    Return the VLAN this interface proposes for a derived prefix, or None.

    The VLAN ID comes from the device first: ``iface_vlan_ids`` is the
    driver's own interface-to-VLAN-ID map (``get_interfaces_vlan_id``), so a
    routed VLAN interface such as ``sfpplus1.156`` is resolved from the
    ``vlan-id`` the device configured, never from its name. Only an interface
    the driver reports nothing for falls back to an SVI-style name (per
    ``svi_vlan_id``). Where both exist and disagree, the device wins: a free-
    text name like ``vlan20`` can carry VLAN ID 30. An interface the driver
    maps to ``None`` is one whose tag the device reports but that is not a
    plain 802.1Q VLAN; it proposes nothing and its name is not consulted.

    Either way, the VID must resolve to a cache entry that carries a name,
    the device's or the one ``vlan.names`` gives it. A VID absent from the
    cache, or present only as a nameless stub, is deliberately treated the
    same as "not an SVI at all" — the caller must never call
    ``_ensure_vlan``, which would synthesize (and thereby rename) a stub.
    """
    iface_vlan_ids = iface_vlan_ids or {}
    if interface_name in iface_vlan_ids and iface_vlan_ids[interface_name] is None:
        # The device knows this interface and says its tag is not a usable
        # 802.1Q VLAN (an S-tag, a tag stacked on another VLAN, a VLAN ID on
        # two parents); the name must not be allowed to say otherwise.
        logger.debug("%s: device withholds its VLAN ID; no prefix VLAN", interface_name)
        return None
    vid = iface_vlan_ids.get(interface_name)
    from_device = vid is not None
    if vid is None:
        vid = svi_vlan_id(interface_name)
    elif svi_vlan_id(interface_name) not in (None, vid):
        logger.debug(
            "%s: device reports VLAN ID %d, which overrides the %d its name suggests",
            interface_name,
            vid,
            svi_vlan_id(interface_name),
        )
    if vid is None:
        return None
    vlan = (vlan_cache or {}).get(vid)
    if vlan is None or not vlan.name:
        if from_device:
            # Typically a routed subinterface whose tag has no VLAN on the
            # device: there is no named VLAN to link to, and none is created.
            logger.debug(
                "%s: device reports VLAN ID %d, but the device lists no named VLAN %d; no prefix VLAN",
                interface_name,
                vid,
                vid,
            )
        return None
    return vlan


def _address_entities(
    interface: Interface,
    ip_address: str,
    prefix_fields: dict | None,
    ip_fields: dict | None,
    emit_host_prefixes: bool,
    emit_ipv6_link_local_addresses: bool = False,
) -> list[Entity]:
    """
    Build the Prefix and the IPAddress for one discovered address.

    ``None`` fields send nothing of that kind, which is how emit_prefixes and
    emit_ip_addresses turn them off. An IPv6 link-local address is sent only
    with ``emit_ipv6_link_local_addresses``: it is unique only on its link,
    while Diode matches an IPAddress by address and VRF.
    """
    entities: list[Entity] = []
    # ip_interface keeps the host bits, so .ip is the address the device
    # reported and .network is the same value ip_network(..., strict=False)
    # produced. Parsing once means the two can never disagree.
    interface_address = ipaddress.ip_interface(ip_address)
    network = interface_address.network
    if prefix_fields is not None:
        skip_reason = _undesirable_prefix_reason(
            network, interface_address.ip, emit_host_prefixes
        )
        if skip_reason:
            logger.debug(
                "%s: not deriving a prefix from %s (%s)",
                interface.name,
                ip_address,
                skip_reason,
            )
        else:
            entities.append(Entity(prefix=Prefix(prefix=str(network), **prefix_fields)))
    if (
        ip_fields is not None
        and not emit_ipv6_link_local_addresses
        and _is_ipv6_link_local(interface_address.ip)
    ):
        logger.debug(
            "%s: not sending the IPv6 link-local address %s", interface.name, ip_address
        )
    elif ip_fields is not None:
        entities.append(
            Entity(
                ip_address=IPAddress(
                    address=ip_address,
                    assigned_object_interface=Interface(
                        device=interface.device,
                        name=interface.name,
                        type=interface.type,
                    ),
                    **ip_fields,
                )
            )
        )
    return entities


def translate_interface_ips(
    interface: Interface,
    interfaces_ip: dict,
    defaults: Defaults,
    options: "Options | None" = None,
    iface_vrf_map: dict[str, pb.VRF] | None = None,
    vlan_cache: dict[int, pb.VLAN] | None = None,
    iface_vlan_ids: dict[str, int | None] | None = None,
) -> Iterable[Entity]:
    """
    Translate IP address and Prefixes information for an interface.

    Args:
    ----
        interface (Interface): The interface entity.
        interfaces_ip (dict): Dictionary containing interface IP information.
        defaults (Defaults): Default configuration.
        options (Options | None): Policy options; when
            ``propagate_defaults_to_prefix_scope`` is True the top-level
            ``defaults.site`` / ``defaults.location`` cascade onto the
            emitted Prefix scope.
        iface_vrf_map (dict[str, pb.VRF] | None): Interface name → discovered
            VRF map built from get_network_instances(). When the interface
            appears in the map, the discovered VRF wins over the defaults
            vrf / vrf_ipv4 / vrf_ipv6 for both IPAddress and Prefix.
        vlan_cache (dict[int, pb.VLAN] | None): vid → pb.VLAN cache (see
            ``translate._build_vlan_cache``), consulted only when
            ``options.emit_prefix_vlan == "svi-name"``. Each emitted
            Prefix carries the interface's resolved candidate VLAN
            (``_resolve_prefix_vlan_candidate``); this is provisional and
            the same object's contributing addresses are reconciled to
            unanimity once by the caller, ``build_interface_entities``.
        iface_vlan_ids (dict[str, int | None] | None): Interface name → VLAN
            ID the device itself reports (``get_interfaces_vlan_id``),
            preferred over the SVI-name parse when resolving the candidate;
            ``None`` means the device withholds it.

    Returns:
    -------
        Iterable[Entity]: Iterable of translated IP address and Prefixes entities.

    """
    from device_discovery.translate import translate_tenant, translate_vrf

    tags = defaults.tags if defaults.tags else []
    ip_tags = list(tags)
    ip_comments = None
    ip_description = None
    ip_role = None
    ip_tenant = None
    ip_vrf = None

    prefix_tags = list(tags)
    prefix_comments = None
    prefix_description = None
    prefix_role = None
    prefix_tenant = None
    prefix_vrf = None

    # Per-address-family VRF overrides: when `defaults.ipaddress.vrf_ipv4`
    # / `vrf_ipv6` (or the prefix equivalents) are set, the family-specific
    # value wins for that AF; otherwise we fall back to the AF-agnostic
    # `defaults.ipaddress.vrf` / `defaults.prefix.vrf`. Computed once here
    # and picked inside the per-IP loop below by the existing `ip_version`
    # discriminator.
    ip_vrf_ipv4 = None
    ip_vrf_ipv6 = None
    prefix_vrf_ipv4 = None
    prefix_vrf_ipv6 = None

    if defaults.ipaddress:
        ip_tags.extend(defaults.ipaddress.tags or [])
        ip_comments = defaults.ipaddress.comments
        ip_description = defaults.ipaddress.description
        ip_role = defaults.ipaddress.role
        ip_tenant = translate_tenant(defaults.ipaddress.tenant)
        ip_vrf = translate_vrf(defaults.ipaddress.vrf)
        ip_vrf_ipv4 = translate_vrf(defaults.ipaddress.vrf_ipv4)
        ip_vrf_ipv6 = translate_vrf(defaults.ipaddress.vrf_ipv6)

    if defaults.prefix:
        prefix_tags.extend(defaults.prefix.tags or [])
        prefix_comments = defaults.prefix.comments
        prefix_description = defaults.prefix.description
        prefix_role = defaults.prefix.role
        prefix_tenant = translate_tenant(defaults.prefix.tenant)
        prefix_vrf = translate_vrf(defaults.prefix.vrf)
        prefix_vrf_ipv4 = translate_vrf(defaults.prefix.vrf_ipv4)
        prefix_vrf_ipv6 = translate_vrf(defaults.prefix.vrf_ipv6)

    scope_kwargs = _resolve_prefix_scope_kwargs(defaults, options)
    # Opt-in: host prefixes are not derived unless the operator asks for them.
    emit_host_prefixes = bool(options and options.emit_host_prefixes)
    # Opt-in as well: IPv6 link-local addresses are not sent by default.
    emit_ipv6_link_local_addresses = bool(
        options and options.emit_ipv6_link_local_addresses
    )
    emit_prefixes = options is None or options.emit_prefixes
    emit_ip_addresses = options is None or options.emit_ip_addresses
    if not emit_prefixes and not emit_ip_addresses:
        return []

    # Device state beats policy defaults: a VRF discovered for this
    # interface overrides every configured vrf default for its IPs and
    # prefixes. Interfaces outside the map keep the defaults fallback.
    discovered_vrf = (iface_vrf_map or {}).get(interface.name)

    # Opt-in: a provisional VLAN candidate for every prefix this interface
    # contributes. The same VLAN applies to every address on this interface
    # (the candidate is derived from the interface name, not the address),
    # so it is resolved once here rather than per-address below. It is only
    # provisional — build_interface_entities reconciles it against every
    # other contributor to the same (prefix, vrf) before it can survive.
    prefix_vlan_candidate = None
    if options and options.emit_prefix_vlan == "svi-name":
        prefix_vlan_candidate = _resolve_prefix_vlan_candidate(
            interface.name, vlan_cache, iface_vlan_ids
        )

    ip_entities = []

    for if_ip_name, ip_info in interfaces_ip.items():
        if interface.name == if_ip_name:
            for ip_version, default_prefix in (("ipv4", 32), ("ipv6", 128)):
                # Resolve the per-AF VRF: discovered VRF wins, then the
                # AF-specific override, then the AF-agnostic default.
                af_ip_vrf = discovered_vrf or (
                    ip_vrf_ipv4 if ip_version == "ipv4" else ip_vrf_ipv6
                ) or ip_vrf
                af_prefix_vrf = discovered_vrf or (
                    prefix_vrf_ipv4 if ip_version == "ipv4" else prefix_vrf_ipv6
                ) or prefix_vrf
                prefix_fields = (
                    {
                        "vrf": af_prefix_vrf,
                        "role": prefix_role,
                        "tenant": prefix_tenant,
                        "tags": prefix_tags,
                        "comments": prefix_comments,
                        "description": prefix_description,
                        "vlan": prefix_vlan_candidate,
                        **scope_kwargs,
                    }
                    if emit_prefixes
                    else None
                )
                ip_fields = (
                    {
                        "role": ip_role,
                        "tenant": ip_tenant,
                        "vrf": af_ip_vrf,
                        "tags": ip_tags,
                        "comments": ip_comments,
                        "description": ip_description,
                    }
                    if emit_ip_addresses
                    else None
                )
                for ip, details in ip_info.get(ip_version, {}).items():
                    ip_entities.extend(
                        _address_entities(
                            interface,
                            f"{ip}/{details.get('prefix_length', default_prefix)}",
                            prefix_fields,
                            ip_fields,
                            emit_host_prefixes,
                            emit_ipv6_link_local_addresses,
                        )
                    )

    return ip_entities


# The lane of a split port, a port of its own: a colon and one digit after an Ethernet
# port name with a slash ("1/1/49:1", "Ethernet 0/54:1", "Te1/0/1:1", "xe-0/0/48:0").
# More digits can be a VLAN or service ("1/1/3:200"), a name without a slash has aliases
# ("eth2:1"), and other interfaces have channels ("BRI0/1/0:1", "lsq-0/0/0:0").
_LANE_NAME = re.compile(
    r"(?i)(?:(?:[\w-]*(?:eth|gig)[a-z]*|fa|gi|tw|fi|te|twe|fo|fif|hu|twoh|fou) ?|\d+ge|(?:et|ge|xe)-)?\d+(?:/\d+)+:\d"
)


def extract_parent_interface_name(interface_name: str) -> str | None:
    """Return the parent interface name if the supplied name represents a subinterface."""
    if _LANE_NAME.fullmatch(interface_name):
        return None
    for separator in (".", ":"):
        if separator in interface_name:
            parent, child = interface_name.rsplit(separator, 1)
            if parent and child:
                return parent
    return None


def _compile_exclude_patterns(patterns: list[str]) -> list[re.Pattern]:
    compiled = []
    for p in patterns:
        p = p.strip()
        if not p:
            logger.warning("Empty interface exclude pattern, skipping.")
            continue
        try:
            compiled.append(re.compile(p))
        except re.error as e:
            logger.warning(f"Invalid interface exclude pattern '{p}': {e}. Skipping.")
    return compiled


def _attach_module_ref(
    iface: Interface,
    name: str,
    iface_module_map: dict[str, pb.Module],
) -> None:
    """
    Attach a module ref on an interface when iface_module_map covers it.

    Free helper (not nested in build_interface_entities) so the parent
    function stays under the McCabe complexity limit. No-op when the
    name has no entry in the map.
    """
    module = iface_module_map.get(name)
    if module is not None:
        iface.module.CopyFrom(module)


def _reconcile_prefix_vlans(entities: list[Entity]) -> None:
    """
    Enforce vlan unanimity across Prefix entities describing the same object.

    device-discovery has no prefix dedupe: two interfaces on one network
    already emit two Prefix entities today, harmless only because every
    field matches. translate_interface_ips attaches a provisional VLAN
    candidate per contributing address; here, once, group by (prefix, vrf)
    and keep it only where every contributor that proposed one agreed AND
    none of the group's contributors abstained. A no-op when nothing
    proposed a VLAN (the common case — most interfaces are not SVI-named,
    and the option defaults to off), so this never logs or mutates unless
    ``emit_prefix_vlan`` actually put a candidate on at least one entity.
    """
    # Group by what Diode will resolve these to, which is the prefix plus the
    # VRF's matcher identity. Serializing the whole VRF message splits two
    # contributors that differ only in a non-matcher field, such as one
    # interface carrying a discovered VRF while another falls back to
    # defaults.prefix.vrf under the same name: each group would then be
    # unanimous by itself, the SVI candidate would survive an abstention it
    # should have lost to, and Diode would still resolve both to one Prefix.
    groups: dict[tuple[str, tuple[str, ...]], list[pb.Prefix]] = {}
    for entity in entities:
        if not entity.HasField("prefix"):
            continue
        prefix = entity.prefix
        key = (prefix.prefix, vrf_match_key(prefix.vrf))
        groups.setdefault(key, []).append(prefix)

    for (prefix_str, _vrf_key), prefixes in groups.items():
        proposed_vids = [p.vlan.vid for p in prefixes if p.HasField("vlan")]
        if not proposed_vids:
            continue
        unanimous = len(proposed_vids) == len(prefixes) and len(set(proposed_vids)) == 1
        if unanimous:
            continue
        logger.warning(
            "%s: withholding VLAN association — contributing addresses "
            "disagree on the VLAN, or one has no resolvable VLAN.",
            prefix_str,
        )
        for p in prefixes:
            p.ClearField("vlan")


def build_interface_entities(
    device: Device,
    interfaces: dict,
    interfaces_ip: dict,
    defaults: Defaults,
    iface_module_map: dict[str, pb.Module] | None = None,
    options: "Options | None" = None,
    iface_vrf_map: dict[str, pb.VRF] | None = None,
    vlan_cache: dict[int, pb.VLAN] | None = None,
    iface_vlan_ids: dict[str, int | None] | None = None,
) -> list[Entity]:
    """
    Create interface entities from interface definitions and IP data.

    When ``iface_module_map`` is provided (populated by
    ``translate_modules.emit_modules_if_requested``), the matching
    interface entity carries a ``module=`` reference alongside its
    ``device=`` reference, so NetBox knows which line card / sub-module
    physically owns the port.

    When ``iface_vrf_map`` is provided (populated by
    ``vrf.build_discovered_vrfs``), IP addresses and prefixes on a mapped
    interface carry that discovered VRF instead of the configured defaults.

    When ``options.emit_prefix_vlan == "svi-name"``, each derived Prefix
    carries the VLAN of the interface its address lives on — the VLAN ID the
    device reports for it in ``iface_vlan_ids``, else the one an SVI-style
    name states — resolved against ``vlan_cache``, but only once every
    interface contributing to that same (prefix, vrf) agrees; see
    ``_reconcile_prefix_vlans``.
    """
    exclude_patterns = _compile_exclude_patterns(defaults.interface_exclude_patterns or [])
    iface_module_map = iface_module_map or {}

    def is_excluded(name: str) -> bool:
        # Uses search (not match) so patterns match anywhere in the name.
        # Use ^ to anchor to start, e.g. "^tap.*"
        return any(pat.search(name) for pat in exclude_patterns)

    interface_entities: dict[str, Interface] = {}
    entities: list[Entity] = []
    defined_interface_names = set(interfaces.keys())
    excluded_interface_names = {name for name in interfaces if is_excluded(name)}

    def interface_sort_key(name: str) -> tuple[int, str]:
        separator_score = name.count(".") + name.count(":")
        return (separator_score, name)

    def resolve_parent(name: str) -> Interface | None:
        parent_name = extract_parent_interface_name(name)
        if not parent_name or parent_name not in defined_interface_names:
            return None
        return interface_entities.get(parent_name)

    for if_name, interface_info in sorted(
        interfaces.items(), key=lambda item: interface_sort_key(item[0])
    ):
        if is_excluded(if_name):
            continue
        interface = translate_interface(
            device,
            if_name,
            interface_info,
            defaults,
            parent=resolve_parent(if_name),
            parent_excluded=extract_parent_interface_name(if_name) in excluded_interface_names,
            module=iface_module_map.get(if_name),
        )
        _attach_module_ref(interface, if_name, iface_module_map)
        interface_entities[if_name] = interface
        entities.append(Entity(interface=interface))
        entities.extend(
            translate_interface_ips(
                interface,
                interfaces_ip,
                defaults,
                options=options,
                iface_vrf_map=iface_vrf_map,
                vlan_cache=vlan_cache,
                iface_vlan_ids=iface_vlan_ids,
            )
        )

    for if_name in sorted(interfaces_ip.keys(), key=interface_sort_key):
        if if_name in interface_entities:
            continue
        if is_excluded(if_name):
            continue
        interface = translate_interface(
            device,
            if_name,
            {},
            defaults,
            parent=resolve_parent(if_name),
            parent_excluded=extract_parent_interface_name(if_name) in excluded_interface_names,
        )
        _attach_module_ref(interface, if_name, iface_module_map)
        interface_entities[if_name] = interface
        entities.append(Entity(interface=interface))
        entities.extend(
            translate_interface_ips(
                interface,
                interfaces_ip,
                defaults,
                options=options,
                iface_vrf_map=iface_vrf_map,
                vlan_cache=vlan_cache,
                iface_vlan_ids=iface_vlan_ids,
            )
        )

    _reconcile_prefix_vlans(entities)
    return entities
