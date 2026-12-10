#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""L2VPN translation from a driver's get_l2vpns()."""

import logging
from collections.abc import Iterable, Mapping

from netboxlabs.diode.sdk.diode.v1 import ingester_pb2 as pb
from netboxlabs.diode.sdk.ingester import L2VPN, Entity, L2VPNTermination

from device_discovery.policy.models import Defaults

logger = logging.getLogger(__name__)

# The L2VPN types NetBox accepts (vpn.choices.L2VPNTypeChoices).
_L2VPN_TYPES = frozenset(
    {
        "vpws",
        "vpls",
        "vxlan",
        "vxlan-evpn",
        "mpls-evpn",
        "pbb-evpn",
        "evpn-vpws",
        "epl",
        "evpl",
        "ep-lan",
        "evp-lan",
        "ep-tree",
        "evp-tree",
        "spb",
    }
)


def _identifier(key: object) -> int | None:
    """Return the L2VPN identifier a payload key states, or None."""
    if isinstance(key, bool):
        return None
    try:
        identifier = int(key)  # type: ignore[call-overload]
    except (ValueError, TypeError):
        return None
    return identifier if identifier >= 0 else None


def _vlan_ids(raw: object) -> list[int]:
    """Return the VLAN IDs of an entry's ``vlans``, in order, each once."""
    if not isinstance(raw, (list, tuple)):
        return []
    vids: list[int] = []
    for vid in raw:
        if isinstance(vid, int) and not isinstance(vid, bool) and vid not in vids:
            vids.append(vid)
    return vids


def _interface_names(raw: object) -> list[str]:
    """Return the interface names of an entry's ``interfaces``, in order, each once."""
    if not isinstance(raw, (list, tuple)):
        return []
    names: list[str] = []
    for name in raw:
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names


def _entry(key: object, entry: object) -> tuple[int, str, str] | None:
    """Return (identifier, name, type) of a payload entry, or None after a warning."""
    identifier = _identifier(key)
    if identifier is None or not isinstance(entry, dict):
        logger.warning("l2vpns[%r] is not an L2VPN entry; skipping it", key)
        return None
    raw_name = entry.get("name")
    name = " ".join(raw_name.split()) if isinstance(raw_name, str) else ""
    l2vpn_type = entry.get("type")
    if not name:
        logger.warning("L2VPN %s has no name; skipping it", identifier)
        return None
    if l2vpn_type not in _L2VPN_TYPES:
        logger.warning("L2VPN %r has the unknown type %r; skipping it", name, l2vpn_type)
        return None
    return identifier, name, l2vpn_type


def _entries(l2vpns: dict, tags: list) -> dict[int, tuple[pb.L2VPN, list[int], list[str]]]:
    """Return identifier -> (L2VPN, VLAN IDs, interface names) of the valid entries."""
    found: dict[int, tuple[pb.L2VPN, list[int], list[str]]] = {}
    names: set[str] = set()

    for key, entry in l2vpns.items():
        parsed = _entry(key, entry)
        if parsed is None:
            continue
        identifier, name, l2vpn_type = parsed
        if name in names:
            logger.warning("Duplicate L2VPN name %r; keeping the first occurrence", name)
            continue
        names.add(name)
        found[identifier] = (
            L2VPN(name=name, type=l2vpn_type, identifier=identifier, tags=tags),
            _vlan_ids(entry.get("vlans")),
            _interface_names(entry.get("interfaces")),
        )
    return found


def _interface_refs(
    found: Mapping[int, tuple[pb.L2VPN, list[int], list[str]]],
    interface_entities: Iterable[Entity],
) -> dict[str, pb.Interface]:
    """
    Return a reference for every interface that can terminate its L2VPN.

    NetBox allows an interface one termination, so an interface more than one
    L2VPN names gets none, with a warning. Nothing is created: an interface
    that is not among the emitted ones is left out, as is a name more than
    one emitted interface carries (it cannot be attributed).
    """
    emitted: dict[str, list[pb.Interface]] = {}
    for entity in interface_entities:
        if entity.HasField("interface"):
            emitted.setdefault(entity.interface.name, []).append(entity.interface)
    owners: dict[str, list[str]] = {}
    for l2vpn, _vids, names in found.values():
        for name in names:
            owners.setdefault(name, []).append(l2vpn.name)

    refs: dict[str, pb.Interface] = {}
    for name, l2vpn_names in owners.items():
        if len(l2vpn_names) > 1:
            logger.warning(
                "Interface %r is a member of %d L2VPNs (%s) and NetBox allows one termination; leaving it without",
                name,
                len(l2vpn_names),
                ", ".join(sorted(l2vpn_names)),
            )
            continue
        matches = emitted.get(name) or []
        if len(matches) != 1:
            log = logger.warning if matches else logger.debug
            log("L2VPN %r: interface %r matches %d emitted interfaces; no termination", l2vpn_names[0], name, len(matches))
            continue
        ref = pb.Interface(name=matches[0].name, type=matches[0].type)
        ref.device.CopyFrom(matches[0].device)
        refs[name] = ref
    return refs


def build_discovered_l2vpns(
    l2vpns: object,
    vlan_cache: Mapping[int, pb.VLAN],
    defaults: Defaults,
    interface_entities: Iterable[Entity] = (),
) -> list[Entity]:
    """
    Build L2VPN and L2VPNTermination entities from a get_l2vpns() payload.

    The payload is keyed by the L2VPN's identifier (a VNI, an I-SID, ...)::

        {"10010": {"name": "users", "type": "spb", "vlans": [10], "interfaces": []}}

    Each entry becomes one L2VPN, matched in NetBox by its name, one
    termination per VLAN in ``vlans`` and one per interface in ``interfaces``
    (both optional). A termination refers to the VLAN exactly as the VLAN
    entity of the same run does (``vlan_cache``, built from get_vlans() with
    the policy's VLAN defaults), so both resolve to one NetBox VLAN; a VLAN
    get_vlans() did not report gets no termination.

    ``interfaces`` are the interfaces attached to the service directly,
    without a VLAN of the device in between; see _interface_refs for the ones
    that get a termination.

    Entries without a name, with a type NetBox does not have or with a key
    that is no identifier are skipped with a warning, as is a second entry of
    a name. A malformed payload is skipped rather than aborting the device.

    Args:
    ----
        l2vpns: Raw get_l2vpns() payload.
        vlan_cache: VLAN ID -> the VLAN message this run emits for it.
        defaults: Default configuration; top-level tags are applied to the
            emitted L2VPNs.
        interface_entities: The entities of this run; its Interface entities
            are the ones ``interfaces`` may name.

    Returns:
    -------
        The entities to emit, ordered by identifier: each L2VPN followed by
        its VLAN and its interface terminations.

    """
    if not l2vpns:
        return []
    if not isinstance(l2vpns, dict):
        logger.warning(
            "l2vpns payload is not a dict (got %s); skipping L2VPN discovery",
            type(l2vpns).__name__,
        )
        return []

    found = _entries(l2vpns, list(defaults.tags) if defaults.tags else [])
    refs = _interface_refs(found, interface_entities)
    entities: list[Entity] = []
    for identifier in sorted(found):
        l2vpn, vids, names = found[identifier]
        entities.append(Entity(l2vpn=l2vpn))
        for vid in vids:
            vlan = vlan_cache.get(vid)
            if vlan is None:
                logger.debug("L2VPN %r: VLAN %s is not among the device's VLANs; no termination", l2vpn.name, vid)
                continue
            entities.append(Entity(l2vpn_termination=L2VPNTermination(l2vpn=l2vpn, assigned_object_vlan=vlan)))
        for name in names:
            if name in refs:
                entities.append(Entity(l2vpn_termination=L2VPNTermination(l2vpn=l2vpn, assigned_object_interface=refs[name])))
    return entities
