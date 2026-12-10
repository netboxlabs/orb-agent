#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""L2VPN translation from a driver's get_l2vpns()."""

import logging
from collections.abc import Mapping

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


def build_discovered_l2vpns(
    l2vpns: object,
    vlan_cache: Mapping[int, pb.VLAN],
    defaults: Defaults,
) -> list[Entity]:
    """
    Build L2VPN and L2VPNTermination entities from a get_l2vpns() payload.

    The payload is keyed by the L2VPN's identifier (a VNI, an I-SID, ...)::

        {"10010": {"name": "users", "type": "spb", "vlans": [10]}}

    Each entry becomes one L2VPN, matched in NetBox by its name, and one
    termination per VLAN in ``vlans``. A termination refers to the VLAN
    exactly as the VLAN entity of the same run does (``vlan_cache``, built
    from get_vlans() with the policy's VLAN defaults), so both resolve to one
    NetBox VLAN; a VLAN get_vlans() did not report gets no termination.

    Entries without a name, with a type NetBox does not have or with a key
    that is no identifier are skipped with a warning, as is a second entry of
    a name. A malformed payload is skipped rather than aborting the device.

    Args:
    ----
        l2vpns: Raw get_l2vpns() payload.
        vlan_cache: VLAN ID -> the VLAN message this run emits for it.
        defaults: Default configuration; top-level tags are applied to the
            emitted L2VPNs.

    Returns:
    -------
        The entities to emit, ordered by identifier: each L2VPN followed by
        its terminations.

    """
    if not l2vpns:
        return []
    if not isinstance(l2vpns, dict):
        logger.warning(
            "l2vpns payload is not a dict (got %s); skipping L2VPN discovery",
            type(l2vpns).__name__,
        )
        return []

    tags = list(defaults.tags) if defaults.tags else []
    found: dict[int, tuple[pb.L2VPN, list[int]]] = {}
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
        )

    entities: list[Entity] = []
    for identifier in sorted(found):
        l2vpn, vids = found[identifier]
        entities.append(Entity(l2vpn=l2vpn))
        for vid in vids:
            vlan = vlan_cache.get(vid)
            if vlan is None:
                logger.debug("L2VPN %r: VLAN %s is not among the device's VLANs; no termination", l2vpn.name, vid)
                continue
            entities.append(Entity(l2vpn_termination=L2VPNTermination(l2vpn=l2vpn, assigned_object_vlan=vlan)))
    return entities
