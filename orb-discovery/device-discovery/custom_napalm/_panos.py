# Copyright 2026 NetBox Labs Inc
"""Rules shared by the PAN-OS drivers (XML API and SSH), so both report the same."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass

from custom_napalm._vlan import SwitchportInfo, classify_switchport, coerce_vid

logger = logging.getLogger(__name__)

# Forwarding values of routed interfaces: "vr:<name>" (virtual routers) and, with
# Advanced Routing on PAN-OS 10.2+, "logical-router:<name>". HA, layer 2 and
# unassigned interfaces report "ha", "N/A" or another token.
ROUTER_PREFIXES = ("vr:", "logical-router:")


@dataclass(frozen=True)
class HaState:
    """What "show high-availability state" says about the unit that was asked."""

    enabled: bool | None  # None when the reply could not be read
    mode: str = ""  # "Active-Passive" or "Active-Active"
    local_state: str = ""  # "active", "passive", "suspended", ...
    error: str = ""  # why the command failed, when it did


def is_standby(ha: HaState) -> bool | None:
    """
    Return True if this unit shares its addresses with an active peer.

    Both units of an active/passive pair hold the same data-plane addresses, and
    NetBox keeps one record per address, so only the active unit reports them.
    In an active/active pair each unit reports its own. None means the state
    does not tell.
    """
    if ha.enabled is False:
        return False
    mode = ha.mode.casefold()
    if ha.enabled and mode == "active-active":
        return False
    if ha.enabled and mode == "active-passive" and ha.local_state:
        return ha.local_state.casefold() != "active"
    return None


def is_own_address(forwarding: str, vsys: str) -> bool:
    """
    Return True for an HA link, whose address belongs to one unit and not to the pair.

    An HA link is in no virtual system, but neither is every interface that is
    in none an HA link: one that a router uses carries the pair's traffic.
    """
    return forwarding == "ha" or (vsys == "0" and not forwarding.startswith(ROUTER_PREFIXES))


def holds_back_shared_addresses(ha: HaState, unit: str) -> bool:
    """Return is_standby() as a yes or no, logging what the run needs to know about *unit*."""
    standby = is_standby(ha)
    if standby is None:
        reason = f": {' '.join(ha.error.split())}" if ha.error else ""
        logger.warning("%s: could not read the HA state%s; sending every address", unit, reason)
    elif standby:
        logger.info(
            "%s: this unit is %s in an active/passive pair; sending only its management and HA-link addresses",
            unit, ha.local_state,
        )
    return bool(standby)


def subinterface_vlans(tags: Iterable[tuple[str, object]]) -> dict[str, dict]:
    """
    Return the interface-VLAN payload for (interface name, 802.1Q tag) pairs.

    A sub-interface carries the one VLAN it is tagged with. The number after the
    dot in its name is only a label, so it is never read as a VLAN. A physical
    interface reports tag 0, and "vlan" and "vlan.N" are routed interfaces, not ports.
    """
    vlans = {}
    for name, tag in tags:
        vid = coerce_vid(tag)
        if vid is None or name.partition(".")[0] == "vlan":
            continue
        vlans[name] = classify_switchport(
            SwitchportInfo(
                enabled=True,
                admin_mode="trunk",
                oper_mode=None,
                access_vlan=None,
                native_vlan=None,
                allowed_vlans=[vid],
            )
        )
    return vlans
