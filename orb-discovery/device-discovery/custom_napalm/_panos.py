# Copyright 2026 NetBox Labs Inc
"""Rules shared by the PAN-OS drivers (XML API and SSH), so both report the same."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HaState:
    """What "show high-availability state" says about the unit that was asked."""

    enabled: bool | None  # None when the reply could not be read
    mode: str = ""  # "Active-Passive" or "Active-Active"
    local_state: str = ""  # "active", "passive", "suspended", ...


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
    """Return True for an HA link, whose address belongs to one unit and not to the pair."""
    return forwarding == "ha" or vsys == "0"
