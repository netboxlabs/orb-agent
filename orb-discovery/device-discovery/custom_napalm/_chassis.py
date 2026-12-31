# Copyright 2026 NetBox Labs Inc
"""
Generic, vendor-neutral helper for switch-stack / Virtual Chassis discovery.

Each driver's optional ``get_chassis_members()`` builds a list of
:class:`ChassisMember` (vendor-neutral intermediates), drops members
without a serial, and wraps the result with :func:`to_payload`. The
translate layer (``device_discovery.translate``) consumes the payload
and emits a NetBox VirtualChassis plus N member Devices.

Output payload shape (consumed by translate)::

    {
        "members": [
            {"id": 1, "serial": "FOC1", "model": "...", "role": "active",
             "priority": 15, "mac": "...", "state": "..."},
            ...
        ],
        "domain": "1" | None,
    }

A member of a modular chassis has ``"slots": [12, 23]`` too; see ``ChassisMember``.

Returning ``None`` (no valid members after validation) signals the
translate layer to keep the existing single-Device path.
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass

logger = logging.getLogger(__name__)


_ROLE_MAP = {
    "active": "active",
    "master": "active",
    "standby": "standby",
    "backup": "standby",
    "slave": "standby",      # Comware 5 / older IRF terminology
    "member": "member",
    "ready": "member",
    "provisioned": "member",
}


def normalize_role(raw: str | None) -> str:
    """
    Map a vendor-native role string to one of {"active","standby","member"}.

    Empty / None / unknown values default to "member" rather than raising —
    discovery should never fail because a vendor returned a role string we
    don't recognize.
    """
    if not raw:
        return "member"
    return _ROLE_MAP.get(raw.strip().lower(), "member")


@dataclass
class ChassisMember:
    """Vendor-neutral normalized stack/VC member. Built by drivers, consumed by translate."""

    id: int
    serial: str
    model: str | None = None
    role: str = "member"
    priority: int | None = None
    mac: str | None = None
    state: str | None = None
    # The first and the last line card slot of a modular member, where port names
    # start with the slot ("xe-12/0/0") and not with the member's id.
    slots: list[int] | None = None

    def to_dict(self) -> dict:
        member = asdict(self)
        if self.slots is None:
            del member["slots"]
        return member


def to_payload(members: list[ChassisMember], domain: str | None = None) -> dict | None:
    """
    Wrap a list of ChassisMember into the payload shape consumed by translate.

    Drops members whose ``serial`` is empty (Diode resolves member Devices via
    the serial matcher; a member without one cannot be represented). Returns
    ``None`` when no valid members remain — translate then falls through to
    the existing single-Device path.
    """
    valid: list[dict] = []
    for m in members:
        if not m.serial:
            logger.warning(
                "_chassis.to_payload: dropping chassis member with no serial (id=%s, model=%r)",
                m.id, m.model,
            )
            continue
        valid.append(m.to_dict())
    if not valid:
        return None
    return {"members": valid, "domain": domain}


# Module-level compiled regexes — defined once at import.

# The lane of a split port ("et-1/0/1:0"), before the subinterface if there is one.
_LANE_RE = re.compile(r":\d+(?=(?:\.\d+)?$)")

# 1) Cisco IOS / IOS-XE, long and short names: "<type><member>/<slot>/<port>[.<sub>]" on
#    a Catalyst stack, and "<type><member>/<slot>/<subslot>/<port>" on a pair of chassis
#    in StackWise Virtual, including ``Gi`` for a Catalyst 9500 with 1G uplinks. A split
#    port has one number more, that of the lane. ``Ethernet``/``Eth`` is left out: on
#    NX-OS its first number is a FEX.
_CISCO_IOS_RE = re.compile(
    r"""
    ^                                       # anchor
    (?:Fa(?:stEthernet)?                    # Fa or FastEthernet
       | Gi(?:gabitEthernet)?               # Gi or GigabitEthernet
       | Te(?:nGigabitEthernet)?            # Te or TenGigabitEthernet
       | Fo(?:rtyGigabitEthernet)?          # Fo or FortyGigabitEthernet
       | Hu(?:ndredGigE|ndredGigabitEthernet)?  # Hu, HundredGigE, or HundredGigabitEthernet
       | TwentyFiveGigE | Twe               # 25G mGig
       | TwoGigabitEthernet | Tw            # 2.5G mGig (Catalyst 9300/9400)
       | FiveGigabitEthernet | Fi           # 5G mGig
       | Fif(?:tyGigE|tyGigabitEthernet)?   # as Hu
       | TwoH(?:undredGigE|undredGigabitEthernet)?
       | Fou(?:rHundredGigE|rHundredGigabitEthernet)?
       | Ap(?:pGigabitEthernet)?            # app hosting, one or two per member
    )
    (\d+)                                   # member id
    (?:/\d+){2,4}                           # slot, subslot, port, lane
    (?:\.\d+)?                              # optional subinterface suffix
    $                                       # anchor
    """,
    re.VERBOSE,
)

# 2) Junos / Aruba CX — leading digit-cluster followed by /<digit>/<digit>. The link
#    between Junos members is left out: on two modular chassis both ends can be
#    ``vcp-1/0/1``, whatever slots the members have.
_JUNOS_RE = re.compile(r"^(?:(?!vcp-)[a-z]{2,3}-)?(\d+)/\d+/\d+(?:\.\d+)?$")

# 3) HP / H3C Comware expanded interface names — the hp_comware driver expands
#    `XGE1/0/49` → `Ten-GigabitEthernet1/0/49` and similar in get_interfaces(),
#    so translate sees the full forms. `GigabitEthernet1/0/1` and the names from
#    `FiftyGigE` to `FourHundredGigE` match the Cisco regex and are intentionally
#    NOT duplicated here. `M-GigabitEthernet` is the Comware management
#    interface — left as None.
#    A chassis with slots has four numbers: `Ten-GigabitEthernet1/3/0/25`.
_COMWARE_RE = re.compile(
    r"""
    ^
    (?:Smartrate-Ethernet
     | Ten-GigabitEthernet
     | Twenty-FiveGigE
     | FortyGigE
    )
    (\d+)(?:/\d+){2,3}(?:\.\d+)?
    $
    """,
    re.VERBOSE,
)

# 4) Huawei VRP-specific Ethernet prefixes (batch 6 — iStack support).
#    Covers `XGigabitEthernet` (Huawei full-form 10G — NOT matched by the
#    Cisco `Te`/`TenGigabitEthernet` branch) and the short names of other
#    switches: `GE`, `XGE`, the multigigabit `MultiGE`, and `10GE` to `800GE`.
#    `GigabitEthernet1/0/1` already resolves via the Cisco `Gi` short-prefix
#    branch. A chassis with slots has four numbers.
_HUAWEI_RE = re.compile(
    r"""
    ^
    (?:XGigabitEthernet
     | (?:10|25|40|50|100|200|400|800|X|Multi)?GE
    )
    (\d+)(?:/\d+){2,3}(?:\.\d+)?
    $
    """,
    re.VERBOSE,
)


# A fabric or port extender of a stack counts from here, and is no member of it
# ("GigabitEthernet101/1/0/5", "GigabitEthernet100/0/2").
_FIRST_EXTENDER_ID = 100


def parse_member_id(if_name: str) -> int | None:
    """
    Extract the stack member id from an interface name. Return None when there is none.

    Supported (positive matches):
      - Cisco IOS canonical and short forms: GigabitEthernet1/0/1 -> 1, Gi2/0/1 -> 2
      - mGig families on Catalyst 9300/9400: TwoGigabitEthernet, FiveGigabitEthernet,
        TwentyFiveGigE (and Tw/Fi/Twe short aliases)
      - Catalyst chassis in StackWise Virtual: TenGigabitEthernet2/1/0/5 -> 2
      - Subinterfaces: GigabitEthernet1/0/1.100 -> 1
      - Lanes of a split port: et-1/0/1:0 -> 1, HundredGigE2/6/0/1/1 -> 2
      - Junos FPC-style: et-0/0/0 -> 0, ge-1/0/0 -> 1, mge-2/0/0 -> 2. On a modular
        chassis this is a line card slot, and the member's ``slots`` tell whose
      - Aruba CX bare digits: 1/1/1 -> 1
      - HP / H3C Comware speed prefixes (batch 4 — IRF):
        Ten-GigabitEthernet1/0/49 -> 1, Twenty-FiveGigE2/0/1 -> 2,
        FortyGigE1/0/1 -> 1, FiftyGigE2/0/1 -> 2,
        TwoHundredGigE1/0/1 -> 1, FourHundredGigE2/0/1 -> 2
      - Huawei VRP (batch 6 — iStack): XGigabitEthernet1/0/49 -> 1,
        GE1/0/1 -> 1, 10GE1/0/1 -> 1, 25GE2/0/1 -> 2, and so on to 800GE, XGE, MultiGE

    Returns None for SVIs / loopback / tunnel / mgmt, LAG / bundle members,
    the ports of a fabric or port extender, NX-OS ``Ethernet``/``Eth`` (out of
    scope for batch 1), ProCurve / ArubaOS-Switch port shorthand, and malformed input.
    """
    if not if_name:
        return None

    # A lane is on the member of the port it was split from.
    if_name = _LANE_RE.sub("", if_name)

    for name_re in (_CISCO_IOS_RE, _COMWARE_RE, _HUAWEI_RE, _JUNOS_RE):
        m = name_re.match(if_name)
        if m:
            member_id = int(m.group(1))
            return member_id if member_id < _FIRST_EXTENDER_ID else None

    return None
