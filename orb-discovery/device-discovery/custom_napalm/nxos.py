# Copyright 2026 NetBox Labs Inc
"""
Cisco NX-OS NAPALM driver subclass adding ``get_interfaces_vlans()`` and ``get_modules()``.

Fetches structured switchport data via NX-API (JSON) and maps each row
through the shared NX-OS field-normalizer + generic classifier.
``get_modules()`` adds Module / module-bay discovery for Nexus modular chassis via NX-API.
``get_interfaces_ip()`` reads the addresses of every VRF, not only the default one.
"""

import json
import logging
import re

from napalm.nxos.nxos import NXOSDriver as NapalmNXOSDriver

from custom_napalm._modules import (
    MemberModules as _MemberModules,
)
from custom_napalm._modules import (
    ModuleBay as _ModuleBay,
)
from custom_napalm._modules import (
    ModuleEntry as _ModuleEntry,
)
from custom_napalm._modules import (
    is_optic_pid,
    orphan_optic_bay,
)
from custom_napalm._modules import (
    to_payload as _modules_to_payload,
)
from custom_napalm._part_number import model_from_part_number
from custom_napalm._vlan import SwitchportInfo, classify_switchport, parse_vlan_range_string

logger = logging.getLogger(__name__)


def _flatten_nxos_rows(payload: dict) -> list[dict]:
    """
    Flatten NX-API ``show interface switchport`` JSON into a list of row dicts.

    NX-API wraps rows in ``TABLE_interface > ROW_interface``; ``ROW_interface``
    is a dict for a single port and a list for multiple. Normalize to list.
    """
    table = (payload or {}).get("TABLE_interface") or {}
    row = table.get("ROW_interface")
    if row is None:
        return []
    if isinstance(row, list):
        return row
    return [row]


# ---- module discovery (NX-API JSON path) ---------------------------------

_NXOS_PORT_RE = re.compile(r"^Ethernet(\d+)(?:/\d+)+$", re.IGNORECASE)
# K is optional: Nexus 7700 sups are N77-SUP2E/SUP3E (no K), while N9K-/N7K- have it.
_NXOS_SUP_PID_RE = re.compile(r"^N\d+K?[-A-Z0-9]*-SUP", re.IGNORECASE)
_NXOS_SLOT_RE = re.compile(r"^Slot\s+(\d+)$", re.IGNORECASE)
# FEX ids start at 100; every Nexus chassis slot (linecard, supervisor, or
# fabric/xbar) stays well below that. ``_NXOS_PORT_RE`` matches both the
# Fabric Extender's three- and four-tuple port forms (e.g. Ethernet101/1/1,
# Ethernet101/1/0/1) and captures the FEX id as the "slot" — this threshold
# is what tells those apart from a real chassis slot.
_NXOS_FEX_MIN_ID = 100


def _nxos_is_fex_slot(slot: str) -> bool:
    """Return True when a captured port "slot" is actually a FEX id (>= 100)."""
    return slot.isdigit() and int(slot) >= _NXOS_FEX_MIN_ID


def classify_module_type_nexus(pid: str, name: str) -> str:
    """
    Map a Cisco NX-OS PID to a ModuleType.

    Supervisors match ``NxK-...-SUP``-style PIDs (N9K-SUP-A, N9K-C9504-SUP, etc).
    Fabric modules (FM) map to linecard for v1 (NetBox flat-slot model).
    PSU / fan classified but never emitted.
    """
    if not pid:
        return "linecard"
    if is_optic_pid(pid):
        return "transceiver"
    upper = pid.strip().upper()
    if _NXOS_SUP_PID_RE.match(upper):
        return "supervisor"
    if "FM-" in upper or upper.endswith("-FM"):
        return "linecard"  # fabric reported as linecard
    if upper.startswith("PWR-") or upper.startswith("PSU-"):
        return "psu"
    if upper.startswith("FAN-") or upper == "FAN":
        return "fan"
    return "linecard"


def _nxos_unquote(value: object) -> str:
    """
    Strip whitespace then surrounding double-quotes from an NX-API field.

    Cisco NX-API `show inventory` returns name/desc values with embedded
    literal quotes (e.g. the JSON value is `"Slot 1"` including the quote
    characters). Whitespace-only stripping leaves the quotes, so slot /
    optic regexes never match. Strip both.
    """
    s = str(value or "").strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].strip()
    return s


def _flatten_table(payload: dict | None, table_key: str, row_key: str) -> list[dict]:
    """Normalize NX-API TABLE_x / ROW_x envelopes (single-row scalar vs list, one table vs a list of them)."""
    if not isinstance(payload, dict) or table_key not in payload:
        return []
    table = payload[table_key]
    tables = table if isinstance(table, list) else [table]
    flat: list[dict] = []
    for one in tables:
        rows = one.get(row_key) if isinstance(one, dict) else None
        if isinstance(rows, dict):
            flat.append(rows)
        elif isinstance(rows, list):
            flat.extend(r for r in rows if isinstance(r, dict))
    return flat


def _nxos_parse_inventory(
    inv_rows: list[dict],
) -> tuple[dict[str, dict[str, str]], dict[str, _ModuleEntry], set[str]]:
    """
    Split show-inventory rows into slot PID/serial lookup + transceiver map.

    ``Slot N`` rows feed the chassis-slot lookup (PID + serial in vendor
    format); ``Ethernet<slot>/<port>`` optic rows become transceiver entries
    keyed by ifname.

    Also returns ``claimed_slots``: every slot number the RAW inventory
    names via ``Slot N``, recorded from the NAME field alone — before the
    ``pid and sn`` usability filter below, and before any type/classification
    filter. A slot lands in this set even when its own row turns out
    unusable (blank PID or serial); the caller must then decline promoting
    any optic that maps to that slot, because the slot's parent exists in
    hardware — this row simply failed to describe it usably. Promoting the
    optic to a device-rooted bay in that case would invent a chassis-level
    parent for hardware that already has one.
    """
    inv_by_slot: dict[str, dict[str, str]] = {}
    transceivers_by_ifname: dict[str, _ModuleEntry] = {}
    claimed_slots: set[str] = set()
    for row in inv_rows:
        name = _nxos_unquote(row.get("name"))
        pid = _nxos_unquote(row.get("productid"))
        sn = _nxos_unquote(row.get("serialnum"))
        descr = _nxos_unquote(row.get("desc"))
        slot_match = _NXOS_SLOT_RE.match(name)
        if slot_match:
            claimed_slots.add(slot_match.group(1))
        if not (pid and sn):
            continue
        if slot_match:
            inv_by_slot[slot_match.group(1)] = {
                "pid": pid, "sn": sn, "descr": descr, "name": name,
            }
            continue
        if _NXOS_PORT_RE.match(name) and is_optic_pid(pid):
            transceivers_by_ifname[name] = _ModuleEntry(
                model=pid, serial=sn, type="transceiver", description=descr,
            )
    return inv_by_slot, transceivers_by_ifname, claimed_slots


def _nxos_chassis_pid(inv_rows: list[dict]) -> str | None:
    """
    Return the PID of the RAW 'Chassis' inventory row, or None if absent.

    Read from the unfiltered rows (not ``inv_by_slot``, which only keeps
    slots that already passed the pid/sn usability filter) so the caller
    can compare it against a single surviving show-module row's slot PID
    even when that slot's own inventory row happens to be usable.
    """
    for row in inv_rows:
        name = _nxos_unquote(row.get("name"))
        if name.lower() == "chassis":
            return _nxos_unquote(row.get("productid")) or None
    return None


def _nxos_xbar_slots(xbar_rows: list[dict]) -> list[str]:
    """
    Extract fabric-module slot numbers from show-module's Xbar table.

    Fabric modules live in a SEPARATE Xbar section (TABLE_xbarinfo), not the
    main module table, so they're missed by a modinfo-only join. Their slot
    numbers re-appear in show inventory as ``Slot <N>`` (e.g. Slot 21/22 on a
    9508), letting the inventory lookup resolve PID + serial.
    """
    slots: list[str] = []
    for row in xbar_rows:
        slot = _nxos_unquote(row.get("xbarinf") or row.get("xbar"))
        if slot:
            slots.append(slot)
    return slots


def _nxos_module_slot_ids(sm_rows: list[dict]) -> set[str]:
    """
    Return every slot id the RAW show-module rows name, before any join.

    ``show module`` is authoritative for slot occupancy: a row appearing
    here means hardware occupies that slot even when ``show inventory``
    omits — not merely mis-describes — the matching ``Slot N`` line. Fed
    into ``claimed_slots``, which is now a secondary, log-only signal — see
    ``_nxos_attach_transceivers``. The decision of whether to promote an
    orphan optic is made by ``_nxos_is_chassis_baseboard`` instead.
    """
    return {
        slot
        for row in sm_rows
        if (slot := _nxos_unquote(row.get("modinf") or row.get("modules")))
    }


def _nxos_module_model_by_slot(sm_rows: list[dict]) -> dict[str, str]:
    """
    Map each RAW show-module slot to its own Model field, unquoted.

    Built directly from ``show module`` — independent of whether that
    slot's ``show inventory`` ``Slot N`` line exists, is usable, or was
    even itemized (see ``fixed_port_transceivers_only``: NX-OS states a
    fixed switch's baseboard Model as the chassis PID directly in this
    field, so no inventory row is required to recognize it). This is the
    sole input to ``_nxos_is_chassis_baseboard``, the positive-evidence
    gate in ``_nxos_attach_transceivers``.
    """
    result: dict[str, str] = {}
    for row in sm_rows:
        slot = _nxos_unquote(row.get("modinf") or row.get("modules"))
        if slot:
            result[slot] = _nxos_unquote(row.get("model"))
    return result


def _nxos_is_chassis_baseboard(model: str | None, chassis_pid: str | None) -> bool:
    """
    Return True when a show-module row's Model is the chassis's own baseboard.

    NX-OS models a fixed switch's port-bearing baseboard as a module row
    whose Model IS the chassis PID — sometimes with a trailing suffix (a
    5548UP baseboard reports ``N5K-C5548UP-SUP`` against chassis
    ``N5K-C5548UP``, hence ``startswith`` rather than equality). A
    linecard, supervisor or GEM expansion row's Model is always a
    different PID. This is positive evidence the vendor states directly
    in two commands already fetched — not an inference from the absence
    of a claim.
    """
    if not model or not chassis_pid:
        return False
    return model.strip().casefold().startswith(chassis_pid.strip().casefold())


def _nxos_build_slot_bays(
    sm_rows: list[dict], xbar_rows: list[dict],
    inv_by_slot: dict[str, dict[str, str]],
) -> dict[str, _ModuleBay]:
    """
    Join show-module slots with the inventory lookup into ModuleBays.

    Main-table (modinfo) slots feed linecards / supervisors; Xbar slots feed
    fabric modules (emitted as linecards). PSU / fan slots are classified then
    dropped — they're never emitted.
    """
    bays_by_slot: dict[str, _ModuleBay] = {}
    slots = [
        _nxos_unquote(row.get("modinf") or row.get("modules"))
        for row in sm_rows
    ]
    slots.extend(_nxos_xbar_slots(xbar_rows))
    for slot in slots:
        if not slot or slot not in inv_by_slot:
            continue
        inv = inv_by_slot[slot]
        mtype = classify_module_type_nexus(inv["pid"], inv["name"])
        if mtype in ("psu", "fan"):
            continue
        bays_by_slot[slot] = _ModuleBay(
            name=slot, position=slot,
            module=_ModuleEntry(
                model=inv["pid"], serial=inv["sn"],
                type=mtype, description=inv["descr"],
            ),
        )
    return bays_by_slot


def _nxos_attach_transceivers(
    bays_by_slot: dict[str, _ModuleBay],
    transceivers_by_ifname: dict[str, _ModuleEntry],
    claimed_slots: set[str],
    module_model_by_slot: dict[str, str],
    chassis_pid: str | None,
) -> dict[str, list[str]]:
    """
    Attach each optic as a sub_bay under its parent linecard slot, or as a device-rooted bay when its own slot IS the chassis baseboard.

    ``interfaces_by_bay`` is keyed by the linecard SLOT NAME (which equals the
    bay name) so the translator can route ifnames into the matching bay.
    Mutates ``bays_by_slot`` in place — both the matched entries' parent
    ``module.sub_bays`` and, for promoted orphans, ``bays_by_slot`` itself.

    A FEX-attached optic (slot id >= 100) never gets promoted here even when
    it has no parent bay on this device — it lives in the FEX, a separate
    device, not on the parent Nexus.

    An optic whose slot has no parent bay is promoted to a device-rooted bay
    ONLY when ``_nxos_is_chassis_baseboard`` confirms that slot's OWN
    show-module row Model equals the chassis PID — positive evidence this
    really is a fixed switch's baseboard, not an inference from the absence
    of a claim. No show-module row for the slot, or a Model that names a
    different PID (linecard, supervisor, GEM expansion module), declines the
    optic instead: promoting it would invent a chassis-level parent for
    hardware whose real parent is either unrecognized or a linecard that
    just didn't survive the join.

    ``claimed_slots`` (see ``_nxos_parse_inventory`` / ``_nxos_module_slot_ids``)
    is consulted only to enrich the decline log message — it named every
    slot the raw inventory or show module already accounted for, but is no
    longer the promotion decision itself.
    """
    interfaces_by_bay: dict[str, list[str]] = {}
    for ifname, optic in transceivers_by_ifname.items():
        port_match = _NXOS_PORT_RE.match(ifname)
        if not port_match:
            continue
        slot = port_match.group(1)
        parent = bays_by_slot.get(slot)
        if parent is None or parent.module is None:
            if _nxos_is_fex_slot(slot):
                logger.debug(
                    "nxos.get_modules: skipping FEX-attached optic %s (fex %s has no bay on this device)",
                    ifname, slot,
                )
                continue
            if not _nxos_is_chassis_baseboard(module_model_by_slot.get(slot), chassis_pid):
                logger.debug(
                    "nxos.get_modules: declining promotion of %s onto slot %s "
                    "(no positive evidence that slot's show-module row is the "
                    "chassis baseboard%s)",
                    ifname, slot,
                    " ; inventory names the slot" if slot in claimed_slots else "",
                )
                continue
            # Fixed switch: the slot's own show-module row IS the baseboard.
            bays_by_slot[ifname] = orphan_optic_bay(ifname, optic)
        else:
            parent.module.sub_bays.append(_ModuleBay(
                name=ifname, position=ifname, module=optic,
            ))
            interfaces_by_bay.setdefault(slot, []).append(ifname)
        # Self-route the optic under its own sub-bay name so the translator's
        # deepest-wins logic links the interface to the transceiver (not the
        # parent linecard) in full mode. Mirrors ios.py:_attach_transceivers.
        interfaces_by_bay[ifname] = [ifname]
    return interfaces_by_bay


def _nxos_get_modules_impl(driver) -> dict | None:
    """
    NX-API-based module discovery for Cisco Nexus modular chassis.

    Joins ``show module`` (authoritative slot view + occupancy) against
    ``show inventory`` (carries PID + serial in vendor format). The
    join key is the slot number.

    Uses ``driver.device.show(cmd, raw_text=False)`` — the same API the
    existing ``get_interfaces_vlans`` path uses (see ``_flatten_nxos_rows``
    callsite above). This returns the parsed JSON payload dict directly
    (NOT wrapped in a command-keyed envelope, so no extra ``[cmd]`` lookup).

    Fixed switches report a single show-module self-row and no populated
    slot bays; their optics are promoted to device-rooted bays only when
    that row's own Model matches the chassis PID — positive evidence this
    really is the chassis baseboard (see ``_nxos_is_chassis_baseboard`` /
    ``_nxos_attach_transceivers``). Returns None when:
      - The NX-API calls fail.
      - show module yields zero rows — unsupported, truncated, or
        otherwise unparseable text is not proof of a fixed switch, so
        module discovery is declined rather than promoting a partial
        inventory.
      - No supervisor / linecard slots survive classification AND no
        transceiver was recognized either.

    A single parsed show-module row is NOT by itself proof of a fixed
    switch: a card in a transitional state (mid-insertion, mid-reload) can
    leave a modular chassis's ``TABLE_modinfo`` reporting just one row too,
    the same gap its CLI-scrape SSH counterpart hits via the textfsm
    STATUS enum (see ``nxos_ssh.py``). The inventory join that turns a
    show-module row into a real linecard/supervisor bay is skipped for
    that lone row regardless of its Model — a modular chassis reduced to
    one surviving row by the STATUS-enum gap is exactly as ambiguous as a
    genuine fixed switch, and inventing a linecard bay from it would be
    worse than declining. Optic promotion for that row's own slot is
    decided separately and unconditionally by ``_nxos_is_chassis_baseboard``,
    which needs no inventory row at all (see ``fixed_port_transceivers_only``).
    """
    try:
        sm_payload = driver.device.show("show module", raw_text=False) or {}
        inv_payload = driver.device.show("show inventory", raw_text=False) or {}
    except Exception as e:
        logger.warning("nxos.get_modules: NX-API call failed: %s", e)
        return None

    sm_rows = _flatten_table(sm_payload, "TABLE_modinfo", "ROW_modinfo")
    xbar_rows = _flatten_table(sm_payload, "TABLE_xbarinfo", "ROW_xbarinfo")
    inv_rows = _flatten_table(inv_payload, "TABLE_inv", "ROW_inv")

    # show inventory is the reliable source for PID + serial + description.
    inv_by_slot, transceivers_by_ifname, claimed_slots = _nxos_parse_inventory(inv_rows)

    if not sm_rows:
        logger.warning("nxos.get_modules: show module returned no parseable rows")
        return None

    chassis_pid = _nxos_chassis_pid(inv_rows)
    module_model_by_slot = _nxos_module_model_by_slot(sm_rows)
    # Secondary/backstop only now — see _nxos_attach_transceivers. Row count
    # is no longer what decides whether an optic promotes.
    claimed_slots |= _nxos_module_slot_ids(sm_rows)

    # A lone surviving show-module row does not, by itself, justify treating
    # it as a real linecard/supervisor slot (see docstring above) — the
    # inventory join is skipped for it and bays_by_slot stays empty.
    if len(sm_rows) == 1:
        bays_by_slot = {}
    else:
        bays_by_slot = _nxos_build_slot_bays(sm_rows, xbar_rows, inv_by_slot)
    if not bays_by_slot and not transceivers_by_ifname:
        return None

    interfaces_by_bay = _nxos_attach_transceivers(
        bays_by_slot, transceivers_by_ifname, claimed_slots,
        module_model_by_slot, chassis_pid,
    )

    return _modules_to_payload({
        None: _MemberModules(
            bays=list(bays_by_slot.values()),
            interfaces_by_bay=interfaces_by_bay,
        ),
    })


def _maybe_int(value: object) -> int | None:
    """
    Coerce to int or None.

    Returns None for the NX-OS sentinels (``None``, empty string, ``"none"``
    / ``"None"`` / ``"NONE"``). Also rejects ``bool`` explicitly — ``bool``
    is a subclass of ``int`` in Python (``int(True) == 1``), so without the
    guard a buggy upstream parser passing a bool would slip past the
    classifier's bool-rejection in ``_vlan.coerce_vid``.
    """
    if isinstance(value, bool):
        return None
    if value in (None, "", "none", "None", "NONE"):
        return None
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _normalize_admin(value: str) -> str | None:
    """Normalize a raw admin-mode string to 'access', 'trunk', 'dynamic', or None."""
    raw = (value or "").lower()
    if "access" in raw:
        return "access"
    if "trunk" in raw:
        return "trunk"
    if "dynamic" in raw:
        return "dynamic"
    return None


def _normalize_oper(value: str) -> str | None:
    """Normalize a raw oper-mode string to 'access', 'trunk', 'routed', or None."""
    raw = (value or "").lower()
    if "access" in raw:
        return "access"
    if "trunk" in raw:
        return "trunk"
    if "routed" in raw:
        return "routed"
    return None


def _read_admin_mode(row: dict) -> str:
    """Return raw admin_mode string, falling back to ``mode`` (ntc-templates alias)."""
    return row.get("admin_mode") or row.get("mode") or ""


def _read_oper_mode(row: dict) -> str:
    """Return raw oper_mode string, falling back to ``mode`` (ntc-templates alias)."""
    return row.get("oper_mode") or row.get("mode") or ""


def _read_trunk_vlans(row: dict) -> str:
    """Return raw trunk_vlans, accepting NX-API key ``trunk_vlans`` or ntc alias ``trunking_vlans``."""
    return row.get("trunk_vlans") or row.get("trunking_vlans") or ""


def nxos_row_to_switchport_info(row: dict) -> SwitchportInfo:
    """
    Build a SwitchportInfo from a normalized NX-OS row dict.

    Accepts BOTH NX-API (JSON) and ntc-templates (CLI-parsed) shapes::

        NX-API:     {"interface", "switchport", "admin_mode", "oper_mode",
                     "access_vlan", "native_vlan", "voice_vlan", "trunk_vlans"}
        ntc:        {"interface", "switchport", "mode",
                     "access_vlan", "native_vlan", "voice_vlan", "trunking_vlans"}

    NX-API uses "Enabled"/"Disabled" for ``switchport``; ntc-templates may
    emit "Enabled"/"Disabled" or other casing. Both are tolerated.

    When ntc-templates rows lack a separate ``admin_mode``, the ``mode``
    field (operational) is used as both admin AND oper signals — which
    keeps DTP-fallback correctness on the rare NX-OS deployment that
    actually negotiates DTP, and is exactly equivalent to "admin = oper"
    on the common case where DTP is disabled.
    """
    if (row.get("switchport") or "").lower() == "disabled":
        return SwitchportInfo(
            enabled=False, admin_mode=None, oper_mode=None,
            access_vlan=None, native_vlan=None, allowed_vlans=None,
        )

    trunk_vlans_raw = _read_trunk_vlans(row)
    if trunk_vlans_raw:
        vids, is_wildcard = parse_vlan_range_string(trunk_vlans_raw)
        allowed: list[int] | str | None = "all" if is_wildcard else vids
    else:
        allowed = None

    admin = _normalize_admin(_read_admin_mode(row))
    oper = _normalize_oper(_read_oper_mode(row))

    # NX-OS SSH oper-down inference.
    #
    # ntc-templates' ``cisco_nxos_show_interface_switchport`` parser does NOT
    # capture the ``Administrative Mode`` line — only ``Operational Mode``.
    # Both ``_read_admin_mode`` and ``_read_oper_mode`` therefore fall back
    # to the same ``mode`` field, and a down link reports ``mode: down`` →
    # both normalize to ``None`` → ``classify_switchport`` would emit
    # ``routed``, dropping the configured VLAN data on every disconnected
    # interface at collection time.
    #
    # Default ``admin`` to ``"access"`` when ``Switchport: Enabled`` and
    # neither admin nor oper resolves to a known mode. Access is the
    # most common default for an enabled switchport with no other signal,
    # and the access_vlan field is still populated by NX-OS even on down
    # ports. Trunks that happen to be down are misclassified as access
    # using their trunk's access_vlan field (typically VID 1) — corrected
    # automatically on the next discovery cycle once the link is up.
    # NX-API rows are unaffected because they emit ``admin_mode`` and
    # ``oper_mode`` separately, so ``admin`` is non-None and this branch
    # does not fire.
    if admin is None and oper is None:
        admin = "access"

    return SwitchportInfo(
        enabled=True,
        admin_mode=admin,  # type: ignore[arg-type]
        oper_mode=oper,    # type: ignore[arg-type]
        access_vlan=_maybe_int(row.get("access_vlan")),
        native_vlan=_maybe_int(row.get("native_vlan")),
        allowed_vlans=allowed,
        voice_vlan=_maybe_int(row.get("voice_vlan")),
    )


# napalm's get_interfaces_ip() sends these without a VRF; NX-OS then answers for the default
# VRF only. The same commands with "vrf all" cover every VRF, in the same table shape.
_ALL_VRF_COMMANDS = ("show ip interface", "show ipv6 interface")


class NXOSDriver(NapalmNXOSDriver):
    """Cisco NX-OS NAPALM driver with VLAN-interface association support."""

    def _get_command_table(self, command: str, table_name: str, row_name: str) -> list:
        """
        Return a command's table rows, with ``show ip interface`` and ``show ipv6 interface`` covering every VRF.

        napalm's ``get_interfaces_ip()`` sends both without a VRF, and NX-OS answers them for the
        default VRF only, so the addresses of an SVI in any other VRF never reach discovery;
        ``nxos_ssh`` already sends ``vrf all``. NX-API answers ``vrf all`` with the same table:
        on NX-OS 9.3 one ``TABLE_intf`` whose ``ROW_intf`` lists the interfaces of every VRF,
        which napalm's parser reads unchanged.
        """
        if command in _ALL_VRF_COMMANDS:
            command = f"{command} vrf all"
        return super()._get_command_table(command, table_name, row_name)

    def get_interfaces_vlans(self) -> dict[str, dict]:
        """Return per-interface VLAN config (NX-API JSON path)."""
        try:
            payload = self.device.show("show interface switchport", raw_text=False)
        except Exception:
            logger.debug("NX-OS show interface switchport failed", exc_info=True)
            return {}

        rows = _flatten_nxos_rows(payload)
        result: dict[str, dict] = {}
        for row in rows:
            ifname = row.get("interface")
            if not ifname:
                continue
            info = nxos_row_to_switchport_info(row)
            result[ifname] = classify_switchport(info)
        return result

    def get_modules(self) -> dict | None:
        """
        Return Module / ModuleBay inventory for Cisco Nexus modular chassis.

        Standalone modular only — vPC / VDC are not virtual chassis in
        NetBox terms. Fixed switches (Nexus 9300/9200) report optics with
        no linecard parent; those become device-rooted bays. Returns None
        only when neither a slot bay nor a transceiver was recognized.
        """
        return _nxos_get_modules_impl(self)

    def get_facts(self) -> dict:
        """
        Return NAPALM's facts with the chassis part number as the model.

        ``show version`` reports a description (``Nexus9000 C93180YC-FX Chassis``)
        that no catalog device type carries; the ``show inventory`` Chassis PID
        (``N9K-C93180YC-FX``) is the part number catalog types carry. The reported
        model is kept when the PID cannot be read.
        """
        facts = super().get_facts()
        facts["model"] = model_from_part_number(
            "nxos", self.hostname, facts.get("model") or "", self._read_chassis_part_number
        )
        return facts

    def _read_chassis_part_number(self) -> str | None:
        """
        Return the PID of the ``show inventory`` Chassis row, e.g. ``N9K-C93180YC-FX``.

        None when the inventory lists no chassis PID. Raises ValueError when
        the reply has no rows or is not JSON. NX-API errors propagate, as they
        do from NAPALM's get_facts, which reads the same inventory first.
        """
        try:
            payload = self.device.show("show inventory", raw_text=False)
        except ValueError as e:
            # NX-API decodes every HTTP body as JSON, so an error page raises
            # JSONDecodeError here: a transport error, not an unreadable inventory.
            raise ConnectionError(f"NX-API show inventory reply is not JSON: {e}") from e
        if isinstance(payload, str):
            # Some NX-API releases return the JSON body as a string, as NAPALM allows for.
            # A body that is not JSON raises json.JSONDecodeError, a ValueError.
            payload = json.loads(payload) if payload.strip() else {}
        rows = _flatten_table(payload, "TABLE_inv", "ROW_inv")
        if not rows:
            raise ValueError("show inventory returned no rows")
        return _nxos_chassis_pid(rows)
