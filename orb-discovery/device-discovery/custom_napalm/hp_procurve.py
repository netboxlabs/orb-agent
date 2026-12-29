# Copyright 2026 NetBox Labs Inc
# Based on napalm-hp-procurve (Apache-2.0): https://github.com/napalm-automation-community/napalm-hp-procurve
"""
Custom ProCurve NAPALM driver.

Covers HP ProCurve and Aruba ProCurve switches — both brands map to the same
Netmiko device type (``aruba_procurve``) and the same ntc-templates platform
(``hp_procurve``).  Register as driver ``procurve`` in policy YAML.

Implements only the methods used by device-discovery:
  get_facts, get_interfaces, get_interfaces_ip, get_config, get_vlans.

Uses Netmiko (aruba_procurve device type) and ntc-templates for structured
parsing wherever templates are available; falls back to regex for commands
without templates (uptime, model).
"""

import ipaddress
import logging
import re

import napalm.base as _napalm_base
from napalm.base import models
from napalm.base.helpers import mac as normalize_mac
from napalm.base.netmiko_helpers import netmiko_args
from ntc_templates.parse import parse_output

from custom_napalm._part_number import model_from_part_number
from custom_napalm._vlan import (
    SwitchportInfo,
    classify_switchport,
    coerce_vid,
)

logger = logging.getLogger(__name__)

# --- config sanitization ---
# HP/Aruba ProCurve: "password manager [sha1] <hash>" / "password operator [sha1] <hash>"
# Redact the full line after "password manager/operator" (algorithm + hash)
_PASSWORD_RE = re.compile(r"(password\s+(?:manager|operator))\s+.*", re.IGNORECASE)
# SNMP community string: quoted ("public") or unquoted (public)
_SNMP_COMM_RE = re.compile(r'(snmp-server\s+community)\s+(?:"[^"]*"|\S+)', re.IGNORECASE)
# RADIUS shared secret
_RADIUS_KEY_RE = re.compile(r"(radius-server\s+key)\s+\S+", re.IGNORECASE)
# TACACS+ key (standalone or per-host)
_TACACS_KEY_RE = re.compile(
    r"(tacacs-server(?:\s+host\s+\S+)?\s+key)\s+\S+", re.IGNORECASE
)


def _sanitize_config(text: str) -> str:
    text = _PASSWORD_RE.sub(r"\1 <redacted>", text)
    text = _SNMP_COMM_RE.sub(r"\1 <redacted>", text)
    text = _RADIUS_KEY_RE.sub(r"\1 <redacted>", text)
    text = _TACACS_KEY_RE.sub(r"\1 <redacted>", text)
    return text


# Uptime conversion constants
_MINUTE_SECONDS = 60
_HOUR_SECONDS = 3600
_DAY_SECONDS = 24 * _HOUR_SECONDS


def _parse_uptime(uptime_str: str) -> float:
    """
    Convert a ProCurve 'show uptime' string (d:h:m:s) to total seconds.

    The `show uptime` command on HP/Aruba ProCurve returns output like::

        0:00:00:42

    where the format is ``d:hh:mm:ss``. Falls back to 0 on parse failure.
    """
    parts = uptime_str.strip().split(":")
    if len(parts) == 4:
        try:
            days, hours, minutes, seconds = parts
            return (
                int(days) * _DAY_SECONDS
                + int(hours) * _HOUR_SECONDS
                + int(minutes) * _MINUTE_SECONDS
                + int(seconds)
            )
        except ValueError:
            pass
    return 0.0


def _parse_speed(mode: str) -> float:
    """
    Extract link speed in Mbps from ProCurve MODE column (e.g. '1000FDx').

    Returns -1.0 when the speed cannot be determined.
    """
    if not mode or mode.lower() in ("auto", "none", ""):
        return -1.0
    m = re.match(r"(\d+)(G?)", mode, re.IGNORECASE)
    if not m:
        return -1.0
    value = float(m.group(1))
    # MODE like "10GFDx" uses "G" suffix for Gigabit
    if m.group(2).upper() == "G":
        value *= 1000
    return value


def _mask_to_prefix(mask: str) -> int:
    """Convert dotted-decimal subnet mask to prefix length integer."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False).prefixlen
    except ValueError:
        return -1


def _strip_config_header(text: str) -> str:
    """
    Strip ProCurve's '; ... Configuration Editor; ...' preamble.

    HP ProCurve prepends a '; ... Configuration Editor; ...' banner before
    the actual config body, followed by version comment lines starting with ';'.
    """
    # Split on the Configuration Editor banner line (if present)
    parts = re.split(r"^;.*Configuration Editor.*$", text, maxsplit=1, flags=re.MULTILINE)
    body = parts[-1]  # everything after the banner (or the whole text)

    # Strip remaining leading ';' comment lines and blank lines
    lines = body.splitlines()
    start = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped and not stripped.startswith(";"):
            start = i
            break

    return "\n".join(lines[start:]).strip()


# ntc-templates platform: hp_procurve template files match both hp_procurve
# and aruba_procurve platform strings via the index regex (hp|aruba)_procurve.
_NTC_PLATFORM = "hp_procurve"

# Read timeout for commands whose output is far too large for Netmiko's 10s
# per-command default (`show tech` runs to thousands of lines on real
# hardware, and a full config is not much better). Exceeding the default
# raises ReadTimeout out of the getter, which aborts the whole driver: a
# 2510G reporting no model banner falls back to `show tech`, times out, and
# discovery then declares the driver unusable even though `show system`
# already returned a valid hostname, version and serial.
HEAVY_COMMAND_READ_TIMEOUT = 120.0

# A `show system` line that names a field but carries no value, e.g.
# "  System Location    : " on a switch where the location was never set.
# ntc-templates >= 9.2 requires a non-empty value for System Contact and
# System Location, and its Start state ends in `^. -> Error`, so one unset
# field aborts the entire parse.
_EMPTY_FIELD_RE = re.compile(r"^\s*\S[^:]*:\s*$")


def _parse_show_system(section_lines: list[str]) -> list[dict]:
    """
    Parse the `show system` body with ntc-templates, degrading instead of raising.

    The template is strict by design and this driver cannot enumerate every
    field variation real ProCurve firmware emits. A parse failure must not
    propagate: driver auto-discovery treats any exception from a getter as
    "this driver does not work" and drops the device entirely, even though the
    hostname, version and serial are all sitting in plain text right here.
    So on failure we log and recover those three fields directly.
    """
    data = "\n".join(section_lines)
    try:
        return parse_output(
            platform=_NTC_PLATFORM, command="show system", data=data
        )
    except Exception:
        logger.warning(
            "hp_procurve: `show system` did not match the ntc template; "
            "falling back to direct field extraction",
            exc_info=True,
        )
        return _show_system_fallback(data)


def _show_system_fallback(data: str) -> list[dict]:
    """
    Recover just the fields get_facts needs from a `show system` body.

    Returns the same one-row shape the template produces so callers need no
    special case. Keys absent from the output are simply omitted, which the
    caller already renders as "Unknown".
    """
    row: dict[str, str] = {}
    # Deliberately not anchored to the start of a line: ProCurve prints this
    # screen in two columns, so Serial Number arrives as the *second* field on
    # the ROM Version line ("ROM Version : N.10.02   Serial Number : SG00XX0000").
    #
    # Post-colon whitespace is horizontal-only ([^\S\n]), not \s, because a
    # configured-but-empty field would otherwise let the match run past the
    # newline and capture the *next* field's label as the value: a blank
    # "System Name :" yields the hostname "System" from the "System Contact"
    # line below it, and a blank Serial Number yields "Up" from "Up Time".
    # Leaving the field unset is correct there; the caller renders "Unknown".
    for key, pattern in (
        ("name", r"System\s+Name\s*:[^\S\n]*(\S+)"),
        ("software_version", r"Software\s+revision\s*:[^\S\n]*(\S+)"),
        ("serial", r"Serial\s+Number\s*:[^\S\n]*(\S+)"),
    ):
        m = re.search(pattern, data, re.IGNORECASE)
        if m:
            row[key] = m.group(1)
    return [row] if row else []


# Per-VLAN membership row from `show vlans <vid>`. Columns are:
#   Port Information  Mode      Unknown VLAN  Status
# Example rows:
#   "  1                 Tagged    Learn         Up"
#   "  Trk1              Untagged  Block         Down"
# We capture the port name and the Mode value. Mode is one of Tagged /
# Untagged / GVRP / Forbid (anything else is treated as not-a-member by
# the caller).
_PROCURVE_VLAN_MEMBER_RE = re.compile(
    r"^\s*(?P<port>[\w\-/]+)\s+(?P<mode>\S+)\s+\S+\s+\S+\s*$"
)


def _parse_procurve_vlan_detail(text: str) -> list[tuple[str, str]]:
    """
    Parse `show vlans <vid>` membership table → ``[(port, mode), ...]``.

    Only rows whose Mode column equals ``Tagged`` or ``Untagged`` are
    returned; other modes (``GVRP``, ``Forbid``, etc.) are dropped — the
    caller treats them as non-membership. The per-VLAN detail header,
    blank lines, and the column-separator line are skipped because they
    do not match the four-column row regex used here.
    """
    out: list[tuple[str, str]] = []
    in_table = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # Detect the column header to anchor the table (e.g. "Port Information ...").
        if stripped.lower().startswith("port information"):
            in_table = True
            continue
        if not in_table:
            continue
        # Skip the separator line "----- ----" etc.
        if set(stripped) <= set("- "):
            continue
        m = _PROCURVE_VLAN_MEMBER_RE.match(line)
        if not m:
            continue
        mode = m.group("mode")
        if mode not in ("Tagged", "Untagged"):
            continue
        out.append((m.group("port"), mode))
    return out


def _procurve_aggregate_to_switchport(per_port: dict) -> SwitchportInfo:
    """
    Map a single port's aggregated ``{untagged, tagged}`` to a SwitchportInfo.

    Membership shape implies mode (ProCurve has no separate access/trunk
    keyword in this command set):

    * ``untagged`` set + no tagged → access on the untagged VID.
    * ``untagged`` set + at least one tagged → trunk with that as native.
    * tagged-only → trunk with no native VLAN.
    * neither → routed/excluded.
    """
    untagged = per_port.get("untagged")
    tagged = list(per_port.get("tagged") or [])

    if untagged is None and not tagged:
        return SwitchportInfo(
            enabled=False,
            admin_mode=None,
            oper_mode=None,
            access_vlan=None,
            native_vlan=None,
            allowed_vlans=None,
        )
    if untagged is not None and not tagged:
        return SwitchportInfo(
            enabled=True,
            admin_mode="access",
            oper_mode="access",
            access_vlan=untagged,
            native_vlan=None,
            allowed_vlans=None,
        )
    # trunk: either with or without a native VLAN
    return SwitchportInfo(
        enabled=True,
        admin_mode="trunk",
        oper_mode="trunk",
        access_vlan=None,
        native_vlan=untagged,
        allowed_vlans=tagged if tagged else None,
    )


# --- show interfaces <port-list> MAC parser -------------------------------- #
# ``show interfaces <port-or-list>`` emits one detail block per port::
#
#   Status and Counters - Port Counters for port 1
#
#    Name (intended)        : Uplink
#    MAC Address            : 001234-567890
#    Link Status            : Up
#    ...
#
# We pair the ``port <name>`` header with the first ``MAC Address`` line in
# the same block. The MAC capture is permissive — napalm.mac() handles the
# ProCurve ``xxxxxx-xxxxxx`` form alongside the standard colon-separated
# variants. Trunk ports (``Trk1``) and other logical interfaces lack a MAC
# row and are silently skipped.
_PROCURVE_PORT_HEADER_RE = re.compile(
    r"^\s*Status\s+and\s+Counters\s*-\s*Port\s+Counters\s+for\s+port\s+(\S+)",
    re.M | re.IGNORECASE,
)
_PROCURVE_MAC_RE = re.compile(
    r"^\s*MAC\s+Address\s*:\s*([0-9a-fA-F:.\-]{12,17})\s*$",
    re.M | re.IGNORECASE,
)


def _parse_procurve_intf_mac_addresses(text: str) -> dict[str, str]:
    """
    Parse ``show interfaces <port-list>`` multi-block output → ``{port: mac}``.

    Iterates over port-header positions and, for each one, looks for the
    next ``MAC Address`` line before the next header. Logical interfaces
    (trunks, VLANs) lack the MAC row and are silently skipped — the caller
    treats a missing key as ``"" ``.
    """
    result: dict[str, str] = {}
    if not text:
        return result
    headers = list(_PROCURVE_PORT_HEADER_RE.finditer(text))
    for i, hdr in enumerate(headers):
        port = hdr.group(1).strip()
        block_end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
        mac_m = _PROCURVE_MAC_RE.search(text[hdr.end():block_end])
        if not mac_m:
            continue
        raw = mac_m.group(1)
        try:
            result[port] = normalize_mac(raw)
        except Exception:
            # napalm normalize_mac rejected the value — log and skip rather
            # than emit a malformed MAC string that downstream NetBox matching
            # would silently treat as a distinct interface.
            logger.warning(
                "hp_procurve: normalize_mac rejected %r for port %s — emitting empty MAC",
                raw, port,
            )
    return result


# Conservative chunk size for the ``show interfaces <port-list>`` batched
# call. A 24-port comma-separated list is well under ProCurve / AOS-S CLI
# input limits (typically ~255 chars) even with longest port-name forms
# (``A1,A2,...,Trk24``). Larger chassis / stacks fall into multiple chunks
# of this size, costing one extra round-trip per chunk rather than the
# per-port iteration the platform-MAC docs warn against.
_PROCURVE_PORTLIST_CHUNK_SIZE = 24


def _chunked(seq: list, size: int):
    """Yield ``seq`` in fixed-size chunks. Last chunk may be smaller."""
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


# A running config opens by naming the product: "; J9727A Configuration Editor;
# Created on release #WB.16.10.0010", on every generation from H.10 to 16.x. A
# stack's names none ("; hpStack_WC Configuration Editor").
_CONFIG_EDITOR_RE = re.compile(r"^;\s*(\S+)\s+Configuration Editor;", re.M)
# HPE product numbers: J9727A, JL322A, R0M67A.
_PRODUCT_NUMBER_RE = re.compile(r"(?=[A-Z0-9]*\d)[A-Z][A-Z0-9]{4}[A-Z]")


def _procurve_chassis_part_number(running_config: str) -> str | None:
    """
    Return the product number the running config's header names, e.g. ``J9727A``.

    None for a stack, whose header names no single product. Raises ValueError
    when there is no Configuration Editor header: the config was not read.
    """
    m = _CONFIG_EDITOR_RE.search(running_config)
    if m is None:
        raise ValueError("show running-config has no Configuration Editor header")
    token = m.group(1)
    return token if _PRODUCT_NUMBER_RE.fullmatch(token) else None


class ProcurveDriver(_napalm_base.NetworkDriver):
    """
    HP/Aruba ProCurve NAPALM driver (read-only subset for device-discovery).

    Netmiko device type: aruba_procurve (covers both hp_procurve and
    aruba_procurve hardware — they share the same SSH implementation).
    """

    def __init__(self, hostname, username, password, timeout=60, optional_args=None):
        """Initialize the driver."""
        self.hostname = hostname
        self.username = username
        self.password = password
        self.timeout = timeout
        self.device = None

        if optional_args is None:
            optional_args = {}

        self.netmiko_optional_args = netmiko_args(optional_args)
        self.netmiko_optional_args.setdefault("port", 22)

    def open(self):
        """Open an SSH connection to the device via Netmiko."""
        self.device = self._netmiko_open(
            "aruba_procurve", netmiko_optional_args=self.netmiko_optional_args
        )

    def close(self):
        """Close the connection."""
        self._netmiko_close()

    def is_alive(self):
        """Return connection liveness."""
        if self.device is None:
            return {"is_alive": False}
        try:
            self.device.write_channel(chr(0))
            return {"is_alive": self.device.remote_conn.transport.is_active()}
        except (EOFError, OSError, AttributeError):
            return {"is_alive": False}

    # ------------------------------------------------------------------
    # NAPALM getters
    # ------------------------------------------------------------------

    def _read_chassis_part_number(self) -> str | None:
        """Return the product number the running config's header names, e.g. ``J9727A``."""
        return _procurve_chassis_part_number(
            self.device.send_command("show running-config", read_timeout=HEAVY_COMMAND_READ_TIMEOUT)
        )

    def get_facts(self) -> dict:
        """Return general device facts."""
        hostname = os_version = serial_number = "Unknown"
        model = "Unknown"
        uptime = 0.0

        # --- system info via ntc-template ---
        raw_system = self.device.send_command("show system")
        # The hp_procurve show system template (ntc-templates >= 9.2) is strict
        # (single state ending in ``^. -> Error``): the banner line real devices
        # print before the "Status and Counters" header — e.g. the model name —
        # aborts the parse. Feed the template only the recognized section; the
        # banner is still harvested for the model below.
        system_lines = raw_system.splitlines()
        section_start = next(
            (i for i, ln in enumerate(system_lines) if "Status and Counters" in ln),
            0,
        )
        # That strictness also rejects a field that is present but *unset*: the
        # System Contact / System Location rules both require a non-empty value,
        # so a switch with no location configured — very common — aborts the
        # whole parse and takes get_facts() down with it. Neither field is
        # consumed here, so drop key-with-no-value lines before parsing.
        section = [
            ln for ln in system_lines[section_start:] if not _EMPTY_FIELD_RE.match(ln)
        ]
        parsed_system = _parse_show_system(section)
        if parsed_system:
            row = parsed_system[0]
            hostname = row.get("name") or "Unknown"
            os_version = row.get("software_version") or "Unknown"
            serial_number = row.get("serial") or "Unknown"

        # --- model: the product number the running config names (J4899B), which
        #     catalog device types carry; else the show system banner real devices
        #     print before the "Status and Counters" block ("HP ProCurve Switch
        #     2650"); else the "Name: <model>" line of the heavy "show tech" ---
        header = raw_system.split("Status and Counters")[0]
        m = re.search(
            r"((?:HP\s+)?(?:ProCurve|Aruba)\s+(?:Switch\s+)?\S+)", header, re.IGNORECASE
        )
        model = model_from_part_number(
            "hp_procurve", self.hostname, m.group(1).strip() if m else "", self._read_chassis_part_number
        )
        if not model:
            model = "Unknown"
            raw_tech = self.device.send_command(
                "show tech", read_timeout=HEAVY_COMMAND_READ_TIMEOUT
            )
            m2 = re.search(r"^Name:\s+(.+)$", raw_tech, re.MULTILINE)
            if m2:
                model = m2.group(1).strip()

        # --- uptime via show uptime (d:h:m:s) ---
        raw_uptime = self.device.send_command("show uptime")
        uptime = _parse_uptime(raw_uptime)

        # --- interface list from show interfaces brief ---
        raw_brief = self.device.send_command("show interfaces brief")
        parsed_brief = parse_output(
            platform=_NTC_PLATFORM, command="show interfaces brief", data=raw_brief
        )
        interface_list = [row["port"] for row in parsed_brief if row.get("port")]

        return {
            "hostname": hostname,
            "vendor": "HPE",
            "model": model,
            "os_version": os_version,
            "serial_number": serial_number,
            "uptime": uptime,
            "fqdn": "Unknown",
            "interface_list": interface_list,
        }

    def get_interfaces(self) -> dict:
        """
        Return interface details keyed by interface name.

        Per-port MAC is sourced from batched ``show interfaces
        <port-list>`` calls — ProCurve accepts a comma-separated port
        list. To stay under ProCurve / AOS-S CLI input limits on large
        chassis or stacks we chunk the list at
        ``_PROCURVE_PORTLIST_CHUNK_SIZE`` ports per call, costing
        ceil(N/chunk_size) round-trips instead of N per-port commands.
        Logical interfaces (trunks, VLANs, etc.) emit no MAC row and
        stay ``mac_address=""``.
        """
        raw = self.device.send_command("show interfaces brief")
        if not raw:
            return {}

        parsed = parse_output(
            platform=_NTC_PLATFORM, command="show interfaces brief", data=raw
        )
        interfaces = {}
        for row in parsed:
            port = row.get("port", "")
            if not port:
                continue
            interfaces[port] = {
                "is_up": row.get("status", "").lower() == "up",
                "is_enabled": row.get("enabled", "").lower() == "yes",
                "description": "",
                "last_flapped": -1.0,
                "mtu": -1,
                "speed": _parse_speed(row.get("mode", "")),
                "mac_address": "",
            }

        # Chunked port-list batching: comma-separated lists longer than ~255
        # chars can exceed ProCurve / AOS-S CLI input limits on large chassis
        # / stacks. Issuing ceil(N/24) commands keeps each call well under
        # the limit while still amortising the per-port iteration cost.
        for chunk in _chunked(list(interfaces.keys()), _PROCURVE_PORTLIST_CHUNK_SIZE):
            port_list = ",".join(chunk)
            mac_by_port = _parse_procurve_intf_mac_addresses(
                self.device.send_command(f"show interfaces {port_list}")
            )
            for port, mac in mac_by_port.items():
                if port in interfaces:
                    interfaces[port]["mac_address"] = mac

        return interfaces

    def get_interfaces_ip(self) -> dict:
        """Return IP addresses per interface."""
        raw = self.device.send_command("show ip")
        if not raw:
            return {}

        parsed = parse_output(platform=_NTC_PLATFORM, command="show ip", data=raw)
        interfaces_ip: dict = {}
        for row in parsed:
            vlan_name = row.get("vlan_name", "").strip()
            ip_address = row.get("ip_address", "").strip()
            subnet_mask = row.get("subnet_mask", "").strip()
            config = row.get("config", "").strip()

            if not vlan_name or not ip_address or config.lower() == "disabled":
                continue

            prefix_length = _mask_to_prefix(subnet_mask)
            if prefix_length < 0:
                continue
            interfaces_ip.setdefault(vlan_name, {}).setdefault("ipv4", {})[ip_address] = {
                "prefix_length": prefix_length
            }

        return interfaces_ip

    def get_config(
        self,
        retrieve: str = "all",
        full: bool = False,
        sanitized: bool = False,
        format: str = "text",
    ) -> models.ConfigDict:
        """Return device configuration."""
        config: models.ConfigDict = {"running": "", "candidate": "", "startup": ""}

        if retrieve.lower() in ("running", "all"):
            raw = self.device.send_command(
                "show running-config", read_timeout=HEAVY_COMMAND_READ_TIMEOUT
            )
            config["running"] = _strip_config_header(raw)

        if retrieve.lower() in ("startup", "all"):
            raw = self.device.send_command(
                "show config", read_timeout=HEAVY_COMMAND_READ_TIMEOUT
            )
            config["startup"] = _strip_config_header(raw)

        if sanitized:
            for key in ("running", "candidate", "startup"):
                if config[key]:
                    config[key] = _sanitize_config(config[key])

        return config

    def get_vlans(self) -> dict:
        """Return VLAN information keyed by VLAN ID string."""
        raw = self.device.send_command("show vlans")
        if not raw:
            return {}

        parsed = parse_output(platform=_NTC_PLATFORM, command="show vlans", data=raw)
        vlans: dict = {}
        for row in parsed:
            vlan_id = row.get("vlan_id", "")
            if not vlan_id:
                continue
            vlan_name = row.get("vlan_name", "").strip() or vlan_id
            vlans[vlan_id] = {"name": vlan_name, "interfaces": []}

        return vlans

    def get_interfaces_vlans(self) -> dict[str, dict]:
        """
        Return per-interface VLAN config aggregated from per-VLAN port lists.

        ProCurve has no ``show interfaces switchport`` equivalent. We
        enumerate VIDs via ``show vlans`` (ntc-template) and then issue
        ``show vlans <vid>`` for each, parsing the membership table with
        a driver-local regex. Per-port aggregation infers access vs trunk
        from the membership shape (one Untagged ⇒ access; mix of Untagged
        and Tagged ⇒ trunk with native; Tagged only ⇒ trunk no native).
        """
        try:
            raw = self.device.send_command("show vlans")
            parsed = parse_output(platform=_NTC_PLATFORM, command="show vlans", data=raw)
        except Exception:
            logger.debug("ProCurve show vlans failed", exc_info=True)
            return {}

        per_port: dict[str, dict] = {}  # name → {"untagged": int|None, "tagged": list[int]}
        for vlan_row in parsed or []:
            vid_str = vlan_row.get("vlan_id", "")
            vid = coerce_vid(vid_str)
            if vid is None:
                continue
            try:
                detail = self.device.send_command(f"show vlans {vid_str}")
            except Exception:
                logger.debug("ProCurve show vlans %s failed", vid_str, exc_info=True)
                continue
            if not detail:
                continue
            for port, kind in _parse_procurve_vlan_detail(detail):
                entry = per_port.setdefault(port, {"untagged": None, "tagged": []})
                if kind == "Untagged":
                    entry["untagged"] = vid
                elif kind == "Tagged" and vid not in entry["tagged"]:
                    entry["tagged"].append(vid)

        result: dict[str, dict] = {}
        for port, data in per_port.items():
            info = _procurve_aggregate_to_switchport(data)
            result[port] = classify_switchport(info)
        return result
