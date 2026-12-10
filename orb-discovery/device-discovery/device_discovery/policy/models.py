#!/usr/bin/env python
# Copyright 2024 NetBox Labs Inc
"""Device Discovery Policy Models."""

import ipaddress
import logging
import re
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from croniter import CroniterBadCronError, croniter
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from device_discovery.platform_naming import platform_parent_problem, platform_template_problem
from device_discovery.policy.portscan import (
    MAX_EXPANDED_HOSTS as _MAX_EXPANDED_HOSTS,
)
from device_discovery.policy.portscan import count_hostnames, expand_hostnames
from device_discovery.policy.tenants import written_differently
from device_discovery.policy.unknown_keys import WarnUnknownKeys
from device_discovery.stack_naming import (
    DEFAULT_STACK_MEMBER_TEMPLATE,
    stack_template_problem,
)

logger = logging.getLogger(__name__)


class Status(Enum):
    """Enumeration for status."""

    NEW = "new"
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"


class InterfacePattern(BaseModel):
    """Model for interface type pattern matching."""

    match: str = Field(
        description="Regular expression pattern to match interface names"
    )
    type: str = Field(description="Interface type to assign when pattern matches")

    @field_validator("match")
    @classmethod
    def validate_regex(cls, value: str) -> str:
        """
        Validate the regex pattern at configuration load time.

        Args:
        ----
            value: The regex pattern string.

        Raises:
        ------
            ValueError: If the regex pattern is invalid.

        Returns:
        -------
            str: The validated regex pattern.

        """
        try:
            re.compile(value)
        except re.error as e:
            raise ValueError(f"Invalid regex pattern: {e}")
        return value


class ObjectParameters(BaseModel):
    """Model for object parameters."""

    comments: str | None = Field(default=None, description="Comments, optional")
    description: str | None = Field(default=None, description="Description, optional")
    tags: list[str] | None = Field(default=None, description="Tags, optional")


class DeviceParameters(ObjectParameters):
    """Model for device specific parameters."""

    model: str | None = Field(
        default=None, description="Device model override, optional"
    )
    manufacturer: str | None = Field(
        default=None, description="Device manufacturer override, optional"
    )
    platform: str | None = Field(
        default=None, description="Device platform override, optional"
    )
    platform_parent: str | None = Field(
        default=None,
        description=(
            "Parent platform of the device platform (NetBox platform hierarchy), optional; "
            "trimmed, must include ASCII letters or digits, at most 100 characters"
        ),
    )
    platform_name_template: str | None = Field(
        default=None,
        description=(
            "Template for the discovered platform name, optional. Placeholder: "
            "{os_version}, required together with other text, e.g. "
            "'Fabric Engine {os_version}'. Unset keeps '<DRIVER> <os_version>'."
        ),
    )
    asset_tag: str | None = Field(default=None, description="Asset tag, optional")

    @field_validator("platform_parent")
    @classmethod
    def _validate_platform_parent(cls, v: str | None) -> str | None:
        """Trim the parent platform name and refuse an unusable one when the policy is loaded."""
        if v is None:
            return v
        parent = v.strip()
        problem = platform_parent_problem(parent)
        if problem is not None:
            raise ValueError(f"platform_parent {v!r}: {problem}")
        return parent

    @field_validator("platform_name_template")
    @classmethod
    def _validate_platform_name_template(cls, v: str | None) -> str | None:
        """Refuse an unusable template when the policy is loaded."""
        if v is not None:
            problem = platform_template_problem(v)
            if problem is not None:
                raise ValueError(f"platform_name_template {v!r}: {problem}")
        return v


class TenantParameters(ObjectParameters):
    """Model for Tenant parameters."""

    name: str
    group: str | None = Field(default=None, description="Tenant group, optional")


class VrfParameters(ObjectParameters):
    """
    Model for VRF parameters.

    ``tenant`` is the VRF's own tenant, never taken from the address or prefix
    tenant: Diode matches a VRF without an rd by its name and tenant, so a VRF
    owned by a tenant in NetBox is created again unless the policy names it.
    Unknown keys are rejected: a misspelt rd or tenant would otherwise match a
    different VRF, which then persists in NetBox.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    rd: str | None = Field(default=None, description="Route distinguisher, optional")
    tenant: str | TenantParameters | None = Field(
        default=None, description="VRF tenant, optional"
    )

    @field_validator("tenant", mode="before")
    @classmethod
    def _refuse_unknown_tenant_keys(cls, v: object) -> object:
        """Reject an unknown key in the tenant map too: a misspelt group would match another tenant."""
        if isinstance(v, dict):
            unknown = sorted(map(str, set(v) - set(TenantParameters.model_fields)))
            if unknown:
                raise ValueError(f"tenant has no {unknown[0]!r} key")
        return v


class VlanGroupParameters(BaseModel):
    """
    VLAN group discovered VLANs are attached to, and the NetBox object it is scoped to.

    At most one ``scope_*`` may be set. With none, the group is scoped to
    ``defaults.site``, as a bare group name is. Unknown keys are rejected: a
    misspelled scope would otherwise fall back to a site-scoped group that
    then persists in NetBox.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    scope_site: str | None = Field(default=None, description="Scope the group to this site")
    scope_site_group: str | None = Field(default=None, description="Scope the group to a site group")
    scope_region: str | None = Field(default=None, description="Scope the group to a region")
    scope_location: str | None = Field(
        default=None,
        description=(
            "Scope the group to a location; ``defaults.site`` is sent with it, and a "
            "netbox_id target with no site sends the group without a scope"
        ),
    )

    @model_validator(mode="after")
    def _single_scope(self) -> "VlanGroupParameters":
        scopes = [
            self.scope_site,
            self.scope_site_group,
            self.scope_region,
            self.scope_location,
        ]
        if sum(1 for scope in scopes if scope) > 1:
            raise ValueError(
                "only one scope may be set (scope_site, scope_site_group, scope_region, scope_location)"
            )
        return self


# NetBox's limit on a VLAN name.
_MAX_VLAN_NAME_LENGTH = 64


def _vlan_names_key(key: object) -> int:
    """Read a VLAN ID from an integer key or a decimal string key."""
    bad = ValueError(f'"{key}" is not a VLAN ID (1-4094)')
    if isinstance(key, bool):
        raise bad
    if isinstance(key, str):
        if not (key.isascii() and key.isdigit()):
            raise bad
        key = int(key)
    if not isinstance(key, int) or not 1 <= key <= 4094:
        raise bad
    return key


def _vlan_names_value(vid: int, name: object) -> str:
    """Return the trimmed name given to a VLAN ID, refusing one NetBox would not keep as written."""
    if name is None:
        raise ValueError(f"VLAN {vid} has no name")
    if not isinstance(name, str):
        raise ValueError(f"VLAN {vid}: the name must be text; quote it")
    name = name.strip()
    if not name:
        raise ValueError(f"VLAN {vid} has no name")
    if len(name) > _MAX_VLAN_NAME_LENGTH:
        raise ValueError(f"VLAN {vid}: the name is longer than {_MAX_VLAN_NAME_LENGTH} characters")
    if any(unicodedata.category(c) == "Cc" for c in name):
        raise ValueError(f"VLAN {vid}: the name contains a control character")
    return name


def vlan_names(value: object) -> dict[int, str] | None:
    """
    Validate ``vlan.names``, the name sent for a VLAN ID whatever the device reports.

    VLAN IDs are integers or decimal strings, the form the agent's re-encoded
    Fleet policies use. A map NetBox would refuse, or that YAML read
    differently than written, is refused: a name that is not text (``100:
    0100`` reads as 64), empty, too long or holding a control character, a
    VLAN ID written both as a number and as a string, or one name given to
    two VLANs. An empty map is the same as none.
    """
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("expected a mapping of VLAN ID to name")
    names: dict[int, str] = {}
    for key, name in value.items():
        vid = _vlan_names_key(key)
        if vid in names:
            raise ValueError(f"VLAN {vid} is named twice")
        names[vid] = _vlan_names_value(vid, name)
    named: dict[str, int] = {}
    for vid in sorted(names):
        if names[vid] in named:
            raise ValueError(
                f'VLAN {named[names[vid]]} and VLAN {vid} are both named "{names[vid]}"'
            )
        named[names[vid]] = vid
    return names or None


class VlanParameters(ObjectParameters):
    """Model for VLAN parameters."""

    group: str | VlanGroupParameters | None = Field(
        default=None,
        description="VLAN group: a bare name, or a map with name and one optional scope_*",
    )
    tenant: str | TenantParameters | None = Field(
        default=None, description="VLAN tenant, optional"
    )
    role: str | None = Field(default=None, description="VLAN role, optional")
    names: dict[int, str] | None = Field(
        default=None,
        description="Name sent for a VLAN ID whatever the device reports, e.g. {1: 'default'}",
    )

    @field_validator("names", mode="before")
    @classmethod
    def _validate_names(cls, v: object) -> dict[int, str] | None:
        return vlan_names(v)


class IpamParameters(ObjectParameters):
    """Model for IPAM parameters."""

    role: str | None = Field(default=None, description="IPAM role, optional")
    tenant: str | TenantParameters | None = Field(
        default=None, description="IPAM tenant, optional"
    )
    vrf: str | VrfParameters | None = Field(default=None, description="IPAM VRF, optional")
    vrf_ipv4: str | VrfParameters | None = Field(
        default=None,
        description=(
            "IPv4-specific VRF override. When set, IPv4 IP addresses / "
            "prefixes use this VRF; falls back to ``vrf`` when unset."
        ),
    )
    vrf_ipv6: str | VrfParameters | None = Field(
        default=None,
        description=(
            "IPv6-specific VRF override. When set, IPv6 IP addresses / "
            "prefixes use this VRF; falls back to ``vrf`` when unset."
        ),
    )


class PrefixParameters(IpamParameters):
    """Model for prefix-specific parameters."""

    scope_site: str | None = Field(default=None, description="Prefix scope site, optional")
    scope_location: str | None = Field(default=None, description="Prefix scope location, optional")


#: Stand-in used when the operator configured no site or role. NetBox requires
#: both on a Device, so a create has to carry something; everywhere else this
#: string means "no value was configured" and is suppressed rather than sent.
#: See translate_device and the prefix-scope cascade in interface.py.
UNDEFINED_PLACEHOLDER = "undefined"


#: Re-exported so a policy's budget and a single target's backstop are the same
#: number, and so callers have one place to import it from.
MAX_EXPANDED_HOSTS = _MAX_EXPANDED_HOSTS


#: NetBox's rack faces.
RACK_FACES = ("front", "rear")


class Defaults(BaseModel):
    """Model for default configuration."""

    site: str | None = Field(
        default=UNDEFINED_PLACEHOLDER, description="Site name, optional"
    )
    role: str | None = Field(
        default=UNDEFINED_PLACEHOLDER, description="Device Role name, optional"
    )
    if_type: str | None = Field(default="other", description="Interface type, optional")
    interface_patterns: list[InterfacePattern] | None = Field(
        default=None,
        description="Interface type patterns for name-based matching, optional",
    )
    interface_exclude_patterns: list[str] | None = Field(
        default=None,
        description="Interface name patterns (regex) to exclude from ingestion, optional",
    )
    location: str | None = Field(default=None, description="Location name, optional")
    rack: str | None = Field(default=None, description="Rack name, optional")
    position: float | None = Field(
        default=None,
        description="Rack U position, set per target in override_defaults, with face",
    )
    face: str | None = Field(
        default=None, description="Rack face (front or rear), set per target with position"
    )
    stack_member_name_template: str = Field(
        default=DEFAULT_STACK_MEMBER_TEMPLATE,
        description=(
            "Template for stack (virtual-chassis) member device names. "
            "Placeholders: {name} (stack name), {id} (member id). "
            "Default '{name}-{id}' reproduces the legacy naming."
        ),
    )

    @field_validator("interface_patterns", "interface_exclude_patterns", mode="before")
    @classmethod
    def coerce_empty_list_to_none(cls, v: object) -> object:
        """Treat an empty list as None so override_defaults does not clear the global list."""
        if isinstance(v, list) and len(v) == 0:
            return None
        return v

    @field_validator("rack", mode="before")
    @classmethod
    def _strip_rack(cls, v: object) -> object:
        """
        Trim the rack name; a blank one means no rack.

        A number is refused rather than read as text: YAML reads an unquoted 01
        as 1 and 010 as 8, so the name that was meant is already lost.
        """
        if v is None:
            return None
        if not isinstance(v, str):
            raise ValueError('rack must be text; quote a numeric rack name, e.g. rack: "01"')
        return v.strip()

    @field_validator("face", mode="before")
    @classmethod
    def _normalize_face(cls, v: object) -> object:
        """Accept front or rear in any case; NetBox stores them lowercase."""
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        if isinstance(v, str) and v.strip().lower() in RACK_FACES:
            return v.strip().lower()
        raise ValueError("face must be front or rear")

    @field_validator("position", mode="before")
    @classmethod
    def _refuse_bool_position(cls, v: object) -> object:
        """YAML's yes/true would otherwise read as U1."""
        if isinstance(v, bool):
            raise ValueError("position must be a number")
        return v

    @field_validator("position")
    @classmethod
    def _check_position(cls, v: float | None) -> float | None:
        """NetBox positions start at U1 and move in half-U steps."""
        if v is not None and (v < 1 or (v * 2) % 1 != 0):
            raise ValueError("position must be at least 1, in steps of 0.5")
        return v

    @field_validator("stack_member_name_template", mode="before")
    @classmethod
    def _normalize_stack_member_name_template(cls, v: object) -> str:
        """Fall back to the default template (with a WARN) rather than reject a bad one."""
        if v is None:
            return DEFAULT_STACK_MEMBER_TEMPLATE
        if not isinstance(v, str):
            logger.warning(
                "stack_member_name_template must be a string, got %s; using default %r",
                type(v).__name__,
                DEFAULT_STACK_MEMBER_TEMPLATE,
            )
            return DEFAULT_STACK_MEMBER_TEMPLATE
        problem = stack_template_problem(v)
        if problem is not None:
            logger.warning(
                "ignoring stack_member_name_template %r (%s); using default %r",
                v,
                problem,
                DEFAULT_STACK_MEMBER_TEMPLATE,
            )
            return DEFAULT_STACK_MEMBER_TEMPLATE
        return v
    tenant: str | TenantParameters | None = Field(
        default=None, description="Tenant, optional"
    )
    tags: list[str] | None = Field(default=None, description="Tags, optional")
    device: DeviceParameters | None = Field(
        default=None, description="Device parameters, optional"
    )
    interface: ObjectParameters | None = Field(
        default=None, description="Interface parameters, optional"
    )
    ipaddress: IpamParameters | None = Field(
        default=None, description="IP Address parameters, optional"
    )
    prefix: PrefixParameters | None = Field(
        default=None, description="Prefix parameters, optional"
    )
    vlan: VlanParameters | None = Field(
        default=None, description="VLAN parameters, optional"
    )

    @field_validator("prefix", mode="before")
    @classmethod
    def coerce_ipam_to_prefix_parameters(cls, v: object) -> object:
        """
        Coerce a bare IpamParameters to PrefixParameters for back-compat.

        Legacy in-process callers used to build ``Defaults(prefix=
        IpamParameters(role="x"))`` before PrefixParameters existed.
        Without this coercion Pydantic raises ValidationError because
        IpamParameters isn't a PrefixParameters subclass. Round-trip
        through model_dump → dict so the matching fields land on the
        new model.
        """
        if isinstance(v, IpamParameters) and not isinstance(v, PrefixParameters):
            return v.model_dump()
        return v


_VRF_KNOBS = ("vrf", "vrf_ipv4", "vrf_ipv6")


def _tenant_copies(defaults: Defaults) -> list[tuple[str, Any, bool]]:
    """Return (path, tenant, is a VRF's) for every tenant default a run sends."""
    copies = [("defaults.tenant", defaults.tenant, False)]
    for block in ("ipaddress", "prefix", "vlan"):
        params = getattr(defaults, block)
        if params is None:
            continue
        copies.append((f"defaults.{block}.tenant", params.tenant, False))
        # vrf is only a fallback: with both per-family knobs set it is never sent.
        shadowed = block != "vlan" and params.vrf_ipv4 is not None and params.vrf_ipv6 is not None
        for knob in _VRF_KNOBS if block != "vlan" else ():
            vrf = getattr(params, knob)
            if isinstance(vrf, VrfParameters) and not (knob == "vrf" and shadowed):
                copies.append((f"defaults.{block}.{knob}.tenant", vrf.tenant, True))
    return [copy for copy in copies if copy[1] is not None]


def check_vrf_tenants(defaults: Defaults) -> None:
    """
    Refuse a VRF tenant written differently from another tenant default.

    One run sends every tenant default in full, a device carrying its own and,
    through its primary address, its VRF's. Diode merges the copies that
    resolve to one tenant within an entity and refuses the entity when they
    disagree, and across entities rewrites the tenant on every run. Pairs
    without a VRF tenant are left as they were before VRF tenants existed. A
    VRF tenant without a name is refused too: Diode can neither match nor
    create it, so every address in the VRF would fail.
    """
    copies = _tenant_copies(defaults)
    for at, tenant, is_vrf in copies:
        name = tenant if isinstance(tenant, str) else tenant.name
        if is_vrf and not name.strip():
            raise ValueError(f"{at} has no name; a tenant is matched by its name")
    for i, (first_at, first, first_vrf) in enumerate(copies):
        for second_at, second, second_vrf in copies[i + 1 :]:
            if not (first_vrf or second_vrf):
                continue
            found = written_differently(first, second)
            if found == "group":
                raise ValueError(
                    f"{first_at} and {second_at} name the same NetBox tenant group in two ways; "
                    "write it the same way in both places"
                )
            if found == "tenant":
                raise ValueError(
                    f"{first_at} and {second_at} name the same NetBox tenant but write it differently; "
                    "give it the same name, group, description, comments and tags, in the same order, "
                    "in both places, for example with a YAML anchor"
                )


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge ``override`` into ``base``; override wins on non-dict conflicts."""
    merged = dict(base)
    for key, value in override.items():
        if (
            key in merged
            and isinstance(merged[key], dict)
            and isinstance(value, dict)
        ):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _named(value: object) -> str:
    """Return the trimmed name a VRF or tenant default carries, in either form."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        return (value.get("name") or "").strip()
    return ""


def _field(value: object, key: str) -> str:
    """Return a trimmed text field of a default in map form, or an empty one."""
    return (value.get(key) or "").strip() if isinstance(value, dict) else ""


def _differ(a: str, b: str) -> bool:
    """Report whether two trimmed values are both set and differ."""
    return bool(a) and bool(b) and a != b


def _other_tenant(base: object, override: object) -> bool:
    """
    Report whether override names another tenant.

    Another name where both give one, or a group other than the base's,
    including one the base lacks: NetBox can hold an ungrouped tenant and a
    grouped one of the same name.
    """
    override_group = _field(override, "group")
    return _differ(_named(base), _named(override)) or (bool(override_group) and override_group != _field(base, "group"))


def _other_vrf(base: object, override: object) -> bool:
    """
    Report whether override names another VRF.

    Diode finds a VRF with an rd by the rd alone, and one without by its name
    and tenant, matching by name only when the payload has no rd. So another
    name, an rd other than the base's (including one it lacks), or another
    tenant is another VRF, and with no rd on either side so is a tenant the
    base lacks. A tenant added to a VRF with an rd refines it: the rd still
    identifies it.
    """
    base_tenant = base.get("tenant") if isinstance(base, dict) else None
    override_tenant = override.get("tenant") if isinstance(override, dict) else None
    base_rd, override_rd = _field(base, "rd"), _field(override, "rd")
    if _differ(_named(base), _named(override)) or (override_rd and override_rd != base_rd):
        return True
    if _named(base_tenant) and override_tenant is not None:
        return _other_tenant(base_tenant, override_tenant)
    return not base_rd and not override_rd and bool(_named(override_tenant)) and not _named(base_tenant)


def _merge_named(base: object, override: object, merged: object, other) -> object:
    """
    Resolve one named default, a VRF or a tenant, after the deep merge.

    An override that ``other`` says names something else replaces the base
    whole, so it takes no rd, tenant, group or other field from it, keeping
    only the base's name when it gives none. One naming the same thing refines
    it, a bare name equal to the base's, or a blank one, leaves it as is, and
    a bare name completes a base map that has none.
    """
    if other(base, override):
        if isinstance(override, dict) and not _named(override) and _named(base):
            return {**override, "name": _named(base)}
        return override
    if isinstance(override, str):
        name = _named(override)
        if not name or name == _named(base):
            return base if base is not None else merged
        if isinstance(base, dict):
            return {**base, "name": override}
        return merged
    if isinstance(merged, dict) and not _named(override) and _named(base):
        return {**merged, "name": _named(base)}
    return merged


def _merge_tenant(base: object, override: object) -> object:
    """Resolve an override tenant against the policy's, refining or replacing it."""
    merged = _deep_merge(base, override) if isinstance(base, dict) and isinstance(override, dict) else override
    return _merge_named(base, override, merged, _other_tenant)


def merge_override_defaults(base: Defaults, override: Defaults) -> Defaults:
    """
    Overlay a target's ``override_defaults`` onto the policy defaults.

    Fields merge recursively, except where an override names something else:
    ``vlan.group`` is replaced as a whole so a scope set on the policy cannot
    leak into a group the override named without one, ``vlan.names`` is
    replaced as a whole as other backends do, and a tenant or VRF the
    override names differently is replaced as a whole so it takes no group, rd
    or tenant from the policy's: another name or group is another tenant, and
    another name, rd or tenant another VRF. Naming the same one refines it.
    """
    base_dump = base.model_dump()
    override_dump = override.model_dump(exclude_unset=True, exclude_none=True)
    merged = _deep_merge(base_dump, override_dump)
    override_group = override_dump.get("vlan", {}).get("group")
    if override_group is not None:
        merged["vlan"]["group"] = override_group
    override_names = override_dump.get("vlan", {}).get("names")
    if override_names is not None:
        merged["vlan"]["names"] = override_names
    if "tenant" in override_dump:
        merged["tenant"] = _merge_tenant(base_dump["tenant"], override_dump["tenant"])
    for block in ("ipaddress", "prefix", "vlan"):
        override_block = override_dump.get(block) or {}
        base_block = base_dump.get(block) or {}
        if "tenant" in override_block:
            merged[block]["tenant"] = _merge_tenant(base_block.get("tenant"), override_block["tenant"])
        for knob in _VRF_KNOBS if block != "vlan" else ():
            if knob not in override_block:
                continue
            base_vrf, override_vrf = base_block.get(knob), override_block[knob]
            vrf = _merge_named(base_vrf, override_vrf, merged[block][knob], _other_vrf)
            if isinstance(vrf, dict) and isinstance(override_vrf, dict) and "tenant" in override_vrf:
                base_tenant = base_vrf.get("tenant") if isinstance(base_vrf, dict) else None
                vrf = {**vrf, "tenant": _merge_tenant(base_tenant, override_vrf["tenant"])}
            merged[block][knob] = vrf
    return Defaults.model_validate(merged)


class Options(WarnUnknownKeys):
    """Model for discovery options."""

    platform_omit_version: bool | None = Field(
        default=False, description="Omit platform version, optional"
    )
    port_scan_ports: list[int] | None = Field(
        default=[22, 23, 80, 443, 830, 57400],
        description="TCP ports to probe before discovery (e.g. [22,23,80,443])",
    )
    port_scan_timeout: float | None = Field(
        default=0.5,
        description="TCP port probe timeout in seconds",
    )
    capture_running_config: bool | None = Field(
        default=False, description="Capture running configuration, optional"
    )
    capture_startup_config: bool | None = Field(
        default=False, description="Capture startup/saved configuration, optional"
    )
    sanitize_config: bool | None = Field(
        default=True, description="Redact sensitive values from captured configuration, optional"
    )
    discovery_drivers: list[str] | None = Field(
        default=None,
        description="Restrict auto-discovery to this driver list. If not set, all supported drivers are tried.",
    )
    create_unknown_vlans: bool = Field(
        default=True,
        description=(
            "Auto-emit VLAN entities for VIDs referenced on interfaces "
            "but absent from the device's VLAN database. Stubs inherit "
            "attributes from defaults.vlan for stable matching. Set "
            "False to drop unknown VIDs from associations."
        ),
    )
    discover_modules: Literal["off", "linecards", "full"] = Field(
        default="off",
        description=(
            "Enable module / module-bay emission for modular chassis. "
            "'off' (default) skips module discovery entirely — drivers "
            "are not asked for module data. 'linecards' emits chassis-level "
            "bays and their non-transceiver modules (linecards, supervisors, "
            "and any psu/fan a driver classifies explicitly); transceiver "
            "sub-bays are dropped. 'full' adds the per-port transceiver "
            "sub-bays."
        ),
    )
    propagate_defaults_to_prefix_scope: bool = Field(
        default=False,
        description=(
            "When True AND no explicit defaults.prefix.scope_* is set, "
            "defaults.site cascades to Prefix.scope_site (unless it's "
            "the literal placeholder 'undefined') and defaults.location "
            "cascades to Prefix.scope_location. Any explicit "
            "defaults.prefix.scope_* skips the cascade wholesale. "
            "Default False preserves the no-cascade behavior."
        ),
    )
    emit_prefix_vlan: Literal["off", "svi-name"] = Field(
        default="off",
        description=(
            "Associate a derived prefix with the VLAN of the SVI-style "
            "interface its address lives on. 'off' or 'svi-name'. Off by "
            "default because the association cannot be retracted once sent. "
            "The value is trimmed and lowercased; an unrecognized value "
            "resolves to 'off' rather than erroring."
        ),
    )

    @field_validator("emit_prefix_vlan", mode="before")
    @classmethod
    def _normalize_emit_prefix_vlan(cls, v: object) -> str:
        """
        Normalize the mode string the way the snmp-discovery twin does.

        Trim, lowercase, then fall back to 'off' for anything unrecognized so
        a typo disables the feature instead of writing a guess into NetBox.

        YAML 1.1 reads a bare ``off`` as the boolean False and ``on``/``yes``
        as True, so both arrive here as booleans. Neither may raise, and nor
        may any other scalar: the Go twin decodes into a string field, and
        gopkg.in/yaml.v3 coerces an int or float scalar into it, so
        ``emit_prefix_vlan: 1`` resolves to 'off' there. Erroring on it here
        would make one policy text valid for one backend and fatal for the
        other.

        A sequence or mapping is different: yaml.v3 refuses to decode either
        into a string, so the policy is rejected on both sides and this raises
        to match.
        """
        if v is None:
            return "off"
        if isinstance(v, bool):
            if v:
                logger.warning(
                    "emit_prefix_vlan was read as a boolean — YAML treats a "
                    "bare on/yes/true that way. It names no mode, so the "
                    "feature stays off; quote 'svi-name' to enable it."
                )
            return "off"
        if isinstance(v, (list, tuple, set, dict)):
            # yaml.v3 refuses to decode a sequence or mapping into the Go
            # twin's string field, so the policy fails there too.
            raise ValueError(
                f"emit_prefix_vlan must be 'off' or 'svi-name', "
                f"got {type(v).__name__}"
            )
        if isinstance(v, str):
            text = v
        elif isinstance(v, bytes):
            # A !!binary scalar. yaml.v3 hands the decoded bytes to the string
            # field, so the Go twin reads its text; do the same rather than
            # diverge on it.
            try:
                text = v.decode("utf-8")
            except UnicodeDecodeError:
                logger.warning("emit_prefix_vlan is not decodable text; using 'off'")
                return "off"
        else:
            # Every remaining scalar: int, float, and the date / datetime a
            # YAML timestamp produces. The Go decoder coerces each into its
            # string field, so read the same text instead of rejecting a
            # policy the other backend accepts.
            text = str(v)
        normalized = text.strip().lower()
        if normalized == "svi-name":
            return "svi-name"
        if normalized not in ("off", ""):
            logger.warning(
                "unrecognized emit_prefix_vlan %r; using 'off'", v
            )
        return "off"
    discover_vrfs: bool = Field(
        default=False,
        description=(
            "Discover VRFs from the device via the driver's "
            "get_network_instances() and attach them to the IP addresses "
            "and prefixes of interfaces inside each VRF. A discovered VRF "
            "takes precedence over defaults vrf / vrf_ipv4 / vrf_ipv6 for "
            "those interfaces; interfaces in the default routing table "
            "keep the configured defaults. Default False."
        ),
    )
    discover_l2vpns: bool = Field(
        default=False,
        description=(
            "Discover L2VPNs from the device via the driver's get_l2vpns() "
            "and terminate each on the VLANs the device maps to it. "
            "Default False."
        ),
    )
    emit_lag_membership: bool = Field(
        default=True,
        description=(
            "Set Interface.lag on each link-aggregation member port to its "
            "aggregate interface, from the driver's get_interfaces_lag(). "
            "Set False to leave lag unset and skip the driver call. "
            "Default True."
        ),
    )
    emit_device_name: bool = Field(
        default=True,
        description=(
            "Emit Device.name from the discovered device name — the "
            "hostname fact, or the fqdn fact under device_name_source: "
            "fqdn. "
            "Defaults to True. Set False to suppress the name on the matched "
            "device so continual discovery stops proposing a hostname rename "
            "when the discovered hostname differs from the NetBox name. Only "
            "takes effect when the device is matchable another way (a scope "
            "netbox_id, or defaults.device.asset_tag); otherwise the name is "
            "kept and a warning is logged. On a virtual-chassis stack only the "
            "master's name is suppressed; member names come from "
            "stack_member_name_template."
        ),
    )
    device_name_source: Literal["hostname", "fqdn"] = Field(
        default="hostname",
        description=(
            "Fact used for Device.name. 'hostname' (default) keeps the "
            "driver-reported hostname. 'fqdn' uses the fqdn fact instead, "
            "but only when it positively looks like a domain-qualified "
            "form of the hostname: no whitespace and, case-insensitively, "
            "the hostname followed by a dot and at least one more "
            "character. Anything else — placeholders such as 'None', "
            "'Unknown', 'N/A' or ios's '<hostname>.not set', an fqdn "
            "equal to the hostname, or a hostname that already contains "
            "a dot (several drivers blindly append the domain again) — "
            "falls back to the hostname. Does not apply to "
            "virtual-chassis stacks: every member's name, the master's "
            "included, comes from stack_member_name_template. Diode "
            "matches devices by name, so switching an existing "
            "deployment to 'fqdn' creates new records unless the NetBox "
            "devices are renamed first. An unrecognized value logs a "
            "warning and resolves to 'hostname'."
        ),
    )

    @field_validator("device_name_source", mode="before")
    @classmethod
    def _normalize_device_name_source(cls, v: object) -> str:
        """
        Normalize the source string the way _normalize_emit_prefix_vlan does.

        Trim and lowercase, then fall back to 'hostname' for anything
        unrecognized so a typo keeps today's naming instead of failing the
        whole policy. A boolean arrives from a bare YAML on/off/yes/no and
        names no source; other scalars are coerced by the Go twin's string
        decoding — none may raise. A sequence or mapping is rejected by
        both sides, so raising here matches.
        """
        if v is None:
            return "hostname"
        if isinstance(v, bool):
            logger.warning(
                "device_name_source was read as a boolean — YAML treats a "
                "bare on/off/yes/no that way. It names no source, so the "
                "default 'hostname' is used; quote 'fqdn' to enable it."
            )
            return "hostname"
        if isinstance(v, (list, tuple, set, dict)):
            raise ValueError(
                f"device_name_source must be 'hostname' or 'fqdn', "
                f"got {type(v).__name__}"
            )
        text = v.decode() if isinstance(v, bytes) else str(v)
        text = text.strip().lower()
        if text in ("hostname", "fqdn"):
            return text
        logger.warning("Unrecognized device_name_source %r — using 'hostname'.", v)
        return "hostname"
    emit_host_prefixes: bool = Field(
        default=False,
        description=(
            "Derive a Prefix from IPv4 /32 and IPv6 /128 addresses. A host "
            "prefix only restates the address, which is already emitted as "
            "an IPAddress entity, so this defaults to False and no prefix "
            "is derived for them. Set True to restore the prefix, e.g. when "
            "loopback /32s are tracked as prefixes in NetBox. IPv6 "
            "link-local prefixes are never derived and are not affected by "
            "this option."
        ),
    )
    emit_prefixes: bool = Field(
        default=True,
        description=(
            "Derive a Prefix from the discovered IP addresses. Set False to "
            "send no Prefix entities, e.g. when prefixes are planned in NetBox."
        ),
    )
    emit_ip_addresses: bool = Field(
        default=True,
        description=(
            "Send the discovered IP addresses as IPAddress entities. Set False "
            "to send none, e.g. when addressing is planned in NetBox. The "
            "run then sets no primary IP and leaves one already in NetBox as "
            "it is; Diode matches the device by its other identifiers, such "
            "as name and site. Prefixes are still derived unless "
            "emit_prefixes is False."
        ),
    )
    emit_ipv6_link_local_addresses: bool = Field(
        default=False,
        description=(
            "Send IPv6 link-local addresses (fe80::/10) as IPAddress entities. "
            "A link-local address is only unique on its own link, while Diode "
            "matches an IP address by address and VRF, so this defaults to "
            "False and they are not sent. Set True to send them. No prefix is "
            "derived from them either way, and emit_ip_addresses False still "
            "sends no address at all."
        ),
    )


class Config(WarnUnknownKeys):
    """Model for discovery configuration."""

    schedule: str | None = Field(default=None, description="cron interval, optional")
    defaults: Defaults | None = Field(
        default=None, description="Default configuration, optional"
    )
    options: Options | None = Field(
        default=None, description="Discovery options, optional"
    )

    @field_validator("schedule")
    @classmethod
    def validate_cron(cls, value):
        """
        Validate the cron schedule format.

        Args:
        ----
            value: The cron schedule value.

        Raises:
        ------
            ValueError: If the cron schedule format is invalid.

        """
        try:
            croniter(value)
        except CroniterBadCronError:
            raise ValueError("Invalid cron schedule format.")
        return value


class Napalm(BaseModel):
    """Model for NAPALM configuration."""

    driver: str | None = Field(default=None, description="Driver name, optional")
    hostname: str
    username: str
    password: str
    timeout: int = 60
    optional_args: dict[str, Any] | None = Field(
        default=None, description="Optional arguments"
    )
    netbox_id: int | None = Field(
        default=None,
        description="NetBox device primary key for PK-based matching. Ignored when hostname is a range or subnet.",
    )
    override_defaults: Defaults | None = Field(
        default=None,
        description="Override default configuration for this host, optional",
    )


def _effective(override: Defaults, defaults: Defaults | None, field: str):
    """A target's value for field, as merge_override_defaults resolves it."""
    if field in override.model_fields_set and getattr(override, field) is not None:
        return getattr(override, field)
    return getattr(defaults, field) if defaults is not None else None


def _check_target_placement(entry: Napalm, rack: str | None, site: str | None) -> str:
    """Refuse a target's position and face unless set together, in a rack, for one host."""
    override = entry.override_defaults
    if override.position is None or override.face is None:
        raise ValueError(f"{entry.hostname}: position and face go together; set both")
    if not rack:
        raise ValueError(
            f"{entry.hostname}: position and face need a rack, "
            "in override_defaults or the policy defaults"
        )
    if count_hostnames(entry.hostname) > 1:
        raise ValueError(
            f"{entry.hostname}: position and face need a single host; "
            "a range or subnet would place every device at the same U"
        )
    # A netbox_id target sends no placeholder site, so the device keeps its
    # own; the rack would then go without one and could not be looked up.
    if _keeps_netbox_id(entry) and (site or "").strip() in ("", UNDEFINED_PLACEHOLDER):
        raise ValueError(
            f"{entry.hostname}: position and face need a site when netbox_id is set; "
            "the rack is looked up in it"
        )
    return rack


def _keeps_netbox_id(entry: Napalm) -> bool:
    """Whether the runner applies entry's netbox_id: it drops it on any range or subnet syntax, a /32 included."""
    return entry.netbox_id is not None and not expand_hostnames(entry.hostname)[1]


def _site_and_location(override: Defaults, defaults: Defaults | None) -> tuple:
    """The site and location a target's rack is sent in, as sent; no site is the undefined one."""
    site = _effective(override, defaults, "site") or UNDEFINED_PLACEHOLDER
    return site, _effective(override, defaults, "location") or None


def _asset_tag(override: Defaults, defaults: Defaults | None) -> str | None:
    """The asset tag a target's device is sent with, as translate_device emits it."""
    for source in (override, defaults):
        tag = source.device.asset_tag if source is not None and source.device is not None else None
        if tag is not None:
            return tag if tag.strip() else None
    return None


def scope_endpoint(entry: Napalm) -> str | None:
    """The one device a target reaches, as its normalised address or name and any port; None for a range."""
    if count_hostnames(entry.hostname) != 1:
        return None
    return host_endpoint(expand_hostnames(entry.hostname)[0][0], entry.optional_args)


def host_endpoint(host: str, optional_args: dict[str, Any] | None) -> str:
    """One host as a target with these optional_args reaches it: normalised address or name, and any port."""
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        host = host.lower()
    port = (optional_args or {}).get("port")
    return host if port is None else f"{host} port {port}"


def _device_ids(entry: Napalm, override: Defaults, defaults: Defaults | None) -> list[tuple]:
    """
    What a target's device is known by, strongest first as Diode matches.

    A kept netbox_id, then an asset tag, then the host it reaches, which
    stands for the name and site that host reports.
    """
    ids = []
    if _keeps_netbox_id(entry):
        ids.append(("netbox_id", entry.netbox_id))
    tag = _asset_tag(override, defaults)
    if tag is not None:
        ids.append(("asset_tag", tag))
    endpoint = scope_endpoint(entry)
    if endpoint is not None:
        ids.append(("host", endpoint))
    return ids


@dataclass
class _Sharers:
    """The racked entries sending one identifier: each placement they send, and one relying on it."""

    placements: dict[tuple, str] = field(default_factory=dict)
    relied_on: tuple[tuple, str] | None = None

    def holders(self, rank: int) -> list:
        """
        The (placement, hostname) pairs an entry with this identifier at rank is tied to.

        An entry is matched by its strongest identifier, so that one ties it to
        every entry sending it; a weaker one only to an entry relying on it.
        """
        if rank == 0:
            return list(self.placements.items())
        return [self.relied_on] if self.relied_on else []


def _seen_device(
    pinned: dict[tuple, _Sharers], entry: Napalm, override: Defaults, defaults: Defaults | None, rack: str
) -> bool:
    """
    Record the placement a target sends its device, refusing a different one for that device.

    Entries tied by an identifier may update one device, so they must send it
    the same rack, position and face; a rack without a position is a placement
    too. Returns True when an earlier entry is known to be this device, relying
    on the same strongest identifier.
    """
    placement = (*_site_and_location(override, defaults), rack, override.position, override.face)
    seen = False
    for rank, device_id in enumerate(_device_ids(entry, override, defaults)):
        sharers = pinned.setdefault(device_id, _Sharers())
        other_host = next((host for other, host in sharers.holders(rank) if other != placement), None)
        if other_host is not None:
            kind, value = device_id
            raise ValueError(
                f"targets {other_host} and {entry.hostname} place {kind} {value} at different slots"
            )
        if rank == 0:
            seen = sharers.relied_on is not None
            sharers.relied_on = sharers.relied_on or (placement, entry.hostname)
        sharers.placements.setdefault(placement, entry.hostname)
    return seen


def _claim_slot(
    placed: dict[tuple, dict], entry: Napalm, override: Defaults, defaults: Defaults | None, rack: str
) -> None:
    """
    Record the U a target places its device at, refusing one another target took.

    Diode matches a device by rack, position and face once name and site miss,
    so a second device at one U would take the first's record. A rack sent
    without a location binds a same-named rack in any location of the site, so
    no location clashes with any. Each slot maps its locations (None for none)
    to the target placed there, so both checks are one lookup.
    """
    site, location = _site_and_location(override, defaults)
    slot = (site, rack, override.position, override.face)
    taken = placed.setdefault(slot, {})
    if location is None:
        other_host = next(iter(taken.values()), None)
    else:
        other_host = taken.get(location) or taken.get(None)
    if other_host is not None:
        raise ValueError(
            f"targets {other_host} and {entry.hostname} are both placed at "
            f"{rack} U{override.position:g} {override.face}"
        )
    taken[location] = entry.hostname


def _check_unracked(pinned: dict[tuple, _Sharers], entry: Napalm, override: Defaults, defaults: Defaults | None) -> None:
    """
    Refuse an entry without a rack moving a racked device away from its rack.

    It still sends a site and location, and NetBox refuses a device whose rack
    is in another; what it leaves out, the device keeps.
    """
    site, location = _site_and_location(override, defaults)
    if site == UNDEFINED_PLACEHOLDER and _keeps_netbox_id(entry):
        site = None  # not sent, as translate_device drops it
    for rank, device_id in enumerate(_device_ids(entry, override, defaults)):
        sharers = pinned.get(device_id)
        for (racked_site, racked_location, rack, *_), racked_host in sharers.holders(rank) if sharers else []:
            if (site is not None and site != racked_site) or (location is not None and location != racked_location):
                kind, value = device_id
                raise ValueError(
                    f"targets {racked_host} and {entry.hostname} send {kind} {value} to different "
                    f"sites or locations, and {racked_host} places it in rack {rack}"
                )


class Policy(BaseModel):
    """Model for a policy configuration."""

    config: Config | None = Field(default=None, description="Configuration data")
    scope: list[Napalm]

    @model_validator(mode="after")
    def validate_expansion_budget(self):
        """
        Reject a policy whose scopes together expand past MAX_EXPANDED_HOSTS.

        The budget spans the policy rather than one scope entry. A per-entry
        ceiling bounds one entry and nothing else: sixteen /16 scopes each sit
        under it while the policy expands to about a million addresses, and
        every one of those becomes a port-scan target and then possibly an SSH
        session. There is one number rather than a per-entry ceiling and a
        larger policy-wide one, so there is one thing to reason about.

        Charged from ``count_hostnames``, which reads a target the way
        ``expand_hostnames`` does rather than parsing the notation a second
        time, so no target shape can mean one thing here and another to the
        expander. Rejecting at validation means a policy this large fails the
        write instead of failing later inside a scheduled job.
        """
        total = sum(count_hostnames(entry.hostname) for entry in self.scope)
        if total > MAX_EXPANDED_HOSTS:
            raise ValueError(
                f"policy scopes expand to {total} addresses in total, "
                f"more than the limit of {MAX_EXPANDED_HOSTS}"
            )
        return self

    @model_validator(mode="after")
    def validate_rack_placement(self):
        """
        Allow a rack position and face only per single-host target, together, with a rack.

        One U for every device of a policy, or of a range or subnet, cannot be
        right; NetBox requires a face for any position; and a position means
        nothing without a rack, which may come from the policy defaults.
        """
        defaults = self.config.defaults if self.config else None
        if defaults is not None and (defaults.position is not None or defaults.face is not None):
            raise ValueError("defaults: position and face are set per target, in override_defaults")
        # Runs after validate_expansion_budget, so an oversized policy is
        # refused before any placement is checked.
        placed: dict[tuple, dict] = {}
        pinned: dict[tuple, _Sharers] = {}
        for entry in self.scope:
            override = entry.override_defaults or Defaults()
            placed_here = override.position is not None or override.face is not None
            rack = _effective(override, defaults, "rack")
            if placed_here:
                rack = _check_target_placement(entry, rack, _effective(override, defaults, "site"))
            if rack and _seen_device(pinned, entry, override, defaults, rack):
                continue
            if placed_here:
                _claim_slot(placed, entry, override, defaults, rack)
        # Once every racked device is known, in whatever order entries come.
        for entry in self.scope:
            override = entry.override_defaults or Defaults()
            if not _effective(override, defaults, "rack"):
                _check_unracked(pinned, entry, override, defaults)
        return self


    @model_validator(mode="after")
    def validate_vrf_tenants(self):
        """
        Refuse a VRF tenant written differently from another tenant default.

        Checked on the defaults each target ends up with, the policy's or
        merged with its override, never on an override alone: a partial
        override is judged with what it inherits, and a blank name in it means
        no change.
        """
        defaults = (self.config.defaults if self.config else None) or Defaults()
        if not self.scope or any(entry.override_defaults is None for entry in self.scope):
            check_vrf_tenants(defaults)
        for entry in self.scope:
            if entry.override_defaults is None:
                continue
            try:
                check_vrf_tenants(merge_override_defaults(defaults, entry.override_defaults))
            except ValueError as error:
                raise ValueError(f"{entry.hostname}, with its override_defaults: {error}") from None
        return self


class PolicyRequest(BaseModel):
    """Model for a policy request."""

    policies: dict[str, Policy]


class RunStatus(str, Enum):
    """Run status enumeration."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Run(BaseModel):
    """Model for a single run execution."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    policy_id: str
    status: RunStatus
    reason: str = ""
    entity_count: int = 0
    driver: str | None = Field(
        default=None,
        description="Resolved NAPALM driver after a successful device session",
    )
    metadata: dict[str, str] = Field(default_factory=dict)
    created_at: int = Field(default_factory=time.time_ns)
    updated_at: int = Field(default_factory=time.time_ns)


class PolicyStatus(BaseModel):
    """Status response for a policy with run history."""

    name: str
    status: str  # Derived from latest run
    runs: list[Run]
