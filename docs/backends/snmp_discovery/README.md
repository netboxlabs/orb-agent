# SNMP Discovery
The SNMP discovery backend leverages SNMP (Simple Network Management Protocol) to connect to network devices and collect network information.

This backend works with any SNMPv1/v2c/v3 capable device. For the list of vendors with bundled device model lookup coverage, see [SNMP Discovery — Supported Platforms](./supported_platforms.md).

## Diode Entities
The SNMP discovery backend uses [Diode Go SDK](https://github.com/netboxlabs/diode-sdk-go) to ingest the following entities:

* [Device](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/device/main.go)
* [Interface](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/interface_entity/main.go)
* [IP Address](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/ip_address/main.go)
* [Mac Address](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/mac_address/main.go)
* [Platform](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/platform/main.go)
* [Manufacturer](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/manufacturer/main.go)
* [Site](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/site/main.go)
* [VLAN](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/vlan/main.go)
* [VirtualChassis](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/virtual_chassis/main.go)
* [Module](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/module/main.go)
* [ModuleBay](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/module_bay/main.go)

When a target is a switch stack / Virtual Chassis (NetBox `VirtualChassis`), snmp-discovery emits one `VirtualChassis` entity plus one `Device` per stack member, and routes each interface/IP to the member that physically owns it — see [Switch stacks / Virtual Chassis](#switch-stacks--virtual-chassis) below. Standalone switches and devices not in stack mode fall through to the existing single-`Device` path with no change in behaviour.

When a target is a modular chassis and the `discover_modules` policy option is enabled, snmp-discovery additionally emits `Module` and `ModuleBay` entities for each chassis slot (and, in `full` mode, each transceiver sub-bay) — see [Modules / ModuleBays](#modules--modulebays) below. Defaults to `off`, so existing operators see zero behaviour change unless they explicitly opt in.

When the `discover_vrfs` policy option is enabled, snmp-discovery emits a `VRF` entity for each VRF reported by the device's VRF MIB tables and attaches it to the IP addresses of the VRF's member interfaces — see [VRFs](#vrfs) below. Defaults to `false`, so existing operators see zero behaviour change.

When the `discover_cables` policy option is enabled, snmp-discovery also sends a `Cable` for each link it finds between two devices of the policy — see [Cables](#cables) below. Defaults to `false`.

When the `discover_asset_tags` policy option is enabled, snmp-discovery reads `ENTITY-MIB::entPhysicalAssetID` and populates `asset_tag` on each emitted device — including per-member tags on virtual-chassis stacks. Defaults to `false`, so existing operators see zero behaviour change. Note that NetBox `asset_tag` values are unique and act as the highest-precedence device matcher during ingestion: enable this only if the tags provisioned on your devices are trustworthy and unique.

When the `emit_device_name` policy option is set to `false`, snmp-discovery still walks `sysName` but does **not** emit `Device.name` on the matched device. Use this with a target `netbox_id` / `metadata.source_match` so Diode matches the existing NetBox record without proposing a hostname rename when the device's `sysName` differs from the NetBox name. The name is suppressed only when the device carries a matcher that also travels on its nested references — `source_match` (netbox_id) or `asset_tag`; if neither is present the name is kept and a warning is logged. (Matching by `serial` or `primary_ip` alone does not enable omission: `serial` is not a unique NetBox matcher, and `primary_ip` is stripped from the nested device stubs.) The name is suppressed across every representation of the device that reaches the payload: the device itself, the shared virtual-chassis master reference, the nested device stubs on interfaces, and the device reference embedded in its own `primary_ip4`/`primary_ip6`. On a virtual-chassis stack, member names and the virtual-chassis name are unaffected. Defaults to `true`.

Interfaces that are members of a link aggregation carry a `lag` reference to their aggregate interface, read from the standard `IEEE8023-LAG-MIB` — see [LAG membership](#lag-membership) below. On by default; set `emit_lag_membership: false` to opt out.

When a device exposes the relevant MIBs, interfaces also carry their switching configuration: `mode` (`access` / `tagged` / `tagged-all` / unset for routed), the untagged (access/native) VLAN, and the list of tagged VLANs. VLANs referenced on an interface but not present in the device's VLAN database are auto-emitted as VLAN entities so the association is complete in NetBox; this behavior can be disabled via the `create_unknown_vlans` option (see below). Auto-emitted stubs use the placeholder name `VLAN<vid>` (e.g. `VLAN42`) because NetBox's `ipam.vlan.name` is required — operators or sibling switches can later overwrite the placeholder via the same vid+group matcher. VLAN discovery uses Q-BRIDGE-MIB (RFC 4363) as the generic source, a Cisco-specific overlay (CISCO-VLAN-MEMBERSHIP-MIB, CISCO-VOICE-VLAN-MIB) on Cisco devices that don't fully implement Q-BRIDGE, a Juniper overlay that resolves internal VLAN indices to real tags on the Junos platforms that use them, and the HUAWEI-VLAN-MIB catalog on Huawei platforms (such as SmartAX OLTs) that implement no Q-BRIDGE-MIB at all — see [SNMP Discovery — Supported Platforms](./supported_platforms.md#interface--vlan-associations) for which device classes are covered.

The switchport a membership lands on is the physical port (or aggregate), not the logical unit some platforms index their bridge ports by: on pre-ELS Junos `dot1dBasePortIfIndex` resolves to `xe-0/0/17.0` where the configuration belongs to `xe-0/0/17`. See [Switchport placement](./supported_platforms.md#interface--vlan-associations) for how units are resolved, combined, and when they are left alone.

Note: when a switchport is converted to a routed (L3) interface between discovery cycles, prior `mode`/untagged-VLAN/tagged-VLAN associations are NOT automatically cleared in NetBox; operators must clear them manually. This is a current limitation of the Diode plugin's PATCH semantics and is tracked separately. The same caveat applies on device-discovery.

## Configuration
The `snmp_discovery` backend uses the `diode` settings specified in the `common` subsection to forward discovery results. Optional backend-level settings tune ingest throughput and memory use (see [Backend](#backend) below). Per-policy behavior is configured separately under [Policy](#policy).

```yaml
orb:
  backends:
    snmp_discovery:
      ingest_buffer_size: 512
    common:
      diode:
        target: grpc://127.0.0.1:8080/diode
        client_id: ${DIODE_CLIENT_ID}
        client_secret: ${DIODE_CLIENT_SECRET}
        agent_name: agent01
```

### Backend
Backend-level settings apply to the `snmp_discovery` process as a whole (distinct from per-policy `config`).

| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| ingest_buffer_size | integer | no | Capacity of the buffered queue that serializes Diode ingest calls. Defaults to `512`. |

Diode ingest runs through a single-consumer queue so concurrent crawl jobs finishing at once do not trigger concurrent OAuth token refresh storms. Increase `ingest_buffer_size` when large subnet bursts may enqueue many payloads before the consumer drains them; decrease it if memory is a concern — each queued request retains its entity payload until processed.

## Policy
SNMP discovery policies are broken down into two subsections: `config` and `scope`.


### Config Section
| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| schedule | cron format | no | Cron expression for scheduling (e.g., "*/5 * * * *"). A host a subnet or range scan finds is crawled right after that scan, then on the schedule. |
| timeout | integer | no | Timeout for whole policy in seconds (defaults to 120). It also bounds each subnet or range scan, which probes 256 addresses at a time and waits up to `snmp_probe_timeout` for each. A scan that runs out of time still crawls the hosts it found, but the tail of a large range may never be probed, and the scan run is still reported as failed, with how many addresses it started probing. The agent warns when the policy is loaded if a range may not fit. |
| snmp_timeout | integer | no | Seconds to wait for each answer before a request is sent again or fails (defaults to 5). See [Walking the device](#walking-the-device). |
| snmp_probe_timeout | integer | no | Timeout for SNMP probe operations in seconds (defaults to 1) |
| retries | integer | no | How many times a request that gets no usable answer is sent again, from 0 to 10 (defaults to 3). Subnet and range probes always send once. See [Walking the device](#walking-the-device). |
| lookup_extensions_dir | string | no | Directory containing device model lookup files |
| defaults | map | no | Default values for entities (description, comments, tags, etc.) |
| options | map | no | Per-policy behavior toggles (see [Options Parameters](#options-parameters)) |

#### Options Parameters
| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| create_unknown_vlans | bool | no | Emit a placeholder VLAN, named `VLAN<vid>`, for each VID the device does not name: one an interface references, or one its VLAN tables list without a name. Placeholders inherit attributes from `defaults.vlan` for stable matching. Defaults to `true`. Set `false` to emit no placeholders: those VLANs are skipped and left out of interface associations. The option does not affect VLANs the device names, including Cisco VTP names. |
| discover_asset_tags | bool | no | When `true`, walks `ENTITY-MIB::entPhysicalAssetID` and populates each device's `asset_tag` from its chassis row — standalone devices get the chassis tag; each virtual-chassis member gets its own per-member tag. An operator-supplied `defaults.asset_tag` (literal or OID reference) always takes precedence on the target device. Values that are empty, non-printable, well-known placeholders (`UNKNOWN`, `N/A`, `None`, `0`, …), longer than NetBox's 50-character limit, or duplicated across chassis rows of the same target are skipped with a warning — `asset_tag` is unique in NetBox and is the highest-precedence device matcher, so a duplicated tag would merge two devices into one record. The same protection applies across targets of one policy: the first target to report a tag owns it for the lifetime of the policy, and other targets reporting the same value (vendor-cloned EEPROM data) are skipped with a warning. Defaults to `false` — the column is not even walked when off. |
| discover_cables | bool | no | Read LLDP neighbors and send a cable for each link between two devices of this policy. Defaults to `false`. See [Cables](#cables). |
| cables_require_both_ends | bool | no | Send a cable only when both ends report each other. Has no effect unless `discover_cables` is on. Defaults to `false`. |
| discover_modules | string | no | Controls emission of `Module` / `ModuleBay` entities on modular chassis. One of `off` (default — no modules emitted, zero behaviour change), `linecards` (one Module per chassis slot — line cards and supervisors; PSU / fan recognised by the PID classifier but never emitted), or `full` (linecards plus one Module per transceiver sub-bay; interfaces are linked to the optic or line module holding them when the device populates `entAliasMappingTable`, and a port holding a transceiver is [typed as a cage](./interface.md#ports-holding-a-transceiver)). Detection is vendor-neutral via `ENTITY-MIB::entPhysicalTable` — see the [supported platforms page](./supported_platforms.md#modules--modulebays). See [Modules / ModuleBays](#modules--modulebays) for the emission shape and current sub-bay rendering trade-off. |
| discover_vrfs | bool | no | When `true`, discovers VRFs from the device's VRF MIB tables and attaches them to the IP addresses of each VRF's member interfaces (matched by `ifIndex`). A discovered VRF takes precedence over the `vrf` / `vrf_ipv4` / `vrf_ipv6` defaults for those interfaces; other addresses keep the configured defaults. Defaults to `false` — the VRF tables are not even walked when off. See [VRFs](#vrfs) for the MIB tiers, route-distinguisher handling, and limitations. |
| emit_prefixes | bool | no | Derive one `Prefix` entity per unique (network, VRF) from the discovered IP addresses, matching device-discovery's behavior. **Defaults to `true`** — set `false` to opt out. See [Prefixes](#prefixes). |
| emit_host_prefixes | bool | no | Derive a `Prefix` from IPv4 `/32` and IPv6 `/128` addresses. **Defaults to `false`** (the opposite of `emit_prefixes`): a host prefix only restates the address, which is already emitted as an `IPAddress` entity unless `emit_ip_addresses` is `false`. Set `true` to derive them anyway, e.g. when loopback `/32`s are deliberately tracked as prefixes in NetBox. IPv6 link-local prefixes (`fe80::/10`) are never derived and are unaffected by this option. See [Prefixes](#prefixes). |
| emit_ip_addresses | bool | no | Send the discovered IP addresses as `IPAddress` entities. **Defaults to `true`**; set `false` to send none, for example when addressing is planned in NetBox. The interfaces they sat on are still sent, with the same fields as when an address carries them. Prefixes are still derived unless `emit_prefixes` is `false`, and VRFs are still sent when `discover_vrfs` is `true`. The run sets no primary IP and leaves one already in NetBox as it is; Diode matches the device by its other identifiers, such as name and site. Where the NetBox name differs from the discovered one, set the target's `netbox_id`. |
| emit_ipv6_link_local_addresses | bool | no | Send IPv6 link-local addresses (`fe80::/10`) as `IPAddress` entities. **Defaults to `false`**: a link-local address is only unique on its own link, while Diode matches an IP address by address and VRF, so they are not sent. Set `true` to send them. No prefix is derived from them either way, and `emit_ip_addresses: false` still sends no address at all. See [Prefixes](#prefixes). |
| emit_prefix_vlan | string | no | Associate a derived `Prefix` with the VLAN of the SVI-style interface the contributing address lives on. One of `off` (**default**) or `svi-name`. An unrecognized or misspelled value normalizes to `off` rather than erroring, so a typo disables the feature instead of writing a guess into NetBox. See [Prefixes](#prefixes). |
| emit_lag_membership | bool | no | **Defaults to `true`.** Read link-aggregation membership from `IEEE8023-LAG-MIB::dot3adAggPortTable` and set `lag` on each member port to its aggregate interface. Set `false` to leave `lag` unset and skip the table walk. See [LAG membership](#lag-membership). |
| emit_device_name | bool | no | **Defaults to `true`.** Set `false` to stop emitting `Device.name` (from `sysName`) on the matched device, so continual discovery under Assurance does not propose a hostname rename when `sysName` differs from the NetBox name. `sysName` is still walked; only the emitted field is suppressed. Intended for use with a target `netbox_id` / `metadata.source_match`. Takes effect only when the device is matchable by a field that also travels on its nested references — `source_match` (netbox_id) or `asset_tag`; if neither is present the name is kept and a warning is logged, to avoid emitting an unmatchable device. Matching by `serial` (not unique in NetBox) or `primary_ip` alone does **not** enable omission. Does not affect virtual-chassis member names. |
| interface_name_source | string | no | Source for the NetBox interface **name**. One of `auto` (default — ifDescr preferred, ifName used when ifDescr is empty or looks like a hardware description, or when interfaces would share one name; see [Interfaces that share a name](./interface.md#interfaces-that-share-a-name)), `ifname` (force SNMP `ifName`), or `ifdescr` (force `ifDescr`). Each forced mode falls back to the other field when its primary is empty for an interface. An unrecognized value is warned once and treated as `auto`. ⚠️ Changing this on an existing deployment renames interfaces — see [Interface Name Selection](./interface.md#interface-name-selection). |
| propagate_defaults_to_prefix_scope | bool | no | When `true` AND no explicit `defaults.prefix.scope_*` is set, `defaults.site` cascades to the Prefix scope site and `defaults.location` to the scope location (location wins, carrying the site). A `location` read from an OID does not cascade, since its value is each device's own and a prefix can be shared by devices in different locations: the prefix takes the site. A `netbox_id` target with no site sends no scope that rests on the placeholder site (see `netbox_id`). Defaults to `false`. Any explicit `defaults.prefix.scope_*` skips the cascade wholesale. |

#### Defaults Parameters
| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| tags | list | no | List of tags to apply to all discovered entities |
| site | string | no | Default site name for discovered devices |
| location | string | no | Default location for discovered devices. Accepts a literal name or an SNMP OID reference (see [Default values from SNMP OIDs](#default-values-from-snmp-oids)) |
| rack | string | no | NetBox rack for discovered devices, by name. Always a literal, never an OID reference. In a target's `override_defaults` it replaces the policy value. See [Rack placement](#rack-placement) |
| position | number | no | The U the target's device sits at in its rack, e.g. `40` or `40.5` for a half U. Only in a target's `override_defaults`, together with `face`. See [Rack placement](#rack-placement) |
| face | string | no | The rack face the target's device is mounted on: `front` or `rear`, in any case. Only in a target's `override_defaults`, together with `position`. See [Rack placement](#rack-placement) |
| asset_tag | string | no | Default asset tag for discovered devices. Accepts a literal value or an SNMP OID reference (see [Default values from SNMP OIDs](#default-values-from-snmp-oids)). NetBox enforces a 50-character limit; resolved values longer than 50 characters are warn-logged and skipped |
| role | string | no | Default role for discovered devices |
| stack_member_name_template | string | no | Template for non-master virtual-chassis member device names. Placeholders: `{name}` (the stack name, from `sysName`) and `{id}` (the device-reported member id). Defaults to `{name}-{id}`, which reproduces the naming emitted before this option existed. See [Member naming](#member-naming). |
| tenant | string \| map | no | Default tenant for discovered devices. Accepts a bare tenant name or a map with `name` + optional `group` / `description` / `comments` / `tags` (see the [tenant map](#tenant-map) below). Applies to Device entities only; IP address, prefix, and VLAN tenants keep their own per-entity defaults (`ip_address.tenant`, `prefix.tenant`, `vlan.tenant`). Virtual-chassis members inherit the master's tenant. In a per-target `override_defaults`, a tenant with another name, or with a group other than the policy's (including one the policy lacks), replaces the policy's as a whole, keeping the policy's name when the override gives none, so give the group there too; otherwise it refines the policy's field by field |
| interface_patterns | list  | no | User-defined interface type patterns (see [Interface Type Matching](./interface.md)) |
| interface_exclude_patterns | list | no | Regex patterns to exclude interfaces (and their IPs) from ingestion (see [Interface Exclusion](./interface.md#interface-exclusion-patterns)) |
| vlan_interface_name_prefix | string | no | Sends VLAN interfaces that a switch names by the bare VLAN ID (Cisco small business, Eltex MES 21xx/23xx, UniFi) as this prefix followed by the VLAN ID, for example `Vlan` (`5` -> `Vlan5`) or `vlan ` (`vlan 5`). Unset keeps the device's names. ⚠️ Setting, changing or removing it renames interfaces. See [VLAN interfaces named by their VLAN ID](./interface.md#vlan-interfaces-named-by-their-vlan-id). |

##### Nested Defaults
| Parameter | Type | Description |
|---------|----|-----------|
| device      | map  | Device-specific defaults        |
| ├─ description | string  | Device description           |
| ├─ comments   | string  | Device comments               |
| ├─ model   | string  | Override the auto-discovered device model (see [Device Model Lookup](#device-model-lookup)) |
| ├─ manufacturer | string  | Override the auto-discovered manufacturer name |
| ├─ platform   | string  | Override the auto-discovered platform name   |
| interface    | map  | Interface-specific defaults    |
| ├─ description | string  | Interface description        |
| ├─ if_type       | string | Interface type (e.g. "1000base-t", "other")  |
| ip_address   | map  | IP address-specific defaults  |
| ├─ role   | string  | IP address role                  |
| ├─ tenant   | string \| map  | IP address tenant, in the same form as the top-level `tenant` (see the [tenant map](#tenant-map) below) |
| ├─ description | string  | IP address description      |
| ├─ vrf   | string \| map  | IP address VRF name, or a VRF map (see the [vrf map](#vrf-map) below). Used for both address families unless an AF-specific override is set. |
| ├─ vrf_ipv4   | string \| map  | IPv4-specific VRF override (same shape as `vrf`). When set, IPv4 addresses use this VRF; IPv6 still uses `vrf`. The override replaces `vrf` wholesale for its family — it does not inherit `vrf.name`. |
| ├─ vrf_ipv6   | string \| map  | IPv6-specific VRF override (same shape as `vrf`). When set, IPv6 addresses use this VRF; IPv4 still uses `vrf`. |
| prefix   | map  | Prefix-specific defaults applied to derived Prefix entities (see [Prefixes](#prefixes)) |
| ├─ description | string  | Prefix description |
| ├─ comments | string  | Prefix comments |
| ├─ tags | list  | Prefix tags |
| ├─ role | string  | Prefix role |
| ├─ tenant | string \| map  | Prefix tenant, in the same form as the top-level `tenant` |
| ├─ vrf   | string \| map  | Prefix VRF (same `vrf` map shape; independent of `ip_address.vrf`) |
| ├─ vrf_ipv4   | string \| map  | IPv4-specific prefix VRF override |
| ├─ vrf_ipv6   | string \| map  | IPv6-specific prefix VRF override |
| ├─ scope_site | string  | Prefix scope site. Setting any explicit scope skips the `propagate_defaults_to_prefix_scope` cascade wholesale. |
| ├─ scope_location | string  | Prefix scope location (wins over `scope_site` on the wire, carrying the site for NetBox's per-site location uniqueness) |
| vrf | map | VRF-specific defaults (used within `ip_address` and `prefix`, incl. the `vrf_ipv4` / `vrf_ipv6` overrides) |
| ├─ name | string  | VRF name |
| ├─ rd | string  | Route distinguisher (e.g. `65000:100`) |
| ├─ tenant | string \| map  | Tenant the VRF belongs to, in the same form as the top-level `tenant`. Never taken from another tenant default (see the [vrf map](#vrf-map) below) |
| ├─ description | string  | VRF description, written to the VRF on every run |
| ├─ comments | string  | VRF comments, written to the VRF on every run |
| ├─ tags | list  | VRF tags, added to the VRF's existing tags |
| vlan    | map  | VLAN-specific defaults  |
| ├─ description | string  | VLAN description |
| ├─ tags | list | Per-VLAN tags. Merged with the top-level `tags` list on each emitted VLAN entity, mirroring the `device`/`interface`/`ip_address` defaults pattern. |
| ├─ group | string \| map | VLAN group. A bare name attaches every emitted VLAN to an `ipam.vlangroup` scoped to `defaults.site`. The map form takes `name` plus one optional scope: `scope_site`, `scope_site_group`, `scope_region` or `scope_location` (see the [VLAN group map](#vlan-group-map) below). In a per-target `override_defaults`, the group replaces the policy value as a whole |
| ├─ tenant | string \| map | VLAN tenant, in the same form as the top-level `tenant` |
| ├─ status | string | VLAN status override (`active`, `reserved`, `deprecated`). When unset, status is derived from `dot1qVlanStaticRowStatus`: `active(1)` → `active`, `notInService(2)` → `reserved`. |
| ├─ names | map | Name sent for a VLAN ID whatever the device reports, for example `1: "default"`. See [VLAN names](#vlan-names) below. In a per-target `override_defaults`, the map replaces the policy's as a whole |

##### Tenant Map
Every tenant default (the top-level `tenant`, `ip_address.tenant`, `prefix.tenant`, `vlan.tenant`, and a VRF map's `tenant`) accepts either a bare string (tenant name) or a map:

| Parameter | Type | Description |
|---------|----|-----------|
| name | string  | Tenant name |
| group | string  | Tenant group name |
| description | string  | Tenant description |
| comments | string  | Tenant comments |
| tags | list  | Tenant tags |

##### VRF Map
`vrf`, `vrf_ipv4` and `vrf_ipv6` accept either a bare string (VRF name) or a map with the keys in the `vrf` rows above. Any other key in the map, or in its tenant map, is refused, so a misspelt key such as `rd`, `tenant` or `group` is not silently dropped.

In a per-target `override_defaults`, a VRF map that names another VRF replaces the policy's as a whole, keeping only the policy's name when it gives none; a tenant it gives is still resolved against the policy VRF's tenant, by the tenant rule below. A policy VRF with neither a name nor an `rd` is a template that each override refines. Diode finds a VRF with an RD by the RD alone and one without by its name and tenant, so a VRF map names another VRF when it gives another name, an `rd` other than the policy's (including one the policy lacks), a tenant other than the policy VRF's, or, with no `rd` on either side, a tenant the policy VRF lacks. Otherwise it refines the policy's field by field, for example a tenant added to a VRF that has an `rd`. A tenant default names another tenant when it gives another name, or a group other than the policy's (including one the policy lacks), and is then replaced as a whole the same way. A tenant named in another group is only a separate tenant once it exists in NetBox; until then Diode can match the existing one by its slug and move it between groups.

A VRF tenant needs a name, and a VRF map that sets a tenant needs a VRF name in the defaults a target ends up with; otherwise the policy is refused rather than the VRF being sent without its tenant, or dropped.

The `ip_address`, `prefix` and top-level `tenant` defaults do not set the VRF's tenant. Diode matches a VRF without an RD by its name and tenant, so when the VRF belongs to a tenant in NetBox, name that tenant under `vrf`. Otherwise Diode creates a second VRF with the same name and no tenant.

When the VRF has an RD in NetBox, set `rd` too. Diode then finds the VRF by its RD alone and writes the policy's VRF name, and tenant when set, onto it, so both must match what NetBox holds.

Every tenant default reaches Diode in full on each run. Diode trims names and, when a tenant's name and group match no tenant, falls back to its slug whatever its group, so names with the same slug, for example ones that differ only in case or accents, or by a space against a hyphen, are one tenant to it. When a VRF's tenant, or an `ip_address`, `prefix` or `vlan` tenant written as a map with more than a name, names the same tenant as another tenant default, write the two identically, for example with a YAML anchor. If they disagree on its name, group, `description`, `comments`, `tags` or the order of its tags, Diode refuses the objects carrying both, rewrites the tenant on every run or creates a second tenant of that name, depending on what NetBox already holds, so such a policy is refused, as is one that writes a tenant group two ways. Each target is checked with the defaults it ends up with, its `override_defaults` merged in; copies in different targets, or in different policies, are not compared, so keep those consistent yourself. Pairs that could be written before VRF tenants and tenant maps existed, such as a top-level tenant map against a bare `ip_address.tenant`, are not compared either; a grouped and an ungrouped copy of one tenant can still create a second tenant of that name on an empty NetBox.

If an earlier run already created the extra tenant-less VRF, discovered addresses and prefixes are created again in the tenant's VRF once the policy names its tenant. Reassign or delete the objects left in the extra VRF, then delete that VRF.

VRFs discovered with `discover_vrfs` carry no tenant, so this applies only to the configured `vrf`, `vrf_ipv4` and `vrf_ipv6` defaults.

```yaml
defaults:
  tenant: &owner
    name: "Example Tenant GmbH"
    group: "Example Group"
  ip_address:
    tenant: *owner
    vrf: &example-vrf
      name: "Example VRF"
      tenant: *owner
  prefix:
    vrf: *example-vrf
```

##### VLAN Group Map

> **Set a site and a group.** Diode matches a VLAN that has no group on its VID alone, so such a VLAN never matches VLANs already scoped to a group in NetBox: ingestion duplicates them, and across several sites the same VID collides on a single record where the last writer's name wins. `vlan.group` alone is not enough — with no `defaults.site` the group is scoped to the placeholder site `undefined`, which cannot match your group of the same name under a real site, so you get a second group and the same duplicates. Set both. The agent logs a warning the first time it sends VLANs it cannot match. Note a site on the VLAN itself is not a substitute for the group: it leaves the duplication untouched, and NetBox has deprecated assigning a VLAN directly to a site.

Diode matches a VLAN group on its name and scope, so the group must be scoped the way it is in NetBox. With a bare name the group is scoped to `defaults.site`. When VLANs are shared across several sites, scope the group to the site group, region or location that holds them instead:

```yaml
defaults:
  site: "mysite01"
  vlan:
    group:
      name: "Brussels VLAN Group"
      scope_site_group: "Brussels"
```

| Parameter | Type | Description |
|---------|----|-----------|
| name | string | VLAN group name (required in the map form) |
| scope_site | string | Scope the group to this site instead of `defaults.site` |
| scope_site_group | string | Scope the group to a site group |
| scope_region | string | Scope the group to a region |
| scope_location | string | Scope the group to a location. Locations are unique per site in NetBox, so `defaults.site` is sent with it; a `netbox_id` target with no site sends the group without a scope |

Only one `scope_*` may be set; a map with none behaves like the bare name. Rack and cluster scopes are not supported.

**The group's VID ranges must cover every VLAN discovery sends into it.** NetBox refuses a VLAN whose VID is outside them, and Diode then rejects every interface change that references that VLAN. VLAN 1 is the usual case: most switches report it on many ports, so with ranges starting at 2 those interfaces are never created or updated. Widen the ranges in NetBox.

##### VLAN Names

Switches can report one VLAN under different names, for example VLAN 1 as `default` on one model and as `Default` or `DEFAULT_VLAN` on another. Diode finds the existing VLAN by its VLAN ID before its name, so each switch writes its own name back and the VLAN is renamed on every run. `vlan.names` sets the name sent for a VLAN ID, whatever the switch reports:

```yaml
defaults:
  vlan:
    names:
      1: "default"
```

- Every policy that writes these VLANs needs the same map, and so does any other agent or backend that writes them: one without it writes the switch's name back. Policies in one YAML file can share one map through an anchor.
- It renames only VLANs discovery already sends, the `VLAN<vid>` placeholder included, and adds none: with `create_unknown_vlans: false`, a VLAN the device does not name is still left out.
- Interfaces and prefixes that reference the VLAN carry the configured name too.
- Keys are VLAN IDs from 1 to 4094, such as `100` or `"100"`. Write them without a leading zero: YAML reads `0100` as the octal number 64, so `0100: servers` names VLAN 64.
- Names are text of up to 64 characters, with no control characters; quote one YAML would read as a number or as true or false, such as `"0100"` or `"true"`. Two VLAN IDs cannot share a name, as NetBox allows a name only once in a VLAN group.
- A policy with a key that is not a VLAN ID from 1 to 4094, or with a name that breaks these rules, is refused.
- In a per-target `override_defaults`, a map replaces the policy's as a whole; an empty one leaves the policy's in place.
- Give each VLAN ID a name no other VLAN in its group has. When the group has no VLAN with that ID, Diode looks the VLAN up by its name next, and would change the VLAN ID of the one that has it.

### Scope Section
| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| targets | list | yes | List of SNMP targets to discover. Supports subnets (e.g. 192.168.1.0/28), IP ranges (192.168.0.1-192.168.0.10 or 192.168.0.1-10), and per-target authentication. |
| authentication | map | conditional | Policy-level SNMP authentication settings (required unless all targets have their own authentication) |

#### Target Parameters
Each target in the `targets` list can include:

| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| host | string | yes | Target hostname,  IP address, subnets or IP ranges |
| port | integer | no | SNMP port (defaults to 161) |
| authentication | map | no | Target-specific authentication (overrides policy-level authentication) |
| override_defaults | map | no | Allows overriding of any defaults for a specific target in the scope. `position` and `face` are set here only (see [Rack placement](#rack-placement)) |
| netbox_id | integer | no | NetBox device primary key. When set, the diode plugin matches the device by PK instead of by name. The device is then sent no site or role the policy does not set, so it keeps its own, and its `location` and `rack` go without a site, so the location is looked up by its name in any site, and the plugin refuses the device if it finds no location of that name or is given a rack. A `vlan.group` with no `scope_*`, or with `scope_location`, goes without a scope too, rather than in the placeholder site, so its VLANs stay apart from the ones targets without `netbox_id` send there. A prefix that `propagate_defaults_to_prefix_scope` would scope to the placeholder site or a location in it goes without a scope as well: Diode matches a prefix on its network and VRF alone, so one already in NetBox keeps its scope, and a new one is created without one. Neither keeps the location alone: without its site, it would be looked up by its name in any site, and cannot be created. Without `netbox_id` the device may be new, so it is sent the placeholder `undefined` for site and role. A configured site or role is sent either way. On a stack only the master is matched by `netbox_id`, so the other members still get the placeholders. Ignored when host is a subnet or IP range, a `/32` or a one-address range included. |

#### Subnet and range scanning

A subnet excludes its network and broadcast addresses, so `192.168.1.0/24` is
scanned as 254 addresses, `.1` through `.254`. A `/31` is a point-to-point link
and a `/32` a single host, so neither has a pair to exclude. A range excludes
nothing, because it is an operator enumerating addresses rather than naming a
subnet: `192.168.1.0-255` is 256 addresses, `.0` and `.255` included.

Each address is probed for reachability before any discovery job is scheduled,
and only addresses that answer are discovered.

**A host listed on its own wins over a subnet or range.** When a policy lists
a host as an entry of its own (the address written as itself, a `/32` or a
one-address range) and a subnet or range of the same policy covers it on the
same `port`, the subnet or range leaves it out: the range neither probes nor
crawls it, and the host is discovered once, with its own entry's
`authentication` and `override_defaults`. Its entry's `netbox_id` applies only
when the host is written as the bare address: one on a `/32` or a one-address
range is ignored, as on any subnet or range syntax. An entry without a `port`
is on 161, so it matches a range on 161. Hostnames are not resolved, so
a hostname entry does not take its address out of a range. This applies
within one policy: two policies covering the same host each discover it. A
subnet or range whose every address is listed on its own is not scanned. When
the policy is loaded, the agent logs which hosts each range leaves out.

**Overlapping entries.** Overlapping subnets and ranges, and a host listed twice (`192.0.2.6` and
`192.0.2.6/32`, say), are left as they are: each overlapping entry crawls the
host, with its own `authentication` and its own `override_defaults`, so a host
that answers entries with different defaults is sent with each in turn; list
such a host once, on a single entry of its own. A subnet or range crawls only
the hosts that answer its probe:

- With SNMPv1 and SNMPv2c the probe sends the entry's own community, so a host
  is found only by the entries whose community it accepts. Listing a range once
  per community is how to scan it with several.
- With SNMPv3 the probe does not present the entry's user: it presents a
  placeholder (see below). Every SNMPv3 entry over a host finds it and crawls
  it, and the crawls with credentials the host does not accept fail every
  cycle. List such hosts on entries of their own, which win over ranges, or
  give each set of credentials a range of its own that does not overlap the
  others.

A host listed on several entries of its own is crawled by each, with no probe,
whatever their credentials. When the policy is loaded, the agent warns, one
line per kind, about hosts listed on several entries, about subnets or ranges
that probe the same hosts with the same version and community, about SNMPv3
subnets or ranges that reach the same hosts, and about entries with different
defaults that reach the same hosts. Defaults are compared as each entry ends
up with them, the policy `defaults` merged with its `override_defaults`, and
as written: tags in another order, or a trailing space, count as a
difference. Hosts listed on their own leave every subnet or range first, so
ranges that share only such hosts are not warned about.

**What the probe puts on the wire.** With SNMPv3 the probe presents a
placeholder user and does not authenticate, so neither the configured user nor
any passphrase reaches an address that has not answered. Presence comes from
the credential-free engine discovery exchange the protocol performs before any
authenticated request.

With **SNMPv1 and SNMPv2c there is no equivalent**, and the probe carries the
community string to every address in the subnet or range. The community is the
credential in those versions and is sent in cleartext, so scanning a range with
v1 or v2c puts it in front of anything listening on the scanned port across that
range. A conformant agent silently discards a request bearing the wrong
community, so there is no substitute value the probe could send instead without
turning every device into a false negative. Use SNMPv3 for range scanning where
the segment is not trusted, or name targets individually.

#### Rack placement

`rack` places discovered devices in a NetBox rack. It is the rack's name, used
as written, and can be set in `defaults` or in a target's `override_defaults`.
The rack is sent with the device's site and, when the device has one, its
location, so the device goes into the rack of that name in its own location.

`position` and `face` place one target's device at a U of that rack. They are
accepted only in a target's `override_defaults`, and a policy is refused
unless:

- `position` and `face` are set together, and the target has a rack, from its
  own `override_defaults` or from the policy `defaults`.
- `face` is `front` or `rear`, in any case.
- `position` is 1 or more, in steps of 0.5 (`40.5` is a half U). Whether it
  fits the rack's height is left to NetBox.
- The target's `host` is a single address or hostname. A range or subnet would
  place every device it finds at the same U. `rack` alone is fine on a range
  or subnet.
- A target with `netbox_id` that sets `position` and `face` also sets a
  `site`, its own or the policy's. Such a target sends no site the policy does
  not set, and the rack is looked up in the site sent with it.
- No two targets are placed at the same U and face of one rack (the same site,
  location and rack name). Two half-depth devices can share a U on opposite
  faces. A device sent without a location (none on the target or in the
  policy `defaults`) clashes with a target at the same U and face of a rack of
  that name in any location of the site, because a rack sent without a
  location can bind to any rack of that name in the site. A target whose
  `location` is an OID reference is left out of this check: its location is
  only known when the device is scanned. Two targets reaching the same host
  (one address or name, written as itself, a `/32` or a one-address range, on
  the same `port`), or with the same `netbox_id` or literal `asset_tag`,
  update one device, so when they send a rack they must send the same rack,
  position and face (a rack without a position counts too), and in a literal
  location, since one read from an OID cannot be compared. An `asset_tag` in
  the policy `defaults` reaches every target, so it makes all of them one
  device; a tag read from an OID is only known at scan time and is not
  compared. A target is matched by its strongest identifier, in the order
  Diode matches on (`netbox_id`, then `asset_tag`, then the host), so a shared
  identifier ties two targets only when it is the strongest of at least one:
  two targets with different `netbox_id`s are two devices even when they send
  the same tag or reach the same host. Two targets count as one device at a U
  only when they share the strongest identifier of both. A target without a
  rack that shares a device with a racked one must send that target's site and
  location, or no location: NetBox refuses a device whose rack is in another
  site or location. A target with `netbox_id` and no site sends none, so only
  its location is compared. A `netbox_id` is ignored on any subnet or range syntax, a
  `/32` or a one-address range included, so it does not tie such a target to
  the device with that id.

Quote a numeric rack name (`rack: "01"`). The agent passes the policy on
through YAML, so an unquoted `01` would arrive as the number 1, and `010` as
8; a rack that is not text is refused rather than guessed at.

```yaml
config:
  defaults:
    site: "DC1"
    location: "Hall 1"
    rack: "R12"
scope:
  targets:
    - host: "192.0.2.10"
      override_defaults:
        position: 40
        face: "front"
    - host: "192.0.2.11"
      override_defaults:
        rack: "R14"
        position: 12.5
        face: "rear"
    - host: "192.0.2.32/28" # every device found goes in R12, at no particular U
  authentication:
    protocol_version: "SNMPv2c"
    community: "public"
```

How NetBox and Diode handle a placement:

- A rack name that does not exist in the site is created by Diode, like any
  other referenced object. Use the exact NetBox name, and set `location` when
  racks in different locations share a name.
- When NetBox cannot accept a placement (the U is taken, the device does not
  fit, or the position is beyond the rack's height), NetBox rejects the
  device's own record that cycle, and its reason appears in the Diode ingestion
  logs. Its interfaces and addresses are separate records and still go in.
- A device that is not in NetBox yet, sent to a U another device already
  occupies, updates that other device, because Diode matches devices by rack,
  position and face. Make sure the U is free before setting it.
- The position is applied again on every run, so a device moved in NetBox
  moves back on the next run unless its override is updated.
- On a [stack](#switch-stacks--virtual-chassis), only the master device is
  placed. A stack can span racks, so the other members are sent no rack,
  position or face: NetBox keeps whatever it has for them, and a new member is
  created without a rack. When a rack is sent, members get no `location`
  either, since NetBox refuses a device location that differs from the
  location of the device's rack. Without a rack, members take the location as
  before.

#### Authentication Parameters
| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| protocol_version | string | yes | SNMP protocol version ("SNMPv1", "SNMPv2c", or "SNMPv3"). The short forms 1, v1, 2, v2, 2c, v2c, 3 and v3 are accepted too, in any letter case; the full names must be written as shown. |
| community | string | yes* | SNMP community string for v1/v2c authentication |
| username | string | no | SNMPv3 username |
| security_level | string | no | SNMPv3 security level ("noAuthNoPriv", "authNoPriv", "authPriv") |
| auth_protocol | string | no | SNMPv3 authentication protocol (see [SNMPv3 auth/priv protocols](#snmpv3-authpriv-protocols)) |
| auth_passphrase | string | no | SNMPv3 authentication passphrase |
| priv_protocol | string | no | SNMPv3 privacy protocol (see [SNMPv3 auth/priv protocols](#snmpv3-authpriv-protocols)) |
| priv_passphrase | string | no | SNMPv3 privacy passphrase |
| context_name | string | no | SNMPv3 context name (equivalent to `snmpwalk -n`). Required by devices that expose MIB data in a named context; such devices return an empty walk when it is omitted. Rejected for SNMPv1/v2c. |

*Required for SNMPv1/v2c, optional for SNMPv3

**Note:** Authentication can be specified at the policy level (under `scope.authentication`) as a fallback, or per-target (under each target's `authentication` field). Targets without authentication use the policy-level authentication — this is a wholesale replacement, not a field-level merge: a target with its own `authentication` block does not inherit any individual field, such as `context_name`, from the policy-level block. Environment variables are supported using `${VAR}` syntax for `community`, `username`, `auth_passphrase`, `priv_passphrase`, and `context_name` fields.

The backend's log carries no community or passphrase. At debug level it logs a policy by its name, and every SNMP packet it sends and receives with the community shown as `[REDACTED]`. An error that quotes a malformed reply's bytes has the community taken out, at every log level. SNMPv3 user and context names appear as they are.

#### SNMPv3 auth/priv protocols
Values are case-sensitive and must be passed as one of the strings in the tables below.

`auth_protocol`:

| Value | Algorithm |
|:-----:|:---------:|
| `NoAuth` | No authentication |
| `MD5` | HMAC-MD5-96 |
| `SHA` | HMAC-SHA-1-96 (SHA-1) |
| `SHA224` | HMAC-SHA-224 |
| `SHA256` | HMAC-SHA-256 |
| `SHA384` | HMAC-SHA-384 |
| `SHA512` | HMAC-SHA-512 |

`priv_protocol`:

| Value | Algorithm |
|:-----:|:---------:|
| `NoPriv` | No privacy |
| `DES` | CBC-DES |
| `AES` | CFB128-AES-128 |
| `AES192` | CFB128-AES-192 (Blumenthal-draft key localization) |
| `AES256` | CFB128-AES-256 (Blumenthal-draft key localization) |
| `AES192C` | CFB128-AES-192 (Reeder-draft key localization, Cisco) |
| `AES256C` | CFB128-AES-256 (Reeder-draft key localization, Cisco) |

**Note:** `SHA` is SHA-1 and `AES` is AES-128 — both kept for backward compatibility. For modern deployments, prefer `SHA256` (or stronger) and `AES256`. Use the `*C` privacy variants when interoperating with Cisco devices that follow the Reeder AES key-localization draft instead of the Blumenthal draft.

### Sample
A sample policy including all parameters supported by the SNMP discovery backend.

```yaml
config:
  schedule: "0 */6 * * *" # Cron expression - every 6 hours
  timeout: 300 # Timeout for policy in seconds (default 2 minutes)
  snmp_timeout: 10 # Timeout for SNMP operations in seconds (default 5 seconds)
  retries: 3 # Number of retries
  defaults:
    tags: ["snmp-discovery", "orb"]
    site: "datacenter-01"
    location: ".1.3.6.1.2.1.1.6.0"     # Resolve from sysLocation (or use a literal like "rack-42")
    asset_tag: ".1.3.6.1.2.1.1.4.0"    # Resolve from sysContact (or use a literal)
    role: "network"
    tenant: "network-ops"              # Bare name, or a map: { name: network-ops, group: infrastructure }
    ip_address:
      description: "SNMP discovered IP"
      role: "management"
      tenant: "network-ops"
      # vrf accepts either a bare name (rd left empty) ...
      # vrf: "management"
      # ... or a map with name + optional rd / tenant / description / comments / tags:
      vrf:
        name: "management"
        rd: "65000:100"
      # Per-address-family overrides (optional): the family-specific VRF
      # wins for that family's addresses, replacing vrf wholesale.
      # vrf_ipv4: "ipv4-vrf"
      # vrf_ipv6: { name: "ipv6-vrf", rd: "65000:6" }
    interface:
      description: "Auto-discovered interface"
      if_type: "other"
    interface_patterns:
      - match: "^(GigabitEthernet|Gi).*"
        type: "1000base-t"
      - match: "^(TenGigE|Te).*"
        type: "10gbase-x-sfpp"
    interface_exclude_patterns:
      - "^tap.*"
      - "^veth.*"
    device:
      description: "SNMP discovered device"
      comments: "Automatically discovered via SNMP"
    vlan:
      tags: ["snmp-discovery"]
      group: "datacenter-01"
      tenant: "network-ops"
  options:
    create_unknown_vlans: true # Default; set false to drop unknown VIDs from interface associations
  lookup_extensions_dir: "/opt/orb/snmp-extensions" # Specifies a directory containing device data yaml files (see below)
scope:
  targets:
    - host: "192.168.1.1/24" # subnet support
    - host: "192.168.2.2-10" # range support
    - host: "10.0.0.1"
      port: 162  # Non-standard SNMP port
      netbox_id: 42
      override_defaults:
        role: "switch"
        tags: ["custom"]
        rack: "R12"                     # Rack placement (see above)
        position: 40                    # position and face: override_defaults only
        face: "front"
        device:
          model: "CCR2004-16G-2S+"     # Hard-override auto-discovered model
          manufacturer: "MikroTik"      # Hard-override auto-discovered manufacturer
          platform: "RouterOS"          # Hard-override auto-discovered platform
    - host: "10.0.0.10"
      port: 161
      authentication:  # Per-target authentication (optional)
        protocol_version: "SNMPv3"
        security_level: "authPriv"
        username: "admin"
        auth_protocol: "SHA"
        auth_passphrase: "${SNMP_AUTH_PASS}"
        priv_protocol: "AES"
        priv_passphrase: "${SNMP_PRIV_PASS}"
  authentication:  # Policy-level authentication (fallback)
    protocol_version: "SNMPv2c"
    community: "public"
```

## Switch stacks / Virtual Chassis

When the target reports 2+ chassis rows in `ENTITY-MIB` (`entPhysicalTable`) with non-empty serials, snmp-discovery emits a NetBox `VirtualChassis` plus one `Device` per stack member, and routes each interface and IP address to the correct member. Detection is vendor-neutral and driven entirely by `entPhysicalClass`, `entPhysicalContainedIn`, and `entPhysicalSerialNum`; no vendor-specific MIB is required. Standalone switches, devices not in stack mode, and members without a serial fall back to the existing single-`Device` path with no change in behaviour.

The same chassis row supplies the standalone device's `serial`. On platforms where `ENTITY-MIB` yields no chassis serial — no `entPhysicalTable` at all, or a chassis row with an empty serial — the serial is read from the vendor's chassis-serial scalar (Juniper `jnxBoxSerialNo`, MikroTik `mtxrSerialNumber`) instead; a populated standard chassis serial always takes priority. See [Device serial](./supported_platforms.md#device-serial).

**Topology patterns detected.** Two valid `ENTITY-MIB` shapes are supported:

| Pattern | Chassis row's `entPhysicalContainedIn` | Used by |
|---|---|---|
| Flat | `0` (chassis rows at the ENTITY-MIB root) | Catalyst 9300/3850 stacks, Aruba CX VSF, Juniper EX/QFX Virtual Chassis, HP/H3C IRF, Huawei iStack, Brocade ICX |
| Wrapped | non-zero, pointing at a `entPhysicalClass = 11` (stack) container | Cisco StackWise Virtual on 9400/9500/9600/etc. |

**Emission shape** (in order):

1. **Master `Device`** — plain (no `vc_position`, no `virtual_chassis` ref). Named `<sysName>` from the SNMP walk; serial taken from the lowest-id chassis row.
2. **`VirtualChassis`** — named `<sysName>`, with `master` set to an inline matcher block of the master Device that carries `vc_position = <master's member id>`.
3. **N − 1 member `Device` entities** — each named from `defaults.stack_member_name_template` (see [Member naming](#member-naming)), carrying `vc_position = <memberID>` and an inline `virtual_chassis` ref pointing to the master's matcher block, without the position. Per-member serial comes from `entPhysicalSerialNum` on the member's chassis row; per-member model comes from `entPhysicalModelName` when populated, unless `defaults` or `override_defaults` sets `device.model` (see [Override precedence](#override-precedence)), in which case the master and every member carry that model.
4. **Interface / IPAddress entities** — routed to the member that physically owns them. Routing uses `entAliasMappingTable` (RFC 6933) when present, then falls back to ifName parsing: Cisco IOS/IOS-XE/NX-OS 3-tuple (`Gi1/0/1`, `Te2/1/0/3`, etc., including short forms `Te`/`Fo`/`Hu`/`Tw`/`Fi`/`Twe`), Junos FPC, Aruba CX numeric, H3C dashed. Subinterface unit suffixes (`Gi2/0/1.100`) strip to the parent before parsing.

**Master position.** The master sits at its member id, as every member does: position 0 on a stack numbered from 0 (Juniper Virtual Chassis), position 1 on one numbered from 1. NetBox puts a new chassis master at position 1, and the plugin then applies the position the master block carries; without it, member 1 of a stack numbered from 0 would be refused for taking the master's position. When the lowest member leaves the stack, the next one becomes the master and asks for its own position, which its NetBox record still holds, so the chassis update is refused until that member returns or its record is removed from the chassis.

<a id="member-naming"></a>**Member naming.** Non-master member names are rendered from `defaults.stack_member_name_template`, which takes two placeholders: `{name}` (the stack name, taken from `sysName`) and `{id}` (the device-reported member id). The default `{name}-{id}` reproduces the naming this backend emitted before the option existed, so setting nothing changes nothing.

Set a template when you pre-create member devices under your own convention, e.g. `{name}-css{id}` to match hand-created `core-sw-css1` / `core-sw-css2`, so discovery **updates** those records instead of creating new ones. NetBox matches a member by `name` + `site` (+ `tenant`) ahead of `virtual_chassis` + `vc_position`, so an aligned name only lands on the pre-created device when its site and tenant already match. There is no numbering offset: the device-reported ids must equal your numbering.

Substitution is single-pass, so a value put in by one placeholder is never itself expanded: a stack whose `sysName` is the literal `{id}` renders as `{id}-2`, not `2-2`. A template that is empty, uses an unknown placeholder, omits `{name}`, leaves an unbalanced brace, or does not vary by `{id}` is **ignored with a warning and the default is used** — the policy is never rejected, and the warning is logged once when the policy loads rather than on every scan. Substitution is textual and single-pass, so a stack whose `sysName` itself looks like a placeholder is treated as data.

**Differences from device-discovery.** The rules and the default are identical, so the same template string is accepted or rejected the same way in both backends, and both render the same name for any stack whose `sysName` does not itself contain a placeholder token. Two differences remain.

First, substitution: device-discovery chains two replacements and so re-expands a substituted value, rendering a stack named `{id}` as `2-2` where this backend renders `{id}-2`. Single-pass is the correct reading, since otherwise a device's own `sysName` can inject a placeholder, so the behaviour is not matched.

Second, and more visible, the *master* is named differently: device-discovery renders every member including the master through the template, while this backend leaves the master named `<sysName>`. For a two-member stack with the default template, device-discovery emits `core-sw-1` / `core-sw-2` and this backend emits `core-sw` / `core-sw-2`. If one physical stack is discovered by both backends, expect the master to differ.

**Member ID derivation.** One scheme is chosen for the whole member set, first usable wins. When `entPhysicalParentRelPos` is populated (`> 0`) and distinct across members it provides the member id directly; otherwise the trailing integer of `entPhysicalName` (`Switch 2`) is used. When neither column can number the members — some stacks report the same position on every chassis row and name them all `Chassis` — the leading number on each chassis's **port descendants** is used, reached by walking `entPhysicalContainedIn` downward (ports are named in the same namespace as `ifName`, e.g. `2/1/24`). That tier is accepted only when every member yields exactly one distinct number, and those numbers are distinct across members and greater than zero; anything else falls through. The final fallback is the ordinal position of the chassis row in the inventory.

Master identity is pinned to the **lowest member id present**, regardless of live role — this is required because the Diode plugin resolves an existing `VirtualChassis` via its `unique_master` matcher, and pinning to the lowest id keeps the master Device stable across live stack-role failovers so re-runs upsert the existing VC instead of creating a new one. The other matcher fields used for VC re-identification (asset_tag, primary_ip4/6, name+site+tenant, and `metadata.source_match`) are carried consistently on both the rich master Device and the inline VC `master` ref.

**When the device contradicts itself.** A signal that is merely absent falls through to the next tier, and the ordinal fallback always yields ids. But a device that reports the *same* position on two chassis rows, or the same trailing number in two names, has asserted something impossible. If no other tier can resolve such a set, the stack is refused rather than guessed: no `VirtualChassis` and no member Devices are emitted, since inventing a numbering would put wrong `vc_position` values and wrong member Device names into NetBox.

The master does still receive a serial in that case, taken from the lowest `entPhysicalIndex` chassis row. Note this is a different ordering from the lowest-member-id rule above, and necessarily so: a refused set has no member ids to pin to, and the row index is the only ordering that does not depend on the disputed numbering. Only the numbering was ambiguous — each chassis row's serial was unambiguous — so refusing the structure while dropping the serial would discard a fact the device reported plainly.

**Member AssetTag is cleared.** Diode's highest-precedence matcher for `dcim.device` is `asset_tag` (unique). The master Device carries the policy `defaults.asset_tag` value if configured; member Devices have it explicitly cleared so multiple members do not collapse onto one NetBox row through a shared asset tag. Master / standalone AssetTag behaviour from `defaults.asset_tag` is unchanged. When the `discover_asset_tags` option is enabled, members instead receive their own per-row `entPhysicalAssetID` values — only the operator-supplied defaults tag is never replicated to members.

**Orphaned member ports.** If a chassis row is dropped because another row has its serial or its member id, but the device still reports ports owned by that member, those interfaces are **skipped with a WARNING** rather than routed to master, as long as two members are left. Routing them to master would silently misattribute member-N ports to a different device — operators see the warning in logs and the missing port in NetBox, not a corrupted port→device mapping. The ports of a member with no row, or with a row that gives no serial, do go on the master: some platforms list a row without a serial for every unit a stack could have, and the ports of those units too. With fewer than two members left the target is sent as one device, with all the ports.

## LAG membership

Link-aggregation membership is read from the standard `IEEE8023-LAG-MIB::dot3adAggPortTable` (`1.2.840.10006.300.43.1.2.1.1`), so it is vendor-neutral. Each row is indexed by the member port's `ifIndex` and names the aggregator by its `ifIndex`; both resolve to interfaces already discovered from `IF-MIB`, and the member's `Interface.lag` is set to the aggregate. `dot3adAggPortAttachedAggID` (the port's current attachment) is used where the agent publishes it; `dot3adAggPortSelectedAggID` stands in on agents that publish only the selection column. A value of `0` means the port is not attached and is ignored. Nothing is created: aggregate interfaces (`ae0`, `Port-channel1`, …) come from the interface walk as before and must be typed `lag` for the reference to be set: reported as `ieee8023adLag` (`ifType` 161), or, under a LAG name such as `Port-channel1` or `bond0`, as an Ethernet port, as `propVirtual` (`ifType` 53) or with an `ifType` that has no mapping (see [LAG names](./interface.md#2-lag-names-speed-and-snmp-iftype)).

**Junos logical units.** On Junos the aggregation port the MIB names is the logical unit (`xe-0/0/0.0`), not the physical port. NetBox does not allow a LAG parent on a virtual interface, so a member that is itself a subinterface is normalised to its physical parent by name — the same derivation used for `Interface.parent` — and the relationship is emitted once on the physical port: `xe-0/0/24.0 → ae120` and `xe-0/0/24.1876 → ae120` both become `xe-0/0/24 → ae120`. Platforms whose members are the physical ports themselves (Cisco, Arista, and most others) are used as-is.

Whether a member is a logical interface is decided on the `ifType` the device reported for it, not on the interface type emitted to NetBox — that type is resolved from the name first, so a name parsing as a unit can be typed virtual whatever its `ifType`. A channelized lane (`1/1/11:1`, `et-0/0/0:0`) is a member in its own right and keeps its own membership; a member the walk carries no `ifType` for is left alone for the same reason. The reference is emitted only on an interface that can carry one. A target typed `virtual` is skipped with a warning, since NetBox would refuse the whole interface, not only the reference; so is a target typed `bridge` or `lag`, which is not a LAG member in practice.

**What is refused, with a warning.** A member or aggregate `ifIndex` that is not in the interface walk; an aggregate the mapper did not type as `lag`, or that `interface_exclude_patterns` leaves out; a virtual member whose physical parent is not in the walk, or whose parent name matches more than one interface on the device (a stack repeating a management-port name per member); a member that resolves to its own aggregate; and a physical port whose units name two different aggregates — that is contradictory, so the port is left without a `lag` rather than picking one. Runs after stack translation, so on a Virtual Chassis both member and aggregate references already name the owning stack member.

## Cables

With `discover_cables: true` the backend reads LLDP-MIB from each target and sends a `Cable` for a link when both devices are targets of the same policy. The option defaults to `false`; with it off, nothing is read and nothing is sent.

A discovered cable is a link LLDP reports between two ports. By default one end's report can be enough; with `cables_require_both_ends: true` both ends must report it. Patch panels, media converters and unmanaged switches between them cannot be seen, so the cables are a first picture of the network for a NetBox that has no cabling yet, not a survey of it.

Reading neighbors is one more SNMP session per device on each run, and a short one for each column that has to be read again. The whole pass is given at most half of the time the crawl has left. Before it, the tables a port is known by are read again when they may have been cut short, each in a session of its own (see [Walking the device](#walking-the-device)), also in at most half of the time left.

**What it needs.**

- LLDP enabled on the link, and both devices in one policy.
- An SNMP view on each device that includes LLDP-MIB (`1.0.8802.1.1.2`). It is outside `1.3.6.1`, so a view of that alone gives interfaces and addresses but no neighbors.
- diode-netbox-plugin v1.14.0 or later.
- Port names that last. On a device that gives port labels in `ifDescr`, set `interface_name_source: ifname` before you turn on `discover_cables`. With `auto`, a port whose label changes, or whose label another port gets or loses, goes by another name from then on, and its old cable stays on the old one (see [Interfaces that share a name](./interface.md#interfaces-that-share-a-name)).
- List each device by an address that only it answers. When two devices answer one address (a gateway address a pair shares, or a cluster's at a failover), a run can read rows of both. So the crawl starts and ends with `sysName`, and the second reads and the neighbor session end with it too. When another device answered the crawl or the neighbor session, or a second read with other rows than the crawl's, the device is sent without cables on that run. Two such devices that give the same `sysName` or none, or an address that is back at the first device before a session ends, cannot be told apart this way, and can get wrong cables.

**What gets a cable.** In short, a cable is sent when:

- the port hears exactly one neighbor;
- the neighbor is a device of the policy, and its chassis ID is a MAC that device gave itself: its own LLDP chassis ID, or the MAC of one of its interfaces;
- its port ID is the name of one of that device's ports. When it is anything else, such as a MAC, a number or an alias, the far end must report the link too;
- no other report puts either port somewhere else.

So set each device's LLDP agent, where it lets you choose, to give a MAC as its chassis ID and interface names as its port IDs. [Supported platforms](./supported_platforms.md#cables) has what some devices send and how to set lldpd. When a neighbor gets no cable, the log says why (see **The log line**), so a dry run shows which devices need a change. A link with LLDP off at one end is heard by neither, and the log says nothing of it.

The cables go out when the policy's reads pause, with no scan or crawl of the policy under way and none started for five seconds. So give `schedule` more time than a whole run takes: when the reads never pause, no cable is sent, and a warning says so. [The rules in full](#the-rules-in-full) are at the end of this section.

**How far to trust it.** LLDP is not authenticated, and a cable is as good as what the devices report:

- With the default, a cable can stand on what one device says it heard: one moved or unplugged after that device was read can be sent where it was, and a device that gives another device's MAC, with that device's name or with none, such as a clone of a virtual appliance, can be taken for it. For the first minute or so after a device or its LLDP process starts, a port that leads to several devices through an unmanaged switch may have heard only one of them, and can get a cable to it. `cables_require_both_ends: true` is the stricter setting, since a link then needs both ends' reports.
- What a device reports is as old as its last read, and the agent does not remove a cable it sent. So the rows of a far device whose ports changed since its last read (a line card moved, ports renumbered after a restart or relabeled, a port split into lanes or lanes joined back) can confirm a link on the port that read had for what the neighbor reports, and the cable is sent there, in either setting.
- Some LLDP agents let an operator set the locally assigned ID to any text: a device whose locally assigned port IDs name other ports (labels that name the port at the far end, for example) can get wrong cables, in either setting.

**What is sent.** The two interfaces, the policy's `defaults.tags` and nothing else, so a status, type or label someone set on the cable in NetBox is kept. An interface is given by its device, name, MAC and type alone, so a cable writes no description, speed, MTU or enabled state to it. The tags mark every cable discovery has seen, and they are also added to a cable someone had already documented between the same two ports: the next read adds the policy's tags to it and keeps its status, type, label and the rest. There is no tag for cables alone: the same tags go on the devices, interfaces, IP addresses, prefixes, VLANs and VRFs the policy sends. A target's `override_defaults` does not change a cable's tags, because a cable belongs to two targets.

**What it keeps.** What each device heard is kept in memory, per policy. Only a device's last read counts: when that one failed, the device is left out until it is read again. Editing the policy or restarting the agent empties it; each cable is then sent again at the first pause after a read that proves it, once the other device has been read. A policy stopped or edited before its reads pause sends none of their cables.

**Ports of a stack.** Each port of a stack goes on the device of its member, which `entAliasMappingTable` or the port's name tells (see [Switch stacks / Virtual Chassis](#switch-stacks--virtual-chassis)). A port whose member nothing tells goes on the stack's own device, the one with the stack's name, which is that of its first member. A cable sent to a port on another member's device would stay there, so a port that may be on the wrong one gets no cable until a read settles it: while a member is out, while a new one joins, or when the device does not serve what tells the member of a port. [The rules in full](#the-rules-in-full) have each case.

- Start or edit a policy while its stacks are complete and answer. The first read of a stack has nothing to compare with, so it can send a cable to the wrong member's device. A few later reads can too; the rules in full name them.
- Nothing needs doing when a member joins, goes out or comes back, unless that gives the stack another first member for good. The cables go out with the first read that settles where the ports are.
- When the `stack ports may be on another member's device` warning keeps coming for a stack that is complete, edit the policy or restart the agent. That can happen after a change that lasts, such as a member removed for good whose name another one takes.
- When another member is the first for good, because the old one was removed or a new one has a lower number, the stack's own name goes to it: delete the old cables of both in NetBox, and the next run adds the new ones.

**What it never does.** It never reads NetBox, moves a cable or removes one. If a port already has a cable to somewhere else, NetBox refuses the new one and keeps the old one; the refusal shows in Diode on every run. So after you move or unplug a cable, delete the old one in NetBox: the next run adds the new one. Sites that model patch panels should expect that refusal for links that run through a panel.

**Devices it leaves out.** A device that gives no `sysName` and has no `netbox_id` or asset tag, and the members of a stack that gives no `sysName`. A device listed twice in the policy with settings that can make NetBox see two devices (a `netbox_id` on one entry only, `emit_device_name: false` on a device known by its asset tag, different sites, or tenants that differ in name or group) is not left out, but a neighbor that leads to it is counted as `device_ambiguous`, and each of its entries logs its own `cables` line. This needs the entries to be told to be one device (see `device_ambiguous` in [the rules in full](#the-rules-in-full)): an entry whose neighbor walk failed, and none of whose sent interfaces carries the chassis MAC, cannot be, and a neighbor can then get a cable to the other entry's device. Without a `netbox_id`, two entries name one device when their device names differ at most in the case of the letters A to Z and their sites, tenants and groups are written alike, since NetBox can hold two sites, tenants or groups whose names differ only in case. Write each site, tenant and group the same way in every entry: Diode can take two spellings for one object (in another case, with accents, or with a space for a hyphen), and two devices of one name under two such spellings are then one device in NetBox, onto which the cables of both are sent.

**The log line.** A read that completes, meaning the device's request was accepted, logs one info line with the message `cables` when the policy's reads pause (see **What gets a cable**), unless the device is one of the two kinds the section leaves out (see above). Each address of an entry logs one line per pause, for its latest read: a later read of that address that fails before the pause leaves none. A read that fails, a read whose neighbor data could not be read at all (the `neighbor data could not be read` warning below), and a read of a policy that is being stopped log no `cables` line. A read that sends no interface with a name, a type and a device Diode can match logs none either, since none of its interfaces can be the end of a cable. A read whose neighbor walk failed still logs one, with nothing sent, since its record is kept and its ports can still be the far end of a cable another read sends. The line carries the crawl's own `policy`, `host`, `port` and `entry`. The backend prints it in text form:

```
time=2026-01-01T00:00:00.000Z level=INFO msg=cables policy=lab host=192.0.2.1 port=161 entry=1 sent=1 one_end=0 no_cable_device_not_found=1
```

The agent's own log carries the same attributes in the agent's log format.

`sent` is the number of cables in the read's request when Diode accepted the request whole, which is not the number applied in NetBox. It is 0 whenever the request failed or Diode reported an error for it, even if Diode accepted part of it. `one_end` is how many of those cables stand on one end's report. Each `no_cable_<reason>` attribute appears only when it occurred in that read, with the number of neighbors it covers (for a neighbor this read hears in several rows on one port, see **Several rows on one port** in [the rules in full](#the-rules-in-full), which also give the exact meaning of each reason). A device whose SNMP view hides LLDP-MIB logs `sent=0` and no reason, as one that hears nothing does.

| Reason | Meaning | What to do |
|---|---|---|
| `several_neighbors` | The port hears more than one neighbor. | Nothing when the port leads to a hub, an unmanaged switch or a virtual switch: the cables behind it cannot be told. When it is one host with two LLDP agents, keep the one that gives a MAC as its chassis ID. After a cable was moved, the next run settles it. |
| `local_port_not_sent` | No cable goes to the port the neighbor was heard on, or nothing tells which port that is. | Nothing for a LAG, a VLAN interface or a port `interface_exclude_patterns` leaves out. On a stack, see **Ports of a stack**. Else have this device's LLDP agent give interface names as port IDs, and see [Supported platforms](./supported_platforms.md#cables). |
| `device_not_found` | The neighbor is no device of the policy, or one that was not read. | Add it to the policy. If it is there, see why its read failed, or do as for `device_not_proven`. Nothing for a phone, or for a device that is not yours. |
| `chassis_id_mismatch` | The neighbor has the name of a device of the policy, but another chassis ID. | When it is another device, give it a name of its own, then add it to the policy: two devices of one name, site and tenant are one device in NetBox. When it is that one and this stays, have its LLDP agent give a MAC as its chassis ID. |
| `device_ambiguous` | More than one device of the policy can be the neighbor. | List each device once, or give its entries the same site, tenant and `netbox_id`. When two devices give the same chassis MAC, as clones do, give each its own. |
| `device_not_proven` | Nothing proves which device the neighbor is. | Have its LLDP agent give a MAC as its chassis ID and its `sysName` as its name, and let SNMP read its LLDP-MIB. |
| `port_not_found` | The neighbor's port ID leads to no port of that device a cable goes to. | Nothing for a port `interface_exclude_patterns` leaves out. On a stack, see **Ports of a stack**. Else have its LLDP agent give interface names as port IDs, and see [Supported platforms](./supported_platforms.md#cables). |
| `port_ambiguous` | The neighbor's port ID leads to more than one port, or its port description names another one. | Have its LLDP agent give interface names as port IDs. When the description of the neighbor's port is the name of another of its ports, change the description. |
| `contradicted` | Another report disagrees: the far port's does not lead back here, or another port's leads to one of the two. | When a cable was moved between two reads, the next run settles it. Else do what the far device's own line asks, or see `several_neighbors`. |
| `port_claimed_twice` | Another link takes one of the two ports too. | As for `contradicted`. |
| `not_confirmed` | The far port hears nothing, and the link needs its report. | Have the far device receive LLDP, and let SNMP read its LLDP-MIB. Or, without `cables_require_both_ends`, have its LLDP agent give interface names as port IDs. |
| `self` | The neighbor is the port itself. | The port is looped. |

At debug level the backend also logs one line per cable sent on one end's word (`cable on one end's word`, with `a_device`, `a_port`, `b_device`, `b_port` and `why`) and one line per neighbor without a cable (`neighbor without a cable`, with `local_port`, `reason`, `chassis_id`, `port_ids` and `system_names`). Look there for the detail behind a counter. The `why` of a one-end cable is `far_port_silent` (the far port hears nothing), `far_device_not_read` (the far device's neighbors were not read) or `far_device_unplaced` (the far device has neighbors it could not place on any of its ports).

**Warnings.** The device is sent in every case below.

| Warning | Meaning | What still happens |
|---|---|---|
| `neighbor walk failed; the device is sent without cables` | The LLDP tables could not be read whole (the device did not answer, or kept answering with an SNMP error status, the walk failed or ended short, tables it had read lost their rows before it ended, a value was of a type SNMP tables do not have, or its time ran out), or another device answered them, one with another `sysName` than the crawl read (see **What it needs**). Or a second read, of an LLDP column that ended early or of the bridge port table a port's number needed, failed or gave other rows (`error` names the table; see [Walking the device](#walking-the-device)). When the SNMP layer logged its own warning for the same failure (`error walking object ID` or `could not connect to host`), that line comes just before this one and belongs to it. | The device's ports can still be the far end of a cable another device reports, when that report gives the MAC of one of the device's interfaces as its chassis ID. |
| `neighbor data could not be read; the device is sent without cables` | What was walked could not be turned into the device's neighbors and ports, or a table its ports are known by may miss rows: a second read of it failed or gave other rows, such as another device's, or an SNMP error status ended it and no table of its MIB gave a row (`error` names the table; see [Walking the device](#walking-the-device)). Or another device answered a part of the crawl: `sysName` was not the same at its end as at its start, or could not be read there (see **What it needs**). | No cable goes out with this read, and the device is left out of matching until its next read. |
| `neighbor table over the row limit; the device is sent without cables` | The device has more than 10,000 LLDP neighbor rows. The neighbor walk reads each column of the LLDP remote table only up to one row past the limit, so `rows` is then one more than `limit`, and, when the table had more rows than that, the SNMP layer's `error walking object ID` line for that table comes just before; otherwise `rows` says how many. It is read as a device whose neighbors were not read. | As for a failed neighbor walk. |
| `stack ports may be on another member's device; no cable is sent on them` | A member of a stack is out, or the read lacks what tells the member of a port (see **Ports of a stack**). `ports` says how many ports that concerns. | The stack's other ports get their cables. When it comes with every read of a stack that is complete, edit the policy or restart the agent. |
| `the policy's reads do not pause; no cable is sent until they do` | In several runs the policy had no five seconds without a scan or crawl under way. `reads` is how often a device was read in that time, and `waiting` how long the first of those reads has waited. It comes once per run. | No cable of the policy goes out before the next pause, and then those of each device's last read. Give `schedule` more time than a whole run takes, its slowest device included, or split the targets over several policies, with both ends of a link in one. |
| `cables not accepted` | The cable request failed, or Diode reported an error for it (`error`, and the number of cables in `cables`). The read's `cables` line has `sent=0`. | The cables are sent again at the pause after the device's next read. |
| `cable step failed; the device was sent without cables` | The cable step itself failed. | As for neighbor data that could not be read. |

**Dry-run mode** writes the cables to its output like any other entity, which gives a preview.

```yaml
config:
  defaults:
    tags: ["discovered"]
  options:
    discover_cables: true
    cables_require_both_ends: false
scope:
  targets:
    - host: "192.0.2.1"
    - host: "192.0.2.2"
  authentication:
    protocol_version: "SNMPv2c"
    community: "public"
```

### The rules in full

This part is the reference for the [Cables](#cables) section: what each check looks at, and when.

**When a cable is sent.** A cable is sent when one port hears exactly one neighbor, the neighbor is a device of the policy and the row proves which one (see **Trust**), and its port is identified. A row that names nothing to look for (no chassis ID, or one that counts as none, and no system name) is no neighbor: it gets no reason and no log line, but the port it was heard on still hears it, so a link on that port gets `several_neighbors`, and a far port that hears only such rows is not silent (`contradicted`).

A row heard on an interface that cannot carry a cable is heard on the parent the interface names on its own device, and on that parent's parent, up to a port: a row heard on a sub-interface of a sub-interface is heard on the port. A way leads nowhere through an interface that is a lane of its parent or names no parent, or one the read did not send, through a parent whose interfaces all give a MAC other than the nearest one given below it on the way, or through an interface whose parents come back to its own name (a loop), whatever other way its parents also take. A copy of an interface whose way leads nowhere adds nothing: the row is heard on the port the other copies lead to, and on no port when none of them leads to one or they lead to different ports. A row heard on a port that its read lists more than once (interfaces of one device under one name, which NetBox keeps as one), or on a sub-interface when the port or an interface on the way to it is listed more than once, is heard on that port for every other check, as any row there is; but that read cannot tell which of them heard it, so it sends no cable from that port, whatever its other rows there say (`local_port_not_sent`).

A port that is not sent, such as one `interface_exclude_patterns` leaves out, counts as one of the device's ports in all these rules, though no cable goes to it. So what it hears counts, and a port ID that is its name or its own LLDP port ID finds it, not another port with a name like it. Its MAC says less: one that it shares with a port that is sent finds that port alone. As a chassis ID, the MAC of any interface that is not sent finds the device only together with the device's name (see **Trust**), though a neighbor that gives it without a name still counts against other links.

By default one end's report is enough when the port ID of the row that proves the link is the far port's name, but not while one of these holds:

- that end's neighbor also names another port;
- the chassis IDs of that neighbor's rows find reads of the far device that do not hold the same devices (counting the reads of the same device as those, see `device_ambiguous`; when no chassis ID finds a read, the reads the system names of its rows find);
- another report in the policy puts either of the two ports somewhere else:
  - another port hears the reporting port;
  - a port with several neighbors hears the far port;
  - another port's neighbor names either of the two while it leads to no single port, names another port too, or leads there only by a port ID that needs the far end's report (see below);
  - rows a device cannot place on any of its own ports name one of the two (a read that has the other port does not count, since that port may be the one hearing it).

The rows of a neighbor name a port when a port ID of one of them finds the port, or leads up to it, in a read of the far device that the chassis ID of one of them finds (or, when that chassis ID finds no read, the system name of one of them, whatever chassis ID that device gave, or, when none of them gives a name, that chassis ID as the MAC of an interface the read does not send), or in a read of the same device as one of those (see `device_ambiguous`), whichever row comes first and in whichever read of the device: rows that give the far device's chassis ID in different forms can find different reads of it. They name it even when they lead to no single port: a description names another port, a port ID finds several ports (it names each of them), the port is found in only one of two reads of the far device, or a chassis ID finds reads that do not hold the same devices, for example. The link is then not sent.

A port ID that is a name is looked up among the ports of the far device and, when it finds none, among its other interfaces. It finds the one whose names match it best, by the rule for a device's own port IDs (see [Supported platforms](./supported_platforms.md#cables)): the `ifName` goes before the `ifDescr`, and a whole name before a short form such as `Gi1/0/1`.

When several LLDP ports of the far device lead to one of its interfaces, a port ID of theirs finds that interface only when it is its whole name or its MAC, and no other of them gives it. So when LLDP lists `Port2` too, a port `PortE2` that the device's SNMP interface table lacks is not taken for it. And a port ID `2` that two LLDP ports give, one as its name and one as its `ifIndex`, finds neither.

A port ID leads up to the port where a row heard on an interface it finds would be heard (see above). A port ID that is a name, and finds no interface as the far device's own LLDP port ID or as a MAC, also leads up to the ports above the interfaces the name names, each taken alone (the ports with that name or, when there are none, the other interfaces with it), or, when the far device sent no interface with that name or none of those it sent leads up to a port (its way leads nowhere, see above, or splits between ports at a name the far device lists both as a port and as a sub-interface of another port), above those of the nearest parent name above it for which that is not so (never through a lane of its parent, and, once a name finds interfaces, only among the interfaces of their devices, so that in a stack's read a sub-interface one member sent leads up to no port of another); a way that splits between sub-interfaces of two ports ends the climb at its name (snmp-discovery takes each parent from the name, so it never sends such a way). So a sub-interface of a sub-interface, sent or not, finds no port but leads up to the port above it, and so does a sub-interface whose way breaks on a parent the far device did not send or on a MAC of its own that its parent does not give. A port ID never sends a link to a port it only leads up to.

A port ID that names no interface as a whole and starts with the name of a bridge or a LAG of the far device, or of one and then the other, each with a slash after it (such as `bridge1/ether2`), is read as the name that follows, among the interfaces of that device.

The far end must report the link too, and a far port that hears nothing gets no cable, when that row identifies the far port in any other way:

- by a MAC (the port's MAC, or one the far device gave as the port's own LLDP port ID) or by a number the far device gave the port as its own LLDP port ID (such as an `ifIndex`), since these lead to a port only through what the far device's last read gave, and the port may since have been renumbered after a restart, split into lanes or joined back from lanes;
- by text someone typed (an interface alias or a port component) that the far device gave as the port's own LLDP port ID;
- by a sub-interface of the far port (a sub-interface finds the far port only when the far device lists that port once under the parent name the sub-interface gives, the sub-interface is not a lane of it, and the two do not give two different MACs; a name the far device did not send finds the port its parent name names, when that is a port; a sub-interface of a sub-interface finds none, sent or not, though it names the port above it).

Set `cables_require_both_ends: true` to ask for both ends.

Text someone typed finds no port on its own: a neighbor's port description, or an alias or port component the far device did not give as the port's own LLDP port ID, is not looked up among the far device's port names, since sites use such text for many things, the name of the port at the far end among them, and do not always change it when a cable moves. An ID a row gives without its subtype is left out, since nothing then tells such text from a name. A description can only stop a cable (see `port_ambiguous` below).

A lane of a breakout or channelized port, named with a colon after the port's name (such as `1/1/49:1`), is a port of its own: its name never leads to the port it was split from.

A read sends only the links its own rows prove, and not as it ends: a read's cables wait until the policy's reads pause, with no scan or crawl of the policy under way and none started for five seconds, and are then decided against every read the policy holds at that moment, so the order in which reads finish decides no cable. A link one end reports goes out with that end's read once the other device has been read, at that pause or an earlier one; a link both ends report goes out with the read of each end whose rows prove it (see **Trust**). Each read's cables go to Diode in a request of their own at the pause, after the device's request was accepted, so a request with cables that fails does not fail the device's run.

**Trust.** LLDP is not authenticated, so a row proves which device it heard only when its chassis ID is a MAC that device gave itself, as its own LLDP chassis ID (given as a MAC) or as the MAC of one of its interfaces, and it gives no system name that no read of the device gave (ignoring case and a domain suffix). The MAC of an interface that is not sent can be that of another device, such as a guest behind a host's port. So unless it is also the device's own LLDP chassis ID or the MAC of an interface that is sent, it counts only in a row that gives the device's name too. For a device that gave no name, the row must not give the name of another device of the policy. A row that gives only its neighbor's name, or a chassis ID that is not a MAC, proves nothing (`device_not_proven`), so a device outside the policy that only shares a name (a factory default, or the same short name in another domain) is not taken for a device of the policy; the read of the other end can still send the link when its own row proves it.

A chassis ID that is empty or the zero MAC (six zero bytes or zero MAC text under the MAC subtype, or zero MAC text with no subtype) counts as none, heard or given, since many devices give it: a row that heard one finds its neighbor by name alone and proves nothing (with no name either, it names nothing: see **When a cable is sent**), and a device that gave one gave no chassis ID.

A MAC proves nothing either when a read of the device gave the very value the row gives, in a form that is not a MAC and with no subtype to tell the two apart (the same subtype, or none on one side), such as the same six bytes without a subtype from a walk that missed it: the MACs of the device's interfaces are then not looked at. The same MAC written another way, such as text where that read gave six bytes, or the very value under another subtype, is looked up among them as usual.

A read sends only the links one of its own rows proves by itself, as if it were the only row: when a port hears one neighbor in several rows of one read, one row must prove the device and find the far port, with the far end's report when that row's port ID needs it, the chassis ID of none of them may find more than one device, and all the rows together must lead to no other port, in any read of the device that the chassis ID of one of them finds or a read of the same device as one of those, and name no other device.

A row whose chassis ID is not a MAC leaves the read's other rows on the port unproven, even one that proves the link by itself: only the text of their chassis IDs agrees, and they may come from two devices.

Another read's rows can confirm a link or hold it back, but never send it: the two ends of a link are read at different times, and the other read may be older than a change it does not show.

A device whose LLDP data was not read is known only by the MACs of its interfaces: a neighbor that gives a chassis MAC that is on none of them gets no cable until that device's LLDP data is read.

A port ID of the locally assigned subtype is taken as a port's name when it matches one, since switches that number their ports send their port numbers that way: a device's own such IDs place its rows on its ports, and such an ID a neighbor heard finds the far port.

A read that lists an interface more than once cannot tell which copy heard a row there: when one copy leads to a port and another leads nowhere (one whose MAC says it is other hardware, for example), the row counts on that port all the same (see **When a cable is sent**), so it can confirm another read's report of that port, even an old one, in either setting.

**Which ports of a stack wait.** A port that may be on the wrong member's device gets no cable:

- **A member is out.** A read knows only the members it finds, and the first of them goes by the stack's own name. So while a member is out, another one can go by its name. The policy keeps the serial number of the chassis each device was. While one of these is missing, no cable is sent on any port of a device whose name now stands for another member's chassis. A chassis no read gave before may be another member too. When it takes the stack's own name with a higher member number than the first member's, no cable is sent on its ports until the next read finds it there again. When its number is one a member had, and the read before still had the first member, it counts as that member's replacement: no cable is sent on its ports until the first member is back.
- **Nothing tells the port's member.** When an earlier read had the port on another device than the stack's own, as when the table was not served this time, no cable is sent on it. Then none is sent on a new port of that kind either, one that the read before did not give. The same goes for a new port when the read tells the member of no port at all and the one before it did.
- **The port is named for another member**, as `FiftyGigE2/1/0/3` is for member 2. Some stacks list a port in the table only while an optic is in it. So when the table lists ports of the stack, one that it lacks may only be empty, and goes to its member's device with an optic. Some switches list the ports of members that are not there, and such a port goes to its member's device when that one joins. No cable is sent on either, unless two reads in a row hear a neighbor on it and have it on the stack's own device for the same reason. A switch alone shows that a member is not there when the table lists its own ports, or when its inventory has a chassis without a serial number in that member's place.
- **The port is new, and named for a member the read does not list**, such as `Gi2/0/1` on a switch alone that shows neither. A read can find the ports of a member that joins without its chassis. So a cable is sent on such a port from the second read in a row that gives it. The slots of a modular switch and extension modules can give their ports such names too.

A read in which the second case applies does not count as one of two in a row. The first case logs the `stack ports may be on another member's device` warning, and so does the second when an earlier read had one of the ports on another device. In all four, a neighbor heard on such a port counts as `local_port_not_sent`, and one that names it from the other end as `port_not_found`. The cables go out with the first read that settles where the port is. Nothing is held back until a read tells the member of a port of the stack: before that, all its ports are on the stack's own device.

Some reads can still send a cable to the wrong member's device. One is the first read of a stack, which has nothing to compare with, so start or edit a policy while its stacks are complete and answer. The others are two reads in a row that find a new member only in part, a read of a switch alone that listed a member's ports before it joined and showed neither of the above, and a read of the far end of a management port that has just moved to another member with the active role.

What an earlier read told is kept, so after a change that lasts, ports can stay without cables until the policy is edited or the agent restarts. That is so when a member is removed for good and another takes its name, as happens with the first one, when one switch replaces a stack and keeps its name, and when the device no longer serves what told the member of a port. The warning then comes with every read.

**The reasons.** Each `no_cable_<reason>` of the log line, in full:

- `several_neighbors`: The port hears more than one neighbor, counting rows that name nothing (see **When a cable is sent**).
- `local_port_not_sent`: The neighbor was heard on a port no cable goes to: one the device gives no name, which is sent as `unknown`, one that is not sent or that the device gives no `ifType` (for a device read under two entries, one such read is enough), one that may be on the wrong device of its stack (see **Which ports of a stack wait**), or one that may go by another name on another run (see [Walking the device](#walking-the-device)). What such a port hears still counts when other links are checked. Or the neighbor was heard on a port that leads to no interface that was sent and can carry a cable (only an Ethernet port can, see [Supported platforms](./supported_platforms.md#cables)), or to several sent under one name (or to a sub-interface of those, or through an interface listed more than once on the way to the port), or through copies of an interface that lead to different ports, since this read cannot tell which of them heard it; this read then sends no cable from that port. A row the read cannot place on a port of its own gets it too, for example when that port's own LLDP port ID is a MAC that more than one interface of the device holds, counting those that can carry a cable or are of no known type, whether the read sent them or not (an exclude pattern keeps a port out of what is sent, not out of the walk). The rows it heard on the port itself get this reason too when the link passed every other check, before every reason of this read's own rows: `device_not_proven`, `not_confirmed` for this read's own row, `device_ambiguous` and `port_ambiguous` when this read's rows lead elsewhere than the two reads' rows together, and the reasons for several rows on one port (see **When a cable is sent**).
- `device_not_found`: No device of the policy answers to the neighbor. The MAC of an interface that is not sent finds none without the device's name (see **Trust**).
- `chassis_id_mismatch`: The neighbor's name matches only devices that reported a different chassis ID. A chassis ID that is the zero MAC counts as none (see **Trust**).
- `device_ambiguous`: More than one device of the policy answers to the neighbor. For a device read under two entries, also given when this read's rows lead to another device than the two reads' rows together, as when the two reads give the neighbor's chassis ID in different forms (`local_port_not_sent` comes first when the read cannot tell which interface heard one of its rows on the port). A chassis ID can find reads of the far device that do not hold the same devices, such as two reads of a stack taken before and after a member left it. A link whose far port hears nothing gets it too, before `contradicted` and `not_confirmed`, when the chassis IDs of the rows on the port, in any read of this device, find reads that do not hold the same devices, or, when none of them finds a read, the system names of the rows do, whatever chassis ID those devices gave (see **When a cable is sent**). Reads that are of the same device count together: two reads that gave the same chassis ID, or chassis IDs that could be the same MAC (such as six bytes without a subtype, or MAC text under any subtype); a read that gave no chassis MAC and sends an interface with the MAC the other's chassis ID could be (another entry or read of the device whose neighbor walk failed or missed the chassis subtype); or two reads that hold a device in common (a stack read before and after a member left), directly or through other reads. Ports that share a MAC do not make two reads of one device: the units of a firewall pair share theirs. Nor does the zero MAC, in any form: many devices give it.
- `device_not_proven`: The link passed every other check, but this read's rows do not prove the device: no row gives a chassis ID that is a MAC the device gave itself (its own LLDP chassis ID, given as a MAC, or the MAC of one of its interfaces), a row of this read on the port gives a chassis ID that is not a MAC, a read of the device gave the very value of a row's chassis ID in a form that is not a MAC, with no subtype to tell them apart (see **Trust**), or the read's rows there give a system name that no read of the device gave (for a device that gave no name, the name of another device of the policy). `local_port_not_sent` comes first when the read cannot tell which interface heard one of its rows on the port. Another read whose own row proves the link may still send its cable.
- `port_not_found`: No port of the far device answers to the neighbor's port ID, or no cable goes to the one that does (see `local_port_not_sent`). A port description finds no port, and neither does an alias or port component the far device did not give as the port's own LLDP port ID, or any port ID that does not tell which of the far device's LLDP ports it is (see **When a cable is sent**).
- `port_ambiguous`: The neighbor's port could be more than one port of the far device (a port ID that finds no port can still lead up to another, see **When a cable is sent**), or its port ID found a port through what the far device's last read gave for it (its own LLDP port ID for the port, or the port's MAC) while its description names interfaces of the far device none of which is the port found or leads up to it (the interfaces its text finds as a name or, when it finds none, those its parent's name finds, never further up, since a description is free text such as an address or a host name; an interface that names a parent counts even when it leads up to no port, such as a sub-interface that gives a MAC other than its port's, but one that names no parent and cannot carry a cable, such as a LAG, does not), the port the found lane was split from, or a lane of one of the far device's ports that the last read did not have. A description that is a name of the port found stops nothing, even when another interface has it too. Own port IDs and port MACs are as old as the far device's last read: some devices renumber their ports after a restart, and a port may have been split into lanes, or lanes joined back, since. For a far device read under two entries, also given when its port ID finds the port in only some of the reads of it that the neighbor's chassis ID finds, or, when that chassis ID finds none, its system names (counting only devices that gave no chassis ID of their own, when the neighbor gave one): a read of the same device that these do not find need not have the port. For a device read under two entries, also given when this read's rows lead to another port of the far device than the two reads' rows together (`local_port_not_sent` comes first when the read cannot tell which interface heard one of its rows on the port). A link whose far port hears nothing gets it too, before `contradicted` and `not_confirmed`, when the rows on the port, in any read of this device, also name another port (see **When a cable is sent**).
- `contradicted`: The far port's own report does not lead back to this port: it hears several neighbors or only rows that name nothing (see **When a cable is sent**), or one that leads to another port, to another device or to none, or to no single port of this device (one it names only by text someone typed, for example); or it hears nothing while another report puts this port or the far port somewhere else.
- `port_claimed_twice`: Another link also takes one of the link's ports. A link takes its two ports when it passed the checks on its far end and its far port, whether it is sent or held back because it too is claimed twice or because no read's own row proves it. A link whose far port hears nothing and that another report puts elsewhere (`contradicted`) still takes the far port when its row finds that port by name, since the near end's word may be right. A link that fails those checks otherwise takes neither: one whose far port hears nothing while its row needs the far end's report, one whose far port hears something else, or one whose neighbor leads to no single port. A report that needs the far end's word still puts its far port elsewhere for any other link to that port whose far port hears nothing (`contradicted`, see **When a cable is sent**).
- `not_confirmed`: The far port hears nothing, and the link needs its report: either `cables_require_both_ends` is on, or the port ID of the row that proves the link is not the far port's name: a MAC, a number or text someone typed that the far device gave the port as its own LLDP port ID, or a sub-interface that finds the far port (see **When a cable is sent**). `device_ambiguous`, `port_ambiguous` and `contradicted` come first when they hold, and, for this read's own row, `local_port_not_sent` when the read cannot tell which interface heard one of its rows on the port.
- `self`: The neighbor leads back to the port it was heard on.

**Several rows on one port.** Rows on one port are one neighbor when their chassis IDs are the same, directly or through the chassis ID of another of those rows, whatever order they come in. Rows without a chassis ID are one neighbor when two reads of this device each give one with the same system name, port ID (its subtype included, a NUL that ends its text left out; a port ID that is empty or the zero MAC, as six zero bytes or zero MAC text under the MAC subtype, counts as none) and port description, byte for byte; one read that gives such a row twice hears two neighbors. When a link passed every other check, but this read hears its neighbor in several rows on one port and they do not send it, the reason is the first of these that holds (a link that fails another check gives that check's reason, such as `port_claimed_twice`, or `not_confirmed` when the row that finds the far port needs the far end's report and the far port hears nothing):

- `local_port_not_sent`: the read cannot tell which interface heard one of the rows (see **When a cable is sent**).
- `device_not_proven`: the chassis ID of one of the rows is not a MAC.
- `device_ambiguous`: the chassis ID of one of them finds reads that do not hold the same devices, or, when that chassis ID finds no read, its system name does among the devices that gave no chassis ID of their own; either way, the reads of the same device as those it finds count with them, whatever chassis ID they gave (see `device_ambiguous`).
- When a row proves the device and finds the far port by itself: `port_ambiguous` if the rows together, with all their port IDs, lead to another port, or to several, or their descriptions stop the find as `port_ambiguous` above says, in a read of the far device that the chassis ID of one of them finds or a read of the same device as one of those, and else `device_not_proven` if they give a system name the device cannot have (see **Trust**).
- `port_ambiguous`: a row that proves the device cannot settle the port by itself, for a cause `port_ambiguous` above gives.
- `port_not_found`: a row proves the device, even if a row that proves nothing finds a port.
- `device_not_proven`: no row proves the device.

## VRFs

When the `discover_vrfs` policy option is enabled (defaults to `false`), snmp-discovery walks the device's VRF MIB tables and emits a NetBox `VRF` entity per VRF, attached to the `IPAddress` entities of the VRF's member interfaces (membership is matched by `ifIndex`, so no name canonicalization is involved). With the option off, the VRF table columns are not walked at all — zero additional SNMP load.

**MIB tiers.** Four sources are tried in order until one yields VRFs:

1. **MPLS-L3VPN-STD-MIB** (RFC 4382) — the standards path (`mplsL3VpnVrfTable` for names + route distinguishers, `mplsL3VpnIfConfTable` for membership). Implemented by Cisco IOS/IOS-XE/IOS-XR, Juniper, Nokia, Huawei, and others.
2. **MPLS-VPN-MIB** (the pre-standard experimental arc) — same table shapes; common on older Cisco IOS.
3. **CISCO-VRF-MIB** — VRF-lite platforms without the MPLS feature MIBs. No route distinguisher is available on this tier.
4. **JUNIPER-VPN-MIB** `jnxVpnIfTable` — membership only, for Junos platforms that answer the standard VRF table but not the standard membership table (some EX switches). Only `bgpIpVpn` rows are read: the same table lists L2 circuits, L2 VPNs and VPLS instances, which are not VRFs. Rows are joined to the standard VRF by exact name, and the last index component is the member `ifIndex`.

A tier that exposes VRF names but no membership (split-arc agents) merges membership from the lower tiers; lower tiers never introduce additional VRF names on their own.

**Limitation — routing instances that are not VPNs.** Every one of these tables models BGP/MPLS VPNs. A routing instance configured as something else, such as a Junos `instance-type virtual-router`, has no route distinguisher and appears in none of them, so it is not emitted as a VRF and the addresses on its interfaces carry no VRF reference, whatever the interface type. The device publishes nothing over SNMP that could supply it. On platforms where this matters, device-discovery reads routing instances generally over NETCONF and is the complete source for that association; the two backends can run against the same device.

**Precedence.** A discovered VRF wins over the `defaults.ip_address.vrf` / `vrf_ipv4` / `vrf_ipv6` settings for member interfaces' addresses; every other address keeps the configured defaults. The device's primary IP reference is kept consistent with its underlying IP address entity, so NetBox (where IP identity is address + VRF) never sees the same address in two VRF contexts.

**Route distinguishers.** Both the RFC 4382 8-byte binary encoding (type 0/1/2) and the display-string form some agents return are decoded to the canonical `ASN:nn` / `IP:nn` text. Unset or undecodable RDs stay off the wire entirely, so the VRF matches NetBox records whose RD is empty — the same caveat as device-discovery applies: if a VRF with the same name already exists in NetBox **with** an RD while the device reports none, the first cycle creates a separate RD-less VRF record.

**Limitation — VRF-scoped addresses.** Some platforms only expose VRF-scoped IP addresses through SNMPv3 contexts or `community@vrf` conventions; snmp-discovery walks the standard IP-MIB tables in the default context and attaches VRFs to whatever addresses are visible there. Addresses hidden behind per-VRF contexts are not discovered (same as before this feature); per-context walking is a possible follow-up.


## Prefixes

Prefix entities are derived from the discovered IP addresses — the network of each address/prefix-length — exactly as device-discovery does. One `Prefix` is emitted per unique (network, VRF) pair per target. **This is on by default** (`emit_prefixes: true`); set `emit_prefixes: false` in the policy options to opt out. Set `emit_ip_addresses: false` as well to send neither IP addresses nor prefixes, for example when they are planned in NetBox; VRFs are still sent when `discover_vrfs` is `true`.

- **VRF**: a prefix whose addresses were attached to a discovered VRF (see [VRFs](#vrfs)) carries that VRF; everything else resolves from `defaults.prefix.vrf` / `vrf_ipv4` / `vrf_ipv6` (independent of the `ip_address` knobs).
- **Scope**: explicit `defaults.prefix.scope_site` / `scope_location` always win; with `propagate_defaults_to_prefix_scope: true` and no explicit scope, `defaults.site` / `defaults.location` cascade in. A `location` read from an OID does not cascade; the prefix takes the site. A `netbox_id` target with no site sends no scope that rests on the placeholder site (see `netbox_id`).
- **Safety guards**: zero-length networks (agent-quirk `0.0.0.0` masks) and IPv4-mapped IPv6 addresses never derive prefixes.
- **Host prefixes and IPv6 link-locals are not derived by default**: an IPv4 `/32` or IPv6 `/128` "prefix" only restates the address, which is already emitted as an `IPAddress` entity, and an `fe80::` prefix is per-link rather than globally meaningful. Both are skipped. For a host prefix the `IPAddress` entity is untouched, so the address stays documented — only the derived `Prefix` is dropped. An IPv6 link-local address is not sent by default either (see below). IPv4 link-local (`169.254.0.0/16`) and the loopback net (`127.0.0.0/8`) are ordinary networks by mask and are still derived.
- **Opting back in to host prefixes**: set `emit_host_prefixes: true` to derive `/32` and `/128` prefixes again, for example when loopback `/32`s are deliberately tracked as prefixes in NetBox. Note its default (`false`) is the opposite of `emit_prefixes` (`true`). The opt-in covers host prefixes only: IPv6 link-local prefixes stay suppressed even with it enabled, including an `fe80::…/128` address, which is a link-local that happens to carry host length rather than a loopback worth tracking.
- **Where an address's prefix comes from**: `ipAdEntNetMask` for an IPv4 address in the legacy `ipAddrTable`, and the `ipAddressPrefix` pointer into `ipAddressPrefixTable` for a row in the modern `ipAddressTable`. A prefix is used only when the device actually reported it: a netmask that is not a contiguous run of ones is refused, as is an all-zero mask (the agent quirk for "no mask configured", which 31 walks in the LibreNMS corpus report) and a pointer whose address family, interface or network disagrees with the row it sits on. Where nothing usable is reported, the address falls back to host length (`/32` or `/128`).
- **When a device fills in both tables**: only one row per address is emitted, and the surviving row takes the reported prefix from the one dropped. Roughly one device in six that implements `ipAddressTable` returns a null `ipAddressPrefix` pointer for every row, so without this its addresses would all be emitted as `/32` even though its `ipAddrTable` carried the real netmask.
- **IPv6 fallback**: where the modern table reports no usable prefix, the deprecated `IPV6-MIB` `ipv6AddrPfxLength` is read if the device answers it. It is believed only when neither current table resolved a prefix, and only where its interface index agrees with the address's own binding, since it is indexed per interface and one address may appear on several. Where the address has no binding to check against, the rows describing it must agree on the length or none is used. Most devices reporting IPv6 do not implement it; Junos is the common case that does. Addresses it lists that `ipAddressTable` omits (typically link-locals) are not emitted, since the table describes prefixes rather than addresses.
- **Data-quality note**: an agent that reports no usable prefix for an address leaves it at host length. With the default settings those addresses derive no prefix, per the rule above, so a missing prefix table costs prefix coverage rather than filling IPAM with host routes. Enabling `emit_host_prefixes` on such a target will produce a host prefix for every address it reports, which is usually not what you want.
- **Addresses in `0.0.0.0/8` are not emitted**: the range is reserved as "this network" (RFC 1122, RFC 6890) and is not a usable interface address, but some agents publish one, for example a VLAN interface's ifIndex written as an address (100000 as `0.1.134.160`). This applies to both `ipAddrTable` and `ipAddressTable`, and a dropped address derives no prefix. An address already created in NetBox by an earlier version stays there, since discovery does not delete, so remove it once by hand.
- **IPv6 link-local addresses are not emitted by default**: an address in `fe80::/10`, judged on the address whatever its mask, is only unique on its own link, while Diode matches an IP address by its address and VRF, so every interface reporting it would point at one NetBox IP address. A link-local reported as a scoped `ipv6z` row is skipped whatever the option, since those rows are never read; the option covers agents that list it as a plain IPv6 row, as many Linux-based agents do. Set `emit_ipv6_link_local_addresses: true` to send them; no prefix is derived from them either way. IPv4 link-local addresses (`169.254.0.0/16`) are still sent. While they are not sent, an interface whose only addresses are link-locals is sent on its own, with all its fields, where it used to ride nested in an address with fewer. Link-local addresses that an earlier version sent stay in NetBox, since discovery does not delete, so remove them once by hand, for example by filtering IP addresses on the parent prefix `fe80::/10` and the devices this policy discovers.
- **VLAN association (`emit_prefix_vlan`)**: when set to `svi-name`, a derived prefix carries the VLAN of the SVI-style interface the contributing address lives on, so an address on `Vlan10` associates its prefix with VLAN 10. Defaults to `off`. Any unrecognized value normalizes to `off` rather than erroring, so a typo disables the feature instead of writing a guess into NetBox.
- **Where the VLAN names come from**: the Q-BRIDGE `dot1qVlanStaticTable` and vendor catalogs such as Huawei's, plus the VTP VLAN table (`CISCO-VTP-MIB::vtpVlanName`) on Cisco devices only. A VID that two VTP management domains name differently is treated as uncorroborated and gets no association: those are different Layer 2 domains, and an SVI naming the VID does not say which one it means. With `emit_prefixes` on and `emit_prefix_vlan: svi-name`, every VTP row is also emitted as a VLAN, reserved VLANs such as 1002-1005 included, so an SVI can find its VLAN even when no port references it. Otherwise, VTP names only name VLANs that other tables report or interfaces reference.

- **Which interface names qualify**: case-insensitively, an optional leading `interface`, one of `vlan-interface`, `vlan id`, `vlanif`, `vlan`, `svi`, `vl`, an optional separator, and a VLAN ID in 1-4094 with leading zeros stripped. So `Vlan10`, `VLAN ID 0051` and `Interface vlan30` all qualify. These are the names the device reports, before `vlan_interface_name_prefix` renames anything. Any name containing a dot is rejected, because the number after the dot is a subinterface index rather than reliably a VLAN ID. On any vendor, an interface also qualifies when its `ifIndex` is 100000 + VID − 1, its `ifName` and `ifDescr` are both exactly the VID, and its `ifType` is `propVirtual` (53): the layout Eltex MES 21xx/23xx, most Cisco small-business and some UniFi switches use for their VLAN interfaces. A bare number qualifies nowhere else. Switches that report `vlan` in `ifDescr` instead (SGE2010, Dell PowerConnect 2824, Alcatel OmniStack LS) do not qualify, even with `interface_name_source: ifname` and `vlan_interface_name_prefix` set.
- **The VLAN must be configured on the device**: only a VLAN the device's own VLAN tables report is attached, named or not: a name row, a `dot1qVlanStaticTable` row status, or a vendor catalog row such as Huawei's. A configured VLAN the device leaves unnamed is emitted under the placeholder name `VLAN<vid>`, and the prefix points at that same VLAN, so the association sends no name that discovery was not already sending. With `create_unknown_vlans` off, such a VLAN is not emitted, so nothing attaches. A VID known only from an interface's VLAN membership (a PVID, a port mask, `dot1qVlanCurrentTable` or a Cisco trunk's VLAN bitmaps) does not qualify for SVI-to-prefix association: this path never stubs a VLAN, and a miss is left unassociated.
- **Unanimity, and what it cannot cover**: an interface is named by both `ifName` and `ifDescr`, and when both parse to a VLAN id they must agree, or the interface contributes nothing. A prefix is then tagged only when every contributing address resolves to the same VLAN. Any disagreement, or a contributing address with no resolvable VLAN, leaves it untagged, and that is logged only when at least one address actually proposed a VLAN. It cannot span devices: if two devices report the same network through different VLANs, the last to report wins.
- **The association cannot be retracted**: the Diode reconciler never diffs a field the payload omits, so a VLAN written onto a prefix cannot later be cleared by discovery, and a manual correction in NetBox is overwritten on the next poll that still finds a unanimous VLAN. This is why the option defaults to `off`.

## Modules / ModuleBays

When the `discover_modules` policy option is enabled, snmp-discovery emits NetBox `Module` and `ModuleBay` entities for each chassis slot reported in `ENTITY-MIB` `entPhysicalTable` (and, in `full` mode, for each transceiver sub-bay). Discovery is **vendor-neutral**: rows are selected by `entPhysicalClass` alone — `chassis(3)` anchors the device, `container(5)` rows become module bays, `module(9)` rows become modules — with PID-prefix classification used only to split modules into `supervisor` / `linecard` / `transceiver` / `psu` / `fan` types. There are two exceptions: the built-in port module of fixed-configuration Cisco switches, described below, and a transceiver nested inside another module whose part number has no optic prefix, which is recognised from its Cisco vendor type or its cage (see the PID classifier on the [supported platforms page](./supported_platforms.md#modules--modulebays)). Any vendor that populates `entPhysicalTable` per ENTITY-MIB (RFC 6933) is supported; see the [supported platforms page](./supported_platforms.md#modules--modulebays) for the list known-tested. The option defaults to `off` so existing operators see zero behaviour change unless they explicitly opt in.

**Three modes:**

| `discover_modules` | What gets emitted |
|---|---|
| `off` *(default)* | No module / module-bay entities. Existing behaviour. |
| `linecards` | One `ModuleBay` + `Module` per chassis slot (line cards, supervisors). PSU and fan modules are recognised by the PID classifier so they label correctly in metrics, but are **never** emitted as `Module` entities — useful when operators care about the slot inventory but not power/cooling FRUs. Transceiver sub-bays are skipped. |
| `full` | `linecards` plus one extra `ModuleBay` + `Module` for every transceiver sub-bay reported by the device. Interfaces are linked to the optic or line module holding them when the device populates `entAliasMappingTable` (RFC 6933); see [Interface.Module routing](#modules--modulebays). A port holding a transceiver is [typed as a cage](./interface.md#ports-holding-a-transceiver), such as `10gbase-x-sfpp` rather than `10gbase-t`. |

**Module type names.** A module's type is named by the first of these that gives a value:

1. The module row's `entPhysicalModelName`.
2. A `modules:` entry in a `lookup_extensions_dir` file for the row's `entPhysicalVendorType` (see [Module names](#module-names-modules)).
3. On Comware devices (`sysObjectID` under `1.3.6.1.4.1.25506`), the part number that ends the row's `entPhysicalDescr`, such as `JC614A` in `HP A10500 Main Processing Unit JC614A`. Only a last word shaped like an HPE part number is taken.
4. The row's `entPhysicalVendorType`, which is usually an OID, and finally `Unknown`.

**Emission order** (standalone modular chassis): `Device` → all `ModuleBay` + `Module` entries → `Interface` / `IPAddress` entries. The order matters because each interface entity may reference the module installed in its bay; emitting modules first lets the Diode reconciler resolve `Interface.module` against the just-created module.

**Virtual-chassis-of-modular** (e.g. Cisco StackWise Virtual on Catalyst 9500 / 9600, Catalyst 9300 stack with FRU uplink modules). When a VC member is itself a modular chassis, modules and bays are dispatched per member via the `ChassisInventory.Members` map: each `Module` / `ModuleBay` carries `device=` set to the member that physically owns the slot, and the `Module.module_bay` reference points at that member's bay. Master identity follows the same lowest-member-id pinning as the VC envelope itself. The emission order becomes: `Device(master)` → `VirtualChassis` → `Device(non-master members)` → all `ModuleBay` + `Module` per member → `Interface` / `IPAddress` per member.

**Empty bays.** A `container(5)` row with no `module(9)` child (an Aruba CX 8400 pattern, where empty line-card slots still surface as containers) is emitted as a bare `ModuleBay` with no installed Module. This faithfully captures the physical chassis surface so operators see populated *and* empty slots in NetBox.

**Chassis-rooted modules.** On fixed-FRU switches where a `module(9)` row's `entPhysicalContainedIn` chain leads directly to the `chassis(3)` row without an intermediate `container(5)` bay, snmp-discovery synthesises a `ModuleBay` named `Slot <ParentRelPos>` derived from the module's own `entPhysicalParentRelPos`. The module is then installed in the synthesised bay, keeping the `Device → ModuleBay → Module` shape uniform regardless of how the vendor models its inventory tree.

**Built-in port modules.** A fixed-configuration Cisco switch (`sysObjectID` under `1.3.6.1.4.1.9`) publishes a `module(9)` row for its own ports, with no model name and no serial: `Switch 1 - WS-C2960X-48FPS-L - Fixed Module 0` on a model that stacks, `WS-C3560-48TS - Fixed Module 0` on one that does not. That row is the switch rather than a part, so it is not emitted: its ports are linked to no module apart from a transceiver they hold, and transceivers keep their own bays. A row of that shape that reports a model name or a serial is still emitted.

A module that an earlier version created for such a row stays in NetBox, in its `Slot N` bay and with the ports still linked to it, since discovery never deletes. NetBox deletes a module's interfaces along with the module, and deleting the bay deletes the module, so unlink the interfaces first (bulk-edit their module to none) and only then delete the module or its bay. The module type, typically named after an OID or `Unknown`, can be deleted once no module uses it.

**Interface.Module routing.** In `full` mode an interface is linked to a module through `entAliasMappingTable`, which maps entity rows to `ifIndex`; without it no interface is linked. A row that is itself an emitted module, such as a transceiver, links its interface to that module, and any other row, such as an access port, to the nearest emitted module that contains it. When several rows map to one `ifIndex`, the interface is linked only if their modules lie on one containment chain, and then to the most specific one, so an optic wins over the line card holding its cage. Rows in unrelated modules, such as the management port of each stack member, leave the interface with no module rather than a guessed one. The reference is populated through a bay matcher (Device + Serial + `ModuleBay{Name, Position, Device}`) so the Diode reconciler resolves to the standalone Module already emitted in the same payload, rather than creating a duplicate inline.

**Current sub-bay rendering trade-off (transient).** In `full` mode the transceiver sub-bay is emitted device-rooted — i.e. without a `module=parent_linecard` link. As a result, NetBox renders the transceiver sub-bay at chassis level (alongside the line-card slot bays) instead of visually nested under its parent line card. The transceiver `Module` itself is still installed in the sub-bay correctly via `Module.module_bay`, so per-port optic visibility works as expected; only the bay-under-linecard hierarchy is lost. The link is dropped because, in the current per-entity reconciler, attaching `module=parent_linecard` on a sub-bay causes the parent Module to be re-created from inside the sub-bay's changeset and conflicts at apply with the line card already created by the prior top-level Module entity. The link will be restored once the reconciler resolves nested parent-module refs against committed sibling entities in a single ingest call.

**Metrics.** Three OTLP counters cover module discovery operationally: `modules_emitted{vendor,type}`, `module_bays_emitted{vendor}`, and `modules_dropped{reason}` (e.g. PSU/fan filtered from `linecards`, malformed row, missing parent). PSU and fan rows count in `modules_dropped` rather than `modules_emitted` even though their PIDs are recognised by the classifier.

**Supported vendors.** Module discovery works on any vendor that populates `entPhysicalTable` per RFC 6933 — see the [supported platforms page](./supported_platforms.md#modules--modulebays) for the platforms known-tested in v1.

## Walking the device

Rows an agent returns out of index order are kept: some agents serve a
Q-BRIDGE or BRIDGE-MIB table with a later index before an earlier one, which
no operator can correct from this side, so the walk does not require
increasing OIDs. Two bounds stand in for the ordering check, and each ends
the table with the rows collected before it, kept and logged as a warning: an
agent delivering an OID it already delivered, and a table reaching 500,000
rows. A table the walk cannot finish for any other reason, the device going
silent or answering with something other than SNMP, fails the target, as it
always did. An SNMP error status ends a table without failing it. The policy's
`timeout` bounds the whole walk: once it expires, the walk stops at the next
row and the target fails.

With `discover_cables` on, the tables a port's name, type, MAC and stack member
come from must be whole, or its cable could go to another port and stay there. A
request answered with an SNMP error status is therefore sent again, up to
`retries` times, and a table it still ends is logged as a warning. The status
`noSuchName` is how SNMPv1 ends a MIB, and a proxy may pass it on from such an agent
under a later version: there it ends the table, without a warning, when it comes
every time. When the process that serves a MIB leaves the agent, its tables end early
with no error at all. So a table of these is read again after the walk, in a session
of its own, when it lacks the last row the others of its MIB have, or when an error or
a row given before ended it and none of the others ended as it should. In a
stack the table that maps its parts to its interfaces (`entAliasMappingTable`)
always is. Of a MIB that gave these tables no rows only the first is, and none
is when an error ended one of them. When the walk has rows of another table of
that MIB, that one is read again before it and after it, to tell whether the
process is there. Many devices have no ENTITY-MIB: they get one more short
session on every run. The same rows twice are what the device has, so an agent
that ends a table at a repeated row every time keeps its cables, though not on a
port that then lacks its `ifType` or a row that could name it (see below). A
second read that gets to that last row gives the rows the walk missed, and the
device is sent with them. So a device whose interfaces come and go all the time,
as sessions do on an access router, keeps its cables too. This needs rows in
each table of the MIB, no error that ended one, a table that did not end at a
repeated row, no row that changed between the two reads, and the same `sysName`
after both. In any other case the device is sent without cables on that run.

An interface that comes up or goes away during the walk can have a row in only one
of `ifDescr` and `ifName`. When the other one could name it (see
`interface_name_source`), the name it has on that run may not be its own, and no
cable is sent on it. With `auto`, none is sent on the interfaces it shares that
name with either, since those go by `ifName` only when each of them has one. Where
no interface has a row in both, the device lists its ports in one of the two, and
they get their cables.

The neighbor session reads the device's own LLDP chassis ID, its ports and its
neighbors a column at a time. When the process that serves LLDP leaves the agent
for a moment, the column being read ends early, and those after it have no rows
until the process is back. So a column that does not get to the last row of its
table is read again, once. Here too the same rows twice are what the device has,
and a second read that gets to that last row gives the rows the first one missed.
In any other case the device is sent without cables on that run. Of a table
without a row only the first column is read again. So a device with LLDP that hears
no neighbor, does not list its own ports, or leaves out one of the columns read of
its neighbors gets one more short session for each of these on every run. A device
that gives no LLDP row at all is read as one without LLDP.

LLDP can number ports by bridge port, and only `dot1dBasePortIfIndex` tells which
interface that is. Few devices need it, since LLDP gives an ID for each port too,
and most name an interface or give its MAC. When the ID of a port that hears a
neighbor does not, its number can place it, if the device's ports show how to read
one (see [supported platforms](./supported_platforms.md#cables)). A row that table
lost could then put the neighbor on another interface. So when it has no row for one
of the LLDP ports, and a port that hears a neighbor may go by its number, it is read
again after the neighbors, and the device is sent without cables on that run when the
rows are others. A port may go by its number too when its ID is a MAC, short for a
name, or a name with neither a letter nor a dot, such as `1/1`, since the interface
found can turn out to be a VLAN interface. That does not matter where each ID finds the
interface that has the LLDP port number as its index, as on many Linux servers. When the
table never has that row, for instance because the port is a member of a LAG or a
management port, the device gets this one more short session on every run. The table is
not read again where a lost row could only leave the neighbor without a cable. Nor is it
when it has a row for each LLDP port: a table that lost only rows of other ports can then
be taken for one that lists just the LLDP ports.

A stack cannot be told from a single device when its ENTITY-MIB is away both times
the agent reads what tells its members, as it is when it is gone from before the walk
until after it. That run sends all its interfaces on one device, and their cables too,
unless an earlier read of the policy had them on others (see [Cables](#cables),
**Ports of a stack**). In the same way, without its BRIDGE-MIB from before the walk
until after it, a device that numbers its LLDP ports by bridge port can look like one
that uses the interface index.

A request that gets no usable answer, either none within `snmp_timeout` or
one that cannot be decoded or authenticated, is sent again, up to `retries`
times, so one lost datagram does not fail the target. An answer to any of
the copies counts, so one request waits up to
`snmp_timeout` × (`retries` + 1) in all, or until the policy's `timeout`
expires if that comes first, and a device that never answers fails after
that long. With a wrong community, or a wrong SNMPv3 user or key at
`authNoPriv` or `authPriv`, the first request that carries the credentials is
sent `retries` + 1 times before the target fails, and the device rejects each
one. A wrong community gets no answer, so the target fails with
`request timeout`; SNMPv3 fails sooner, with an authentication error, when
the device reports each rejection.

A target that fails with `request timeout (after N retries)`, where N is
`retries`, got no usable answer to any of the N + 1 copies of one request:
they were lost, the device ignored them, as it does with a wrong community,
or it stopped answering for a while. The copies go out `snmp_timeout` apart,
so the last leaves `snmp_timeout` × `retries` after the first. If `snmpwalk`
with the policy's credentials works against the device from the agent's
host, raise `retries`, `snmp_timeout` or both until that span outlasts the
silence, and keep the total wait well under the policy's `timeout`, raising
`timeout` if needed. For the same span, more retries with a shorter
`snmp_timeout` resend a lost copy sooner, while a longer `snmp_timeout` sends
fewer copies into a silence but makes each lost copy cost that long.
For example, `snmp_timeout: 15` with `retries: 5` spreads 6 copies over 75
seconds and waits up to 90 seconds for one request, so set `timeout` well
above its default of 120 seconds.

A crawl sends one request at a time, so every lost copy adds its
`snmp_timeout` to the crawl, and every silence adds its length or more. A
device that often loses requests or goes silent can then run out of the
policy's `timeout` without any one request failing, and the target fails
with `context deadline exceeded`. Raise `timeout` until the crawl fits: a
shorter `snmp_timeout` makes each lost copy cost less, and more retries keep
the span.

## Device Model Lookup

The `lookup_extensions_dir` config option points to a directory of YAML files that map SNMP `sysObjectID` OIDs to human-readable device model names. Without these files, snmp-discovery would ingest raw OIDs (for example `.1.3.6.1.4.1.9.1.489`) instead of recognizable model names (for example `catalyst2955C12`).

Where NetBox Data Exchange (NDX) catalogs a model unambiguously, the bundled entry is that NDX device type's model, so the device binds to the type imported from NDX instead of creating a new one: `.1.3.6.1.4.1.9.1.2874` is `Catalyst 9300-48H`, not the MIB name `ciscoCat930048H`. Any other model keeps its existing name, usually the vendor's MIB name: one NDX does not catalog, and one a `sysObjectID` cannot tell from another NDX type (an AP from an IAP, a chassis family from its sizes, a hardware revision). When NDX lists the same hardware once per operating system (Extreme's `5520-48W` and `FabricEngine-5520-48W`), each operating system's `sysObjectID` names its own type.

For some product lines the device's own chassis row names the model better than the lookup does. Cisco (`sysObjectID` under enterprise 9), HP ProCurve and ArubaOS-Switch (11.2.3.7), Palo Alto Networks (25461), Arista (30065) and Aruba CX (47196) report the orderable part number in `entPhysicalModelName` (for example `WS-C2960X-48FPD-L`), which is what curated device types, such as those in the NetBox device-type library, record. So do FortiGate, FortiWiFi and FortiGate Rugged (12356.101.1), spelled with underscores (`FGT_60F`, `FGR_60F_3G4G`), which snmp-discovery rewrites into Fortinet's orderable form (`FG-60F`, `FGR-60F-3G4G`), and the D-Link switch families recorded so far (DGS-1510, DGS-3000, DGS-3420, DGS-3620 and DGS-3627, under 171.10.137, 171.10.141, 171.10.133, 171.10.119, 171.10.118 and 171.10.70). Virtual FortiGates, which report their platform rather than hardware, and the FortiGate 6000F, 7000E and 7000F chassis systems, whose one `sysObjectID` stands for every chassis size, keep the lookup name. A standalone device of those product lines is typed after its chassis row, as every stack member already is, so the same hardware gets one device type whether it is stacked or not. Other product lines, including Aruba wireless (14823), Comware (25506), other HP products and other D-Link families, keep the lookup name, as does any standalone device whose chassis row reports no usable model. Some catalogs record the part number as a device type's `part_number` rather than its model (for example model `FortiGate 60F`, part number `FG-60F`); Diode binds a device to such a type with diode-netbox-plugin 1.18.0 or later. An entry you add to `lookup_extensions_dir` that changes or adds a model wins over the chassis row for a standalone device; an unchanged copy of a bundled entry does not.

A curated set of vendor lookup files ships with the orb-agent and orb-discovery images (see [SNMP Discovery — Supported Platforms](./supported_platforms.md)), and `lookup_extensions_dir` only needs to be set when you want to add extra files or override the bundled ones.

### File format

Lookup files must have a `.yaml` or `.yml` extension and contain a `devices`, `manufacturers` or `modules` section. The `devices` section is keyed by OID (note the leading `.`):

```yaml
devices:
  .1.3.6.1.4.1.9.1.1215: ciscoMwr2941DCA
  .1.3.6.1.4.1.9.1.489: catalyst2955C12
  .1.3.6.1.4.1.9.1.2101: ciscoASR92024TZM
```

### Overriding or extending coverage

To add your own OIDs or override a bundled file:

1. Identify the `sysObjectID` for your equipment (typically in vendor MIB files).
2. Create a YAML file in the format above with OIDs prefixed by `.`.
3. Drop the file into the directory referenced by `lookup_extensions_dir`.

The bundled files are always loaded, so the directory only needs the entries you add or change. To start from a bundled file, copy just that one:

```sh
git clone https://github.com/netboxlabs/orb-agent.git
cp orb-agent/orb-discovery/snmp-discovery/data/lookup_extensions/cisco.yaml /opt/orb/snmp-extensions/
```

When snmp-discovery encounters a device, it reads the device's `sysObjectID`, searches the YAML files in `lookup_extensions_dir` for a match, and falls back to the raw OID when no match is found.

### Module names (`modules:`)

A lookup file can also carry a `modules:` section that names the module type for an `entPhysicalVendorType` OID. Use it for modules that report no `entPhysicalModelName` and whose type would otherwise be named after the OID:

```yaml
modules:
  .1.3.6.1.4.1.25506.3.1.9.4.673: JC614A
  .1.3.6.1.4.1.25506.3.1.9.4.680: JC623A
```

An entry applies only to a module that reports no model name of its own, because one vendor type often stands for several models. An entry for `0.0`, the null vendor type that unrelated rows share, is ignored. Module names are read from `lookup_extensions_dir` only; no bundled file carries them.

### Dynamic model resolution (shared sysObjectID)

Some vendors return the same `sysObjectID` for every model in their catalog (for example MikroTik uses `.1.3.6.1.4.1.14988.1` across RouterOS devices), so a single static mapping cannot distinguish the actual model. The `devices:` map accepts OID references as values: instead of a literal model name, use an OID string (format `.1.3.6.1...`) that points to another OID already in the SNMP walk. At discovery time, snmp-discovery dereferences the walked value for that OID and uses it as the model name.

```yaml
devices:
  .1.3.6.1.4.1.14988.1: .1.3.6.1.2.1.1.1.0   # MikroTik: resolve model from sysDescr
  .1.3.6.1.4.1.14988.2: mikrotikSwOSSwitch   # Static literal (unchanged behavior)
```

No extra SNMP traffic is generated — the referenced OID must already be collected by the policy's walk set. `sysDescr` (`.1.3.6.1.2.1.1.1.0`) is always walked. If the referenced OID is missing or empty for a given device, snmp-discovery falls back to using the raw `sysObjectID`. The bundled `mikrotik.yaml` keeps the historical static `mikrotikRouter` model string by default for backward compatibility; operators who want per-device MikroTik model names can opt in by adding the override above to their `lookup_extensions_dir`.

## Default values from SNMP OIDs

Selected `defaults` fields accept either a literal value or an SNMP OID reference of the form `.1.3.6.1.…`. When the configured value matches the SNMP OID syntax (rooted at `.1.3.6.1.`), snmp-discovery dereferences the walked value at discovery time and uses that as the field value. Anything else is treated as a literal — including dotted-decimal literals such as `"3.14.159"` (a room number) or `"10.0.0.1"`, which do not start with the standard SNMP Internet prefix.

| Defaults field | OID-reference supported? |
|---|---|
| `defaults.location` | yes |
| `defaults.asset_tag` | yes |
| other `defaults.*` fields | not yet — literal only |

Any OID in the **device-system-group walked snapshot** is a valid reference target. The full list available today:

| OID | Name | Type | Typical use |
|---|---|---|---|
| `.1.3.6.1.2.1.1.1.0` | `sysDescr` | free text (often long) | Rarely useful as `location`/`asset_tag` because values commonly exceed NetBox's 100-char `Location.name` / 50-char `asset_tag` limits. |
| `.1.3.6.1.2.1.1.2.0` | `sysObjectID` | OID string (e.g. `.1.3.6.1.4.1.9.1.1234`) | Not a useful default source on its own. |
| `.1.3.6.1.2.1.1.4.0` | `sysContact` | free text | Some operators repurpose this as an inventory identifier — point `defaults.asset_tag` at it. |
| `.1.3.6.1.2.1.1.5.0` | `sysName` | free text | Device hostname — point `defaults.asset_tag` at it when hostname doubles as the inventory tag. |
| `.1.3.6.1.2.1.1.6.0` | `sysLocation` | free text | Physical location free-text per RFC 3418 — point `defaults.location` at it. |

OIDs walked under **other** mapping groups — most notably ENTITY-MIB rows such as `entPhysicalSerialNum` (`.1.3.6.1.2.1.47.1.1.1.1.11.<row>`) — are **not** reachable: the mapping framework groups walked PDUs per-`Map()` call, and `defaults.location`/`defaults.asset_tag` resolution runs against the device-system-group snapshot only.

```yaml
defaults:
  site: "datacenter-01"
  location: ".1.3.6.1.2.1.1.6.0"     # Use sysLocation
  asset_tag: ".1.3.6.1.2.1.1.4.0"    # Use sysContact (note: sysContact is RFC 3418 contact info,
                                       # not an asset tag by default — only opt in if your
                                       # operators have repurposed it for inventory tracking)
```

Resolution rules:

- The OID-reference syntax matches `^\.1\.3\.6\.1\.(\d+\.)+\d+$`; everything else stays a literal.
- The leading dot is mandatory: `.1.3.6.1.…`. A value without it (e.g. `1.3.6.1.2.1.1.6.0`) is treated as a literal and used verbatim — it will not be dereferenced.
- A configured OID reference whose walked value is missing or empty leaves the field unset for that device — no fallback to a literal.
- `propagate_defaults_to_prefix_scope` does not cascade a `defaults.location` read from an OID into derived prefixes: its value is each device's own, while a prefix such as a management subnet can be shared by devices in different locations. Without an explicit `defaults.prefix.scope_*`, those prefixes are scoped to `defaults.site`.
- `defaults.asset_tag` is capped at NetBox's 50-character limit; longer resolved values are warn-logged and skipped (rather than truncated) to avoid silent asset-tag uniqueness collisions.
- `defaults.location` resolved via an OID reference will create (or match) a NetBox `Location` object named after the resolved string, scoped to `defaults.site`. Free-text `sysLocation` values can therefore produce messy Location objects (`"Front Door"`, vendor defaults, etc.) — curate your fleet before enabling this in production. Resolved values longer than NetBox's 100-char `Location.name` limit will be rejected at upsert time.

`entPhysicalAssetID` (ENTITY-MIB `.1.3.6.1.2.1.47.1.1.1.1.15`) is the standards-aligned asset-tag source, but it is a table column requiring chassis-row selection (`entPhysicalClass = chassis(3)`). It is not yet reachable from this `defaults.asset_tag` mechanism and is tracked as a follow-up.

### Manufacturer overrides

Manufacturers are derived from the Private Enterprise Number (PEN) segment of `sysObjectID` against a mechanically generated IANA catalog, which produces strings such as `ciscoSystems` or `Aruba a Hewlett Packard Enterprise company`. For NetBox deployments that already hold `Cisco Systems` / `Aruba` `Manufacturer` objects, any lookup-extension YAML file may also include a `manufacturers:` block keyed by IANA PEN:

```yaml
manufacturers:
  9: Cisco Systems       # PEN 9 (Cisco)
  14823: Aruba           # PEN 14823 (Aruba/HPE)
devices:
  .1.3.6.1.4.1.9.1.2495: c9300-48p
```

Overrides are layered — a value from `lookup_extensions_dir` wins over a value from the bundled files, which wins over the raw IANA name. The built-in `manufacturers.yaml` remains IANA-sourced; renames are strictly opt-in via lookup-extension files.

Cumulus Linux reports its own enterprise number, 40310, on every switch it runs on, whoever built the hardware. On those switches the agent also reads the chassis row's `entPhysicalMfgName` (`.1.3.6.1.2.1.47.1.1.1.1.12`), walked only when `sysObjectID` is under `1.3.6.1.4.1.40310`. When the value starts with Mellanox or NVIDIA, the manufacturer is `NVIDIA`, and so is the platform. Any other value, a blank one, or more than one chassis row keeps the IANA name. A manufacturer set in `defaults` or `override_defaults`, or a `manufacturers:` entry for 40310 in `lookup_extensions_dir`, wins over the chassis row. A platform set in the defaults keeps its name, under the `NVIDIA` manufacturer.

NetBox matches a platform by manufacturer and name, so a device whose manufacturer changes this way, or with the bundled rename of enterprise 33049 to `NVIDIA`, moves to a new platform and new device and module types under `NVIDIA` on its next run, even when the platform name is pinned. Config contexts and config templates assigned to the old platform stop applying to it. The old platforms, types and manufacturer stay in NetBox. Remove by hand only the ones no device uses any more: on a fleet that also runs Cumulus Linux on other makers' switches, the `Cumulus Networks inc` rows are still in use. A manufacturer can't be deleted while platforms or types still use it.

### Override precedence

When multiple sources can supply a device's `manufacturer`, `model`, or `platform`, the highest-priority non-empty value wins:

1. Per-target `override_defaults.device.{model,manufacturer,platform}`, then the policy's `defaults.device.{model,manufacturer,platform}` (hard overrides). A model set here is carried by a stack's master and every member, and chassis rows never replace it. On a device that answers no `sysObjectID`, a model and manufacturer set here together are its device type.
2. User `lookup_extensions_dir/*.yaml` (`manufacturers:` and `devices:` including dynamic refs). For the model, only an entry that changes or adds one counts, and a stack member's own chassis model (level 3) still wins over it, as it always has.
3. The chassis row: its `entPhysicalModelName` for the model, and on Cumulus Linux its `entPhysicalMfgName` for the manufacturer. Every stack member takes any non-empty `entPhysicalModelName` as its model. A standalone device of the product lines listed in [Device Model Lookup](#device-model-lookup) takes it unless it is empty, a placeholder, unprintable or over-long, or the device reports more than one chassis row, including rows refused as ambiguous or reporting no serial. A sole chassis row with no serial still names the model. On a Cumulus Linux switch, the sole chassis row's `entPhysicalMfgName` decides whether the manufacturer is `NVIDIA` (see [Manufacturer overrides](#manufacturer-overrides)); it outranks the bundled files but not a `manufacturers:` entry of your own.
4. Bundled `lookup_extensions/*.yaml` (`manufacturers:` and `devices:`)
5. Raw IANA manufacturer name / raw `sysObjectID` model
