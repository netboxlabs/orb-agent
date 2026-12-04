# SNMP Discovery - Interface Type Matching

The SNMP discovery backend uses an intelligent **six-tier priority system** to automatically determine interface types. This system provides zero-configuration support for common network equipment while allowing fine-grained customization through user-defined patterns.

## Deferred Type Resolution

SNMP discovery implements **deferred type resolution** to handle the fact that SNMP walks return OIDs in numeric order. Typically, the interface type OID (`.1.3.6.1.2.1.2.2.1.3`) comes before the interface name OID (`.1.3.6.1.2.1.2.2.1.2`) in SNMP walks, which would prevent pattern matching from working correctly.

To solve this, the SNMP mapper:
1. Stores the raw SNMP `ifType` value during field processing
2. Collects all interface fields (name, speed, MAC address, etc.)
3. Resolves the final interface type **after all fields are collected**
4. This ensures the interface name is always available for pattern matching

This approach ensures pattern matching works correctly regardless of SNMP OID ordering.

## Priority Order

Interface types are determined using the following priority order (first match wins):

### 0. Subinterface Detection (Highest Priority - Structural)
- Subinterfaces are identified by name patterns containing `.` or `:` separators
- A dot-separated name is assigned type `virtual` whatever its `ifType`, since
  some SNMP agents report a unit with the `ifType` of the port it runs on.
- ifName is the device's own name for the interface, while ifDescr is free
  text that can carry a dot from a firmware version or a description. So a
  dot in a name taken from ifDescr is set aside when ifName disputes it:
  ifName is present, is not the `unknown` placeholder, does not look
  descriptive (see below), and has no dot, while `ifType` is Ethernet or has
  an entry in the [ifType mapping](#snmp-iftype-mappings). The interface
  keeps its name and goes on to the tiers below; an Ethernet `ifType` with no
  usable speed ends at the built-in patterns or the default type. A dot in
  ifName itself, including a name taken from ifName, is never set aside.
- Such an interface is typed `virtual` after all when the interface its name
  points to as its parent is on the device, excluded or not.
- A colon-separated name is assigned type `virtual` only when `ifType` is
  missing or logical; channelized lanes and similar ports keep their `ifType`
  (see [Interface type of colon-named ports](./supported_platforms.md#interface--vlan-associations))
- Parent interface tracking is performed in a post-processing phase
- A name typed `virtual` here takes precedence over ALL other matching methods
- **Descriptive-ifDescr short-circuit**: Tier 0 does **not** fire on names
  that look like labeled-field descriptions (names containing the
  `": "` substring — Dell PowerConnect's `Unit: 1 Slot: 0 Port: 1
  Gigabit - Level` is the canonical example). Those bypass Tier 0
  entirely and are typed via Tier 2 (`ifType`) or Tier 3 (built-in
  patterns) instead. Whitespace **inside** the parent part of a real
  subinterface name is fine — Extreme SLX `Port-channel 1.100` and
  Dell FTOS `TenGigabitEthernet 0/0.100` are still classified as
  subinterfaces of `Port-channel 1` / `TenGigabitEthernet 0/0`.

### 1. User-Defined Patterns (Highest Priority for Non-Subinterfaces)
- Patterns configured in `defaults.interface_patterns` are checked first
- If ANY user pattern matches, the most specific (longest) user match is used
- User patterns ALWAYS take priority over all other methods

### 2. SNMP ifType Mapping
- If no user pattern matches, the SNMP `ifType` value is mapped to NetBox interface types
- Standard IANA interface types are automatically converted (e.g., `ethernetCsmacd(6)` → `1000base-t`)
- See [SNMP ifType Mappings](#snmp-iftype-mappings) below for full mapping table

### 3. Built-In Patterns
- If SNMP ifType is unknown or generic, built-in vendor patterns are checked
- Provides zero-configuration support for common network equipment (Cisco, Juniper, Arista, Nokia, etc.)
- Most specific (longest) built-in match is used

### 4. Speed-Based Detection
- If no patterns match and SNMP ifType is unknown, interface speed (from SNMP `ifSpeed` or `ifHighSpeed`) is used
- Only applies when speed data is present and greater than 0
- Maps speeds from 100 Mbps to 800G to appropriate interface types

### 5. Default Fallback (Lowest Priority)
- If nothing else matches, uses `defaults.interface.if_type`
- Defaults to `other` if not specified

## Interface Name Selection

The source for `Interface.Name` is controlled by the
`interface_name_source` policy option, which is one of `auto` (default),
`ifname`, or `ifdescr`. In every mode, the chosen source falls back to
the other field when its primary value is empty for an interface, so an
interface is never left without a name from an available source.

### `auto` (default)

snmp-discovery reads ifDescr (`.1.3.6.1.2.1.2.2.1.2`) as the primary
source for `Interface.Name` and falls back to ifName
(`.1.3.6.1.2.1.31.1.1.1.1`) when ifDescr is unavailable. Additionally,
when ifDescr looks like a description (contains the substring `": "` —
for example Dell PowerConnect's `Unit: 1 Slot: 0 Port: 1 Gigabit -
Level`) AND ifName looks like a canonical interface name (no `": "`
substring), snmp-discovery uses ifName. Single-space canonical names
that do **not** contain `": "` (e.g. Dell FTOS
`TenGigabitEthernet 0/0`, Extreme SLX `Port-channel 1`) are kept
as-is. The detection rule is generic — no per-vendor configuration
is required.

### `ifname` / `ifdescr`

When set to `ifname`, `Interface.Name` is taken from ifName
(`.1.3.6.1.2.1.31.1.1.1.1`), falling back to ifDescr when ifName is
empty. When set to `ifdescr`, the name is taken from ifDescr — even when
it looks like a hardware description — falling back to ifName when
ifDescr is empty. `ifAlias` continues to populate the interface
**description** in all modes; it is never used as the name.

> ⚠️ **Changing `interface_name_source` on an existing deployment renames
> interfaces.** The interface name is NetBox's interface match key, so a
> later discovery run will create new interfaces under the new names
> alongside the existing ones until the old entries are reconciled or
> removed. Choose the source before first discovery where practical.

### Interfaces that share a name

NetBox matches an interface on its device and name, so interfaces sent under
one name become one NetBox interface. Its description is whichever was written
last, and the addresses of all of them land on it. Some devices give many
interfaces the same ifDescr, such as `Loopback interface` on every loopback,
or the port's label where the device reports it in ifDescr.

With `auto`, when two or more interfaces of a target would be sent under one
name, each of them is named by its ifName instead, provided that:
- every one of them has an ifName that is valid UTF-8 and is not `unknown`;
- no other interface of the target has one of those ifNames as its name, even
  in another case;
- no exclusion pattern matches the name they share, so interfaces excluded by
  that name stay excluded.

When the ifNames of two such sets meet, both keep their shared names.
Names are compared as they are sent, after `vlan_interface_name_prefix`.
Names that differ only in case do not merge, since NetBox keeps them apart.
The names are chosen before a stack is split into member devices, so on a
stack every member's interfaces count, and interfaces that share a name on
different members are named by ifName too.

When interfaces of one device are still sent under one name, for example when
their ifNames repeat too, when the device gives them neither an ifDescr nor an
ifName so each is sent as `unknown`, or with `ifname` or `ifdescr`, each run
logs a warning naming the device and the name.

**What changes.**
- Exclusion patterns, interface type patterns and
  `vlan_interface_name_prefix` see the ifName.
- Only the interfaces whose name repeats take their ifName, so a device that
  reports port labels in ifDescr can send `port12` beside `Uplink to core`.
  On such a device, set `interface_name_source: ifname`.
- The name depends on the repeat: a device with one loopback sends
  `Loopback interface`, and adding a second loopback sends both by ifName.

> ⚠️ **Upgrading renames these interfaces.** The addresses move to the
> interfaces sent by ifName, and the NetBox interfaces under the old name stay
> until you delete them. An interface type pattern written for the shared name
> no longer matches them.

### VLAN interfaces named by their VLAN ID

Cisco small-business switches (Catalyst 1200/1300, CBS, SG and SX series), Eltex MES 21xx and 23xx, and some UniFi switches name each VLAN interface by its bare VLAN ID, so VLAN 5's interface reaches NetBox as `5`. Set `defaults.vlan_interface_name_prefix` to send it as the prefix followed by the VLAN ID instead:

```yaml
config:
  defaults:
    vlan_interface_name_prefix: "Vlan"     # 5 -> Vlan5
scope:
  targets:
    - host: 192.0.2.10
      override_defaults:
        vlan_interface_name_prefix: "vlan " # 5 -> vlan 5
  authentication:
    protocol_version: SNMPv2c
    community: public
```

**Which interfaces.** An interface is renamed only when all of these hold:
- its ifIndex is 100000 + VID − 1, with the VID in 1-4094;
- its ifType is `propVirtual` (53);
- the name this backend would otherwise send, after `interface_name_source`, is exactly the VID.

Every other interface keeps its name. Some switches of the same family (SGE2010, Dell PowerConnect 2824, Alcatel OmniStack LS) report the VID only in ifName and `vlan` in ifDescr. On those, set `interface_name_source: ifname` as well: `auto` takes the ifName only while two or more VLAN interfaces share `vlan` (see [Interfaces that share a name](#interfaces-that-share-a-name)), so a switch with one VLAN interface would send `vlan`. A Linksys LGS318P also carries its management address on an interface `1` at ifIndex 300000, which is not a VLAN interface and keeps its name.

**Choosing the prefix.** Match what NetBox already holds for the device, including case and spaces, since the name is NetBox's match key:
- The NetBox device-type library names the VLAN 1 interface `Vlan1` on the Catalyst 1300 and most CBS types, and `vlan 1` or `vlan1` on SG-series types. Check the type you use.
- When the device type defines that interface, a matching prefix makes the discovered interface bind to it rather than sit beside it.

The prefix starts with a letter and holds only ASCII letters, `-` and `_`, in words joined by single spaces. It may end in one space and is at most 60 characters. Anything else is refused when the policy is loaded.

- **Quoting:** quote a prefix that ends in a space. YAML drops an unquoted trailing space, which would send `vlan5` rather than `vlan 5`.
- **Overrides:** a target's `override_defaults` can change the prefix but not remove it. To keep some targets on the bare names, set the prefix per target rather than in the policy's `defaults`.

**What changes.**
- Exclusion patterns and interface type patterns see the new name.
- `emit_prefix_vlan` reads the names the device reports, so the prefix does not change which addresses associate a VLAN. On the switches above that report `vlan` in ifDescr, a renamed interface does not associate one. An address on an interface left out of a run (below) carries no VLAN that run.
- **Missing ifType:** when a walk returns a VLAN interface without its ifType, the interface is left out of that run and its address is sent without an interface, so NetBox keeps what it has.
- **Name collision:** when the new name equals another interface's name on the device, ignoring case, the VLAN interface is left out with a warning. On a stack, every member's interfaces count.
- **Prefix unset:** each run logs how many such interfaces it found.

> ⚠️ **Setting, changing or removing the prefix renames interfaces**, like
> `interface_name_source`. Diode cannot tell these interfaces apart by MAC
> (they share one), so a new name creates a new NetBox interface, the
> address moves to it, and the old interface stays. To switch without
> leftovers:
> 1. Stop every policy that discovers the device.
> 2. Rename its VLAN interfaces in NetBox to exactly the new names.
> 3. Set the prefix and resume.
>
> Alternatively, set the prefix and delete the old interfaces after the
> next run. Deleting an interface also deletes anything attached to it,
> such as addresses added by hand, so check them first. Use this path
> when NetBox already has an interface with the new name, from a
> device-type template or an earlier manual rename: the rename in step 2
> would fail on it, while the prefix binds to it.

device-discovery names these interfaces from the switch CLI (`vlan 5` on Cisco small business, `vlan5` on UniFi). Discover a device with one backend: the two backends also name its ports differently.

## Subinterface Detection and Parent Tracking

SNMP discovery automatically detects subinterfaces based on naming conventions and tracks parent-child relationships.

### What are Subinterfaces?

Subinterfaces are logical interfaces created on top of physical interfaces, commonly used for:
- VLAN tagging (802.1Q)
- Multiple L3 networks on one physical interface
- Traffic segregation and policy enforcement

### Detection Mechanism

Subinterfaces are identified by the presence of dot (`.`) or colon (`:`) separators in the interface name:
- `GigabitEthernet0/0.100` → parent: `GigabitEthernet0/0`, subinterface: `.100`
- `eth0.50` → parent: `eth0`, subinterface: `.50`
- `ge-0/0/0:0` → parent: `ge-0/0/0`, subinterface: `:0`

The separator must appear between non-empty parent and child parts. Interface names ending with separators (e.g., `eth0.`) or starting with separators (e.g., `.100`) are not considered subinterfaces.

### Supported Vendor Formats

| Vendor | Format | Example | Parent |
|--------|--------|---------|--------|
| Cisco IOS/IOS-XE | `Interface.subint` | `GigabitEthernet0/0.100` | `GigabitEthernet0/0` |
| Cisco IOS-XR | `Interface.subint` | `TenGigE0/0/0/0.200` | `TenGigE0/0/0/0` |
| Juniper | `interface:unit` | `ge-0/0/0:0` | `ge-0/0/0` |
| Arista | `Ethernet.subint` | `Ethernet1.100` | `Ethernet1` |
| Nokia SR OS | `ethernet.subint` | `ethernet-1/1/1.50` | `ethernet-1/1/1` |
| Linux | `interface.vlan` | `eth0.100` | `eth0` |

### Descriptive ifDescr Vendors

Some vendors publish a verbose hardware description in ifDescr instead of
a CLI-style identifier. snmp-discovery detects this (ifDescr contains
the `": "` substring) and uses ifName as the `Interface.Name`.

| Vendor / device class | ifDescr example | ifName | Resulting `Interface.Name` |
|-----------------------|-----------------|--------|----------------------------|
| Dell PowerConnect (N1548, N2048, similar N-series) | `Unit: 1 Slot: 0 Port: 1 Gigabit - Level` | `Gi1/0/1` | `Gi1/0/1` |
| Lancom L-COSsx (XS5110F, XS5116QF — 10G/25G aggregation) | `Unit: 1 Slot: 0 Port: 1 10G - Level` | `1/0/1` | `1/0/1` |
| Ubiquiti EdgeSwitch (ES-24-250W, US-8-V2) | `Slot: 0 Port: 1 Gigabit - Level` | `0/1` | `0/1` |
| Ubiquiti UISP Fiber OLT | `Slot: 0 Port: 1 10G - Level` | `0/1` | `0/1` |
| Hirschmann / Belden (MS4128 — industrial Ethernet) | `Module: 1 Port: 1 - 1 Gbit` | `1/1/1` | `1/1/1` |
| Ciena Waveserver | `Ciena Waveserver-Ai, R1.5.1: Console Management port` | `Console` | `Console` |

The rule is generic — any vendor whose ifDescr contains a `": "`
label and exposes a clean ifName benefits automatically.

Vendors whose ifDescr contains whitespace but **no** `": "` substring
(Dell FTOS `TenGigabitEthernet 0/0`, Extreme SLX `Port-channel 1`)
keep their ifDescr as the canonical name.

### Two-Phase Processing

Subinterface resolution uses a two-phase approach to handle SNMP discovery ordering issues:

**Phase 1: Mapping (During SNMP Walk)**
- All interfaces are discovered and mapped
- Subinterfaces are assigned type `virtual` by Tier 0, except a dotted name taken from ifDescr that ifName disputes, which the tiers below type
- Parent relationships are NOT resolved yet (parent names may not exist in registry)

**Phase 2: Post-Processing (After All Interfaces Discovered)**
- `ResolveSubinterfaceParents()` is called after mapping completes
- A disputed dotted name whose parent is on the device, excluded or not, is typed `virtual` first, before any parent is assigned
- Parent interface names are extracted from subinterface names
- Parent interfaces are looked up by name in the entity registry
- If parent is found, a reference is stored in the subinterface entity
- If parent is not found (orphan), the subinterface keeps the type Phase 1 gave it

This two-phase approach is critical because SNMP walks return interfaces in arbitrary order - subinterfaces are often discovered BEFORE their parent interfaces.

### Parent Interface Tracking

When a parent interface is found, the subinterface entity stores a reference:

```go
subinterface.Parent = &diode.Interface{
    Name: parent.Name,
    Type: parent.Type,
}
```

This reference can be used by downstream systems to understand interface hierarchy and relationships.

### Orphan Handling

If a parent interface is not found (e.g., parent administratively down, filtered, or not discoverable via SNMP):
- The subinterface keeps the type Phase 1 gave it: `virtual`, or for a disputed dotted name the type the tiers below Tier 0 give
- A parent removed by `interface_exclude_patterns` is still on the device: a disputed dotted name pointing to it is typed `virtual`, without a parent reference
- No parent reference is set (`Parent` field is `nil`)
- No errors are raised
- The subinterface is still included in discovery results

This graceful handling ensures discovery continues successfully even when parent interfaces are missing.

> **A parent that leaves the walk.** Discovery sees only the current walk, not what NetBox stores. If an earlier poll linked a disputed dotted name to its parent and a later walk no longer reports that parent (removed, or renamed), the interface is sent with the type the tiers below Tier 0 give and no parent. Diode never clears a field the payload omits, so NetBox keeps the stored parent and refuses the new type, which fails that target's ingestion. Clear the interface's parent in NetBox, or delete the stale interface, to resolve it.

## User-Defined Interface Patterns

You can define custom interface patterns in the `defaults.interface_patterns` list. Each pattern consists of a regular expression match and a NetBox interface type.

### Configuration

```yaml
defaults:
  interface:
    if_type: other  # Fallback type when nothing matches
  interface_patterns:
    - match: "^(GigabitEthernet|Gi).*"
      type: "1000base-t"
    - match: "^(TenGigE|Te).*"
      type: "10gbase-x-sfpp"
    - match: "^Loopback.*"
      type: "virtual"
```

### Pattern Matching Rules

- Patterns are **case-sensitive** regular expressions
- Within user patterns, the **most specific match wins** (longest match)
- If multiple patterns have equal length matches, the **first pattern wins**
- User patterns **always override SNMP ifType, built-in patterns, and speed detection**

### Example

```yaml
interface_patterns:
  - match: "^Gi.*"              # Matches "Gi" prefix (2 chars)
    type: "10gbase-x-sfpp"
  # SNMP ifType would normally map to "1000base-t"
  # Built-in pattern: "^(GigabitEthernet|Gi)\S+" would match 16 chars

# Result for "GigabitEthernet0/0" with ifType=6 (ethernetCsmacd):
# Uses user pattern "10gbase-x-sfpp"
# User pattern wins over SNMP ifType and built-in patterns
```

## Interface Exclusion Patterns

Use `interface_exclude_patterns` to prevent specific interfaces — and their associated IP addresses — from being ingested into NetBox. This is useful for filtering out virtual or host-only interfaces (TAP, veth, loopback, etc.) that are not relevant to your network inventory.

### Configuration

```yaml
defaults:
  interface_exclude_patterns:
    - "^tap.*"      # exclude TAP interfaces (e.g. tap103i0)
    - "^veth.*"     # exclude veth pairs
    - "^docker.*"   # exclude Docker bridge interfaces
```

### Rules

- Patterns are **case-sensitive** regular expressions matched against the full interface name
- A pattern matches anywhere in the name — use `^` to anchor to the start (e.g. `^tap` matches `tap0` but not `mytap0`)
- When an interface is excluded, **all IP addresses assigned to it are also suppressed**
- The `override_defaults` field on a target replaces the global list wholesale (same behaviour as `interface_patterns`)

### Per-Target Override

```yaml
config:
  defaults:
    interface_exclude_patterns:
      - "^tap.*"
scope:
  targets:
    - host: "192.168.1.1"
      override_defaults:
        interface_exclude_patterns:
          - "^tap.*"
          - "^veth.*"   # this target also excludes veth interfaces
  authentication:
    protocol_version: "SNMPv2c"
    community: "public"
```

### Invalid Patterns

Invalid regex patterns are logged as warnings and skipped. Valid patterns in the same list are still applied.

## SNMP ifType Mappings

Standard IANA interface types from SNMP `ifType` (`.1.3.6.1.2.1.2.2.1.3`) are automatically mapped:

| SNMP ifType | Value | NetBox Type | Description |
|-------------|-------|-------------|-------------|
| `ethernetCsmacd` | 6 | `1000base-t` | Standard Ethernet |
| `iso88023Csmacd` | 7 | `1000base-t` | ISO 802.3 CSMA/CD |
| `gigabitEthernet` | 117 | `1000base-t` | Gigabit Ethernet |
| `fastEther` | 62 | `100base-tx` | Fast Ethernet |
| `fastEtherFX` | 69 | `100base-fx` | Fast Ethernet Fiber |
| `ieee8023adLag` | 161 | `lag` | Link Aggregation |
| `l2vlan` | 135 | `virtual` | VLAN Interface |
| `l3ipvlan` | 136 | `virtual` | IP VLAN Interface |
| `tunnel` | 131 | `virtual` | Tunnel Interface |
| `softwareLoopback` | 24 | `virtual` | Loopback Interface |
| `propVirtual` | 53 | `virtual` | Proprietary Virtual |
| `other` | 1 | `other` | Other/Unknown |

**Note:** If SNMP returns an unknown ifType value (e.g., vendor-specific types), the system falls back to built-in pattern matching, then speed-based detection.

## Built-In Patterns

When no user patterns match and SNMP ifType is unknown, the system automatically applies built-in patterns for common network equipment:

### Cisco IOS/IOS-XE
- `HundredGig*`, `Hu*` → `100gbase-x-qsfp28`
- `FortyGig*`, `Fo*` → `40gbase-x-qsfpp`
- `TenGig*`, `Te*` → `10gbase-x-sfpp`
- `GigabitEthernet*`, `Gi*` → `1000base-t`
- `FastEthernet*`, `Fa*` → `100base-tx`
- `Port-channel*` → `lag`

### Juniper
- `ge-*` → `1000base-t` (Gigabit Ethernet)
- `xe-*` → `10gbase-x-sfpp` (10 Gigabit Ethernet)
- `et-*` → `40gbase-x-qsfpp` (40 Gigabit Ethernet)
- `ae*` → `lag` (Link Aggregation)
- `lo*` → `virtual` (Loopback)
- `fxp*` → `1000base-t` (Management)

### Nokia SR OS
- `ethernet-*` → `1000base-t`

### Arista
- `Ethernet*` → `1000base-t`

### Virtual/Logical Interfaces
- `Loopback*`, `Lo*` → `virtual`
- `Vlan*`, `vlan*` → `virtual`
- `Tunnel*`, `Tu*` → `virtual`

### Management Interfaces
- `Management*`, `Mg*`, `mgmt*` → `1000base-t`

### Linux Interfaces
- `eth*`, `ens*`, `enp*`, `swp*` → `1000base-t`

### LAG Interfaces
- `Port-channel*` → `lag` (Cisco)
- `Bundle-Ether*` → `lag` (Cisco IOS-XR)

## Speed-Based Detection

When SNMP ifType is unknown and no patterns match, the system uses interface speed from SNMP `ifHighSpeed` (`.1.3.6.1.2.1.31.1.1.1.15`) or `ifSpeed` (`.1.3.6.1.2.1.2.2.1.5`) to determine the type:

| Speed (Mbps) | Interface Type |
|--------------|----------------|
| ≤ 100 | `100base-tx` |
| ≤ 1000 | `1000base-t` |
| ≤ 2500 | `2.5gbase-t` |
| ≤ 5000 | `5gbase-t` |
| ≤ 10000 | `10gbase-x-sfpp` |
| ≤ 25000 | `25gbase-x-sfp28` |
| ≤ 40000 | `40gbase-x-qsfpp` |
| ≤ 50000 | `50gbase-x-sfp56` |
| ≤ 100000 | `100gbase-x-qsfp28` |
| ≤ 200000 | `200gbase-x-qsfp56` |
| ≤ 400000 | `400gbase-x-qsfp112` |
| > 400000 | `800gbase-x-qsfp-dd` |

**Note:** Speed-based detection is only used when SNMP ifType is unknown AND no patterns match.

## Complete Matching Flow Example

```yaml
defaults:
  interface:
    if_type: other
  interface_patterns:
    - match: "^Gi.*"
      type: "10gbase-x-sfpp"  # User override for Gigabit interfaces
```

### Interface Matching Results

| Interface Name | SNMP ifType | User Match? | SNMP Mapping | Built-in Match? | Speed | Final Type | Reason |
|----------------|-------------|-------------|--------------|-----------------|-------|------------|--------|
| `GigabitEthernet0/0.100` | 6 | - | - | - | 1000 | `virtual` | Tier 0: Subinterface |
| `eth0.50` | 6 | - | - | - | 1000 | `virtual` | Tier 0: Subinterface |
| `ge-0/0/0:0` | 6 | - | - | - | 10000 | `virtual` | Tier 0: Subinterface |
| `GigabitEthernet0/0` | 6 | `^Gi.*` ✓ | - | - | 1000 | `10gbase-x-sfpp` | Tier 1: User pattern |
| `TenGigabitEthernet1/0/1` | 6 | ✗ | `1000base-t` | - | 10000 | `1000base-t` | Tier 2: SNMP ifType |
| `Port-channel1` | 161 | ✗ | `lag` | - | 10000 | `lag` | Tier 2: SNMP ifType |
| `CustomInt0` | 999 | ✗ | unknown | ✗ | 25000 | `25gbase-x-sfp28` | Tier 4: Speed |
| `UnknownInt0` | 1 | ✗ | `other` | ✗ | 0 | `other` | Tier 2: SNMP ifType |

## Zero-Configuration Support

If no `interface_patterns` are configured, the system automatically provides intelligent defaults for 80-90% of deployments through SNMP ifType mappings and built-in patterns:

```yaml
defaults:
  interface:
    if_type: other
  # No interface_patterns specified
```

### Automatic Results

**Standard SNMP ifTypes (Most Common):**
- Any interface with `ifType=6` (ethernetCsmacd) → `1000base-t`
- Any interface with `ifType=161` (ieee8023adLag) → `lag`
- Any interface with `ifType=24` (softwareLoopback) → `virtual`
- Any interface with `ifType=135` (l2vlan) → `virtual`

**Vendor-Specific via Built-in Patterns:**
- Cisco `GigabitEthernet0/0` → `1000base-t`
- Juniper `ge-0/0/0` → `1000base-t`
- Arista `Ethernet1` → `1000base-t`
- Cisco `Port-channel1` → `lag`

**Speed-Based Fallback:**
- Generic interfaces with unknown ifType but speed data → Speed-based detection
- Unknown interfaces without speed → `other` (defaults.interface.if_type)