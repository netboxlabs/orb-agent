# SNMP Discovery - Interface Type Matching

The SNMP discovery backend uses a **tiered priority system** to automatically determine interface types. This system provides zero-configuration support for common network equipment while allowing fine-grained customization through user-defined patterns.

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
  some SNMP agents report a unit with the `ifType` of the port it runs on
- A port can have a dot in its name too. The dot is then set aside: the
  interface keeps its name and goes on to the tiers below. What decides is
  the interface's own name: its ifName, or its ifDescr when ifName is
  missing, is the `unknown` placeholder or looks descriptive (see below)
  - **The own name is a port's**, such as `1.1`, `port1.0.1` or
    `2.5GigabitEthernet 1/1`: the `ifType` is Ethernet or `ieee8023adLag`,
    and the part before the last dot is not a name interfaces are known to
    have. Those are the names a [built-in pattern](#built-in-patterns) matches
    (`GigabitEthernet0/0`, `ae1`), `Ethernet` or `Eth` with a number, in any
    letter case, when a number follows the dot too (`Ethernet1/1.100`), and
    lower-case names as on Linux (`wl0`, `br-lan`), unless a part of them
    starts with a digit, as in `port1.0`.
    With the `ifType` `other` (1), only a number with dots is a port's, with
    or without a capital letter before it: `1.16.4`, `F3/1.1/1`
  - **The own name has no dot**, so the dot is only in ifDescr, which is free
    text that can carry a firmware version or a description: the `ifType` is
    Ethernet or has an entry in the [ifType mapping](#snmp-iftype-mappings),
    or a built-in pattern knows the own name as a port's or a LAG's (`eth1/4`,
    `po1`). With the `ifType` `other` (1) it is enough that no built-in pattern
    knows it as a virtual interface's (`Vlan20`). An IP (`ipForward`, 142) or
    MPLS (`mpls`, 166) interface can have the name of the port it runs on, and
    stays `virtual`
- An interface is typed `virtual` after all when the interface that its name,
  sent or own, points to as its parent is on the device, excluded or not:
  `LAN1.84` is a subinterface when the device has a `LAN1`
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
- If any user pattern matches, the most specific (longest) user match is used
- A user pattern that matches takes priority over every tier below
- A user pattern that does not match changes nothing: the interface is typed
  exactly as it would be with no user patterns

### 2. LAG Names, Speed and SNMP ifType
- An interface under a built-in [LAG name](#built-in-patterns)
  (`Port-channel1`, `po1`, `bond0`, `Trk1`) is typed `lag` when its `ifType`
  is Ethernet, `propVirtual` (53) or one with no
  [mapping](#snmp-iftype-mappings): some platforms report an aggregate as one
  of these instead of `ieee8023adLag`. It must be the interface's own name
  (see [above](#0-subinterface-detection-highest-priority---structural)), since
  the ifDescr of a member port may say which LAG it is in. The ifDescr counts
  only when the own name is a number without a dot and the `ifType` is not
  Ethernet, as for a `Link Aggregate 1` with ifName `3/1`. An IP or MPLS
  interface is never a LAG
- An interface with an Ethernet `ifType` and a usable speed (above 10 Mbps) is
  typed from the [speed table](#speed-based-detection). When its name states a
  rate, the speed is first raised to that rate, so a `GigabitEthernet` port
  linked at 100 Mbps is still `1000base-t`; see
  [The speed a name states](#the-speed-a-name-states)
- Otherwise the `ifType` is mapped as in [SNMP ifType Mappings](#snmp-iftype-mappings)

### 3. Built-In Patterns
- An interface the tiers above leave untyped, such as an Ethernet port with no
  usable speed or an `ifType` with no mapping, is matched against the
  [built-in patterns](#built-in-patterns)
- The most specific (longest) built-in match is used. When that is a LAG name,
  the interface stays untyped: LAG names count only in tier 2

### 4. Default Fallback (Lowest Priority)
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

The separator must appear between non-empty parent and child parts. Interface names ending with separators (e.g., `eth0.`) or starting with separators (e.g., `.100`) are not considered subinterfaces. Neither are ports with a dot in their names, such as `1.1`; see [how the two are told apart](#0-subinterface-detection-highest-priority---structural).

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
- Subinterfaces are assigned type `virtual` by Tier 0; an interface whose dot Tier 0 sets aside is typed by the tiers below
- Parent relationships are NOT resolved yet (parent names may not exist in registry)

**Phase 2: Post-Processing (After All Interfaces Discovered)**
- `ResolveSubinterfaceParents()` is called after mapping completes
- An interface whose dot was set aside is typed `virtual` first if its parent is on the device, excluded or not, before any parent is assigned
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
- The interface keeps the type Phase 1 gave it: `virtual`, or the type the tiers below Tier 0 give when its dot was set aside
- A parent removed by `interface_exclude_patterns` is still on the device: an interface whose name points to it is typed `virtual`, without a parent reference
- No parent reference is set (`Parent` field is `nil`)
- No errors are raised
- The subinterface is still included in discovery results

This graceful handling ensures discovery continues successfully even when parent interfaces are missing.

> **A parent that leaves the walk.** Discovery sees only the current walk, not what NetBox stores. If an earlier poll linked an interface such as `LAN1.84` to its parent and a later walk no longer reports that parent (removed, or renamed), the interface is sent with the type the tiers below Tier 0 give and no parent. Diode never clears a field the payload omits, so NetBox keeps the stored parent and refuses the interface, and with it what refers to it, such as its IP addresses. If the agent polls the device at one of those addresses, NetBox refuses changes to the device itself too, such as a new platform. Everything else is still updated. Clear the interface's parent in NetBox, or delete the stale interface, to resolve it.

> **A LAG that has a cable in NetBox.** NetBox refuses the type `lag` for an interface with a cable. Earlier releases sent some aggregates, such as `bond0`, as ordinary ports. If you connected a cable to one, delete that cable, or keep the port type with a pattern in [`interface_patterns`](#user-defined-interface-patterns). Until then NetBox refuses the aggregate, and with it its member ports, subinterfaces and IP addresses. If the agent polls the device at one of those addresses, NetBox refuses changes to the device itself too, such as a new platform. Everything else is still updated.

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
- A user pattern that matches **overrides the SNMP ifType, the speed and the built-in patterns**; only [subinterface detection](#0-subinterface-detection-highest-priority---structural) comes first
- A user pattern that does not match an interface has no effect on it
- User patterns state no rate: an interface a user pattern types gets the pattern's type whatever its speed

### Example

```yaml
interface_patterns:
  - match: "^Gi.*"
    type: "10gbase-x-sfpp"

# "GigabitEthernet0/0", ifType 6 (ethernetCsmacd), 1000 Mbps:
#   the user pattern matches, so it is 10gbase-x-sfpp; its speed and the
#   built-in patterns are not read.
# "TenGigabitEthernet0/1", ifType 6, 1000 Mbps:
#   the user pattern does not match, so it is typed as with no user patterns:
#   10gbase-t, from the 10 Gbps its name states.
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

Standard IANA interface types from SNMP `ifType` (`.1.3.6.1.2.1.2.2.1.3`) are automatically mapped. The most common:

| SNMP ifType | Value | NetBox Type | Description |
|-------------|-------|-------------|-------------|
| Ethernet: `ethernetCsmacd`, `iso88023Csmacd`, `starLan`, `ethernet3Mbit`, `ieee80212`, `fastEther`, `fastEtherFX`, `gigabitEthernet`, `aviciOpticalEther` | 6, 7, 11, 26, 55, 62, 69, 117, 233 | by speed, or `lag` under a LAG name | See [Speed-Based Detection](#speed-based-detection) |
| `ieee8023adLag` | 161 | `lag` | Link Aggregation |
| `l2vlan` | 135 | `virtual` | VLAN Interface |
| `l3ipvlan` | 136 | `virtual` | IP VLAN Interface |
| `tunnel` | 131 | `virtual` | Tunnel Interface |
| `softwareLoopback` | 24 | `virtual` | Loopback Interface |
| `propVirtual` | 53 | `virtual`, or `lag` under a LAG name | Proprietary Virtual. Some platforms report a Port-channel this way; a built-in [LAG name](#built-in-patterns) makes it `lag` |

**Note:** An `ifType` with no mapping, such as `other` (1) or a vendor-specific value, goes on to the built-in patterns, then the default type. Speed is read only for Ethernet `ifType`s.

## Built-In Patterns

The built-in patterns type an interface that no user pattern matches and that the speed and the `ifType` leave untyped, such as a port that is down and reports no speed. The LAG names are read before the speed; see [LAG names](#2-lag-names-speed-and-snmp-iftype). A pattern that states a rate also sets the [minimum rate](#the-speed-a-name-states) of a port with a usable speed. The Cisco-style names that state a rate must be followed by a digit, optionally after one space (`Gi1/0/1`, `GigabitEthernet 0/9`), so words that only start with the same letters, like `Team_1G`, are not read as ports. The other names, Juniper's included, need a digit right after them (`xe-0/0/1`), except `lo`, `irb`, `vlan.N` and the LAG names that allow a space or a hyphen.

| Names | Type | Rate the name states |
|-------|------|----------------------|
| `HundredGigE`, `HundredGigabitEthernet`, `Hu` | `100gbase-x-qsfp28` | 100 Gbps |
| `FourHundredGigE`, `FourHundredGigabitEthernet`, `Fou` | `400gbase-x-qsfpdd` | 400 Gbps |
| `TwoHundredGigE`, `TwoHundredGigabitEthernet`, `TwoH` | `200gbase-x-qsfp56` | 200 Gbps |
| `FiftyGigE`, `FiftyGigabitEthernet`, `Fif` | `50gbase-x-sfp56` | 50 Gbps |
| `FortyGigE`, `FortyGigabitEthernet`, `Fo` | `40gbase-x-qsfpp` | 40 Gbps |
| `TwentyFiveGigE`, `TwentyFiveGigabitEthernet`, `Twenty-FiveGigE`, `Twenty-FiveGigabitEthernet`, `Twe` | `25gbase-x-sfp28` | 25 Gbps |
| `TenGig`, `TenGigE`, `TenGigabitEthernet`, `TenGi`, `Ten-GigabitEthernet`, `Te` | `10gbase-x-sfpp` | 10 Gbps |
| `FiveGigE`, `FiveGigabitEthernet`, `Fi` | `5gbase-t` | 5 Gbps |
| `TwoGigE`, `TwoGigabitEthernet`, `Tw` | `2.5gbase-t` | 2.5 Gbps |
| `GigabitEthernet`, `Gi` | `1000base-t` | 1 Gbps |
| `FastEthernet`, `Fa` | `100base-tx` | 100 Mbps |
| Juniper `xe-0/0/0` | `10gbase-x-sfpp` | 10 Gbps |
| Juniper `ge-0/0/0` | `1000base-t` | 1 Gbps |
| Juniper `et-0/0/0` | `40gbase-x-qsfpp` | none (40G or 100G) |
| Nokia SR OS `ethernet-1/1` | `1000base-t` | none |
| `Management`, `mgmt`; Juniper `fxp`, `em` | `1000base-t` | none |
| Cumulus `swp` | `1000base-t` | none |
| Linux `eth`, `ens`, `enp` | `1000base-t` | none |
| A whole name of `Port-channel`, `PortChannel`, `LAG`, `LAGG`, `Trk`, `Bond`, `Eth-Trunk`, `AggregatePort`, `Link Aggregate` or `Link-Aggregation`, in any letter case, and a number, with or without a space or hyphen between them: `port-channel 1`, `bond0`, `lag-12`, `lag 1/1` | `lag` | none |
| A whole name of `Po`, `po`, `ch`, `sa`, `Ag`, `BUNDLE-`, Juniper `ae` or IOS-XR `Bundle-Ether` and a number: `Po1`, `ae1`, `BUNDLE-1`; or Cumulus Linux `peerlink` | `lag` | none |
| `Loopback`, `lo`, `lo0` | `virtual` | none |
| `Vlan`; Juniper `vlan.N`, `irb` | `virtual` | none |
| `Tunnel` | `virtual` | none |

## Speed-Based Detection

An interface with an Ethernet `ifType` (see [SNMP ifType Mappings](#snmp-iftype-mappings)) is typed by its speed, from `ifHighSpeed` (`.1.3.6.1.2.1.31.1.1.1.15`) or `ifSpeed` (`.1.3.6.1.2.1.2.2.1.5`), unless a user pattern matches it or its own name is a [LAG's](#2-lag-names-speed-and-snmp-iftype):

| Speed (Mbps) | Interface Type |
|--------------|----------------|
| ≤ 10 | not usable: the built-in patterns, then the default type, decide |
| ≤ 100 | `100base-tx` |
| ≤ 1000 | `1000base-t` |
| ≤ 2500 | `2.5gbase-t` |
| ≤ 5000 | `5gbase-t` |
| ≤ 10000 | `10gbase-t` |
| ≤ 25000 | `25gbase-x-sfp28` |
| ≤ 40000 | `40gbase-x-qsfpp` |
| ≤ 50000 | `50gbase-x-sfp56` |
| ≤ 100000 | `100gbase-x-qsfp28` |
| ≤ 200000 | `200gbase-x-qsfp56` |
| ≤ 400000 | `400gbase-x-qsfpdd` |
| ≤ 800000 | `800gbase-x-qsfpdd` |
| > 800000 | not usable |

A speed of 0, or no speed at all, is not usable either. The interface's `speed` field is always the speed the device reported; only the type is chosen from the rate.

### The speed a name states

When a built-in pattern matches the name and states a rate (the last column of [Built-In Patterns](#built-in-patterns)), a usable speed below that rate is raised to it before the table is read, unless the name states 40G to 400G and the speed is one a [breakout lane](#breakout-lanes) runs at. A higher reported speed is kept.

| Name | Reported speed | Type |
|------|----------------|------|
| `GigabitEthernet1/0/18` | 100 Mbps | `1000base-t` |
| `TenGigabitEthernet1/49`, with a 1G optic | 1 Gbps | `10gbase-t` (`10gbase-x-sfpp` with [the transceiver linked](#ports-holding-a-transceiver)) |
| `Te1/1` | 25 Gbps | `25gbase-x-sfp28` |
| `HundredGigE1/0/1` | 40 Gbps | `100gbase-x-qsfp28` |
| `eth0` (states no rate) | 100 Mbps | `100base-tx` |
| `TenGigabitEthernet1/0/3`, down | 0 | `10gbase-x-sfpp` (no usable speed: built-in pattern) |

The last row is the built-in pattern's type, not the speed table's: a 10 Gbps port named `TenGigabitEthernet` is `10gbase-x-sfpp` while it reports no usable speed and `10gbase-t` once it does. The pattern below keeps such a port one type.

The type still comes from the speed table, so a 10 Gbps port is `10gbase-t` whether it is copper or an SFP+ cage: IF-MIB does not say which. With `discover_modules: full`, a port holding a transceiver is typed as a cage; see [Ports holding a transceiver](#ports-holding-a-transceiver). To type other such ports as SFP+, add a user pattern:

```yaml
defaults:
  interface_patterns:
    - match: '^(TenGig(E|abitEthernet)?|TenGi|Ten-GigabitEthernet|Te)\s?\d'
      type: 10gbase-x-sfpp
    - match: '^xe-\d'   # Junos
      type: 10gbase-x-sfpp
```

A user pattern applies to every interface it matches, at any speed. On a device that mixes copper and SFP+ ports, narrow it, for example to one module: `^TenGigabitEthernet1/1/`.

### Ports holding a transceiver

With `discover_modules: full`, module discovery links an interface to the transceiver it holds when the device populates `entAliasMappingTable` (see [Interface.Module routing](./README.md#modules--modulebays)). A port holding a transceiver is a cage. So when an Ethernet port was typed by its rate (the speed table, or with no usable speed a built-in pattern that states a rate), that type is replaced by the cage the transceiver's part number names, at the same rate. The part number is the one the module is sent with, which for a transceiver reporting none can come from a [`modules:` lookup](./README.md#module-names-modules):

| Part number | Type from the rate | Type with the transceiver |
|------|------|------|
| `SFP-`, `SFP+`, `GLC-` | `100base-tx` | `100base-x-sfp` |
| | `1000base-t` | `1000base-x-sfp` |
| | `2.5gbase-t` | `2.5gbase-x-sfp` |
| | `10gbase-t` | `10gbase-x-sfpp` |
| None of the [optic prefixes](./supported_platforms.md#modules--modulebays), or no part number (see below) | as for `SFP-` | as for `SFP-` |
| `X2-` | `10gbase-t`, or `10gbase-x-sfpp` with no usable speed | `10gbase-x-x2` |
| `XFP-` | `10gbase-t`, or `10gbase-x-sfpp` with no usable speed | `10gbase-x-xfp` |
| `XENPAK-` | `10gbase-t`, or `10gbase-x-sfpp` with no usable speed | `10gbase-x-xenpak` |

An optic whose part number has none of the prefixes is a transceiver only when it sits inside a module and its own vendor type or its cage marks it as one (see the [PID classifier](./supported_platforms.md#modules--modulebays)). Such an optic is still in a cage, and up to 10G that cage is most likely an SFP or SFP+. One whose part number starts with `XFP` and no dash, such as `XFP10G...`, is an XFP and gets `10gbase-x-xfp` as for `XFP-`. A part number that names a larger cage anywhere (`QSFP`, `OSFP`, `QDD`, `CFP`), or 25G or 50G, changes nothing. One of another family that names none, such as a GBIC, or an X2 or XFP whose part number doesn't start with `X2-` or `XFP`, gets the SFP or SFP+ type of its rate instead of its own cage.

The rate is the one the type was chosen at, so `TenGigabitEthernet1/49` holding a 1G SFP is `10gbase-x-sfpp`. A port whose name states no rate is typed at the speed it runs at: `Ethernet1` holding a 1G SFP is `1000base-x-sfp`, and holding a 10G SFP+ it is `10gbase-x-sfpp`.

The type is unchanged when:

- it comes from a user pattern, the default type, or a built-in pattern that states no rate (`swp`, `eth`, `ethernet-`, `Management`);
- the rate has no type in the table: from 25 Gbps up the speed table already gives a cage, and NetBox has no 5G cage type;
- the transceiver's part number names a QSFP or larger optic or a 25G or 50G SFP, or the transceiver is an adapter (`CVR-`) or an optic inside one, whose cage is not the one of the port's rate;
- the optic is not recognized as a transceiver: a top-level optic whose part number has none of the optic prefixes is sent as a line module, or not at all when the device publishes it as a container or port row (see the known false negatives under [Modules / ModuleBays](./supported_platforms.md#modules--modulebays));
- the transceiver is linked to more than one interface, such as the lanes of a breakout cable, counting interfaces left out by `interface_exclude_patterns`;
- the port is a [breakout lane](#breakout-lanes), or one the lane rule types by a speed below the 40G to 400G its name states;
- the port holds no transceiver, an empty cage included, so removing an optic changes the port's type back on the next poll unless a user pattern types it;
- `discover_modules` is `off` or `linecards`, which link no transceiver.

### Breakout lanes

A 40G, 100G, 200G or 400G port can be split into lanes (a 100G port run as four 25G lanes) that keep the port's name, such as `HundredGigE2/6/0/9/3` or `HundredGigE1/0/1:1`, and the port itself may be missing from the walk. So for a name that states one of these rates, a reported speed of 1, 10, 25, 50, 100 or 200 Gbps below that rate sets no minimum: the interface is typed by its reported speed. Other speeds are raised as usual: `HundredGigE1/0/1` at 40 Gbps is `100gbase-x-qsfp28`.

A whole port at such a speed, such as a 400G port holding a 100G optic, is typed by its speed too.

## Complete Matching Flow Example

```yaml
defaults:
  interface:
    if_type: other
  interface_patterns:
    - match: "^Te1/1/"
      type: "10gbase-x-sfpp"  # User override for the SFP+ module in slot 1
```

### Interface Matching Results

| Interface Name | SNMP ifType | Speed (Mbps) | Final Type | Reason |
|----------------|-------------|--------------|------------|--------|
| `GigabitEthernet0/0.100` | 6 | 1000 | `virtual` | Tier 0: subinterface |
| `ge-0/0/0:0` | 53 | - | `virtual` | Tier 0: colon child with a logical `ifType` |
| `port1.0.1` | 6 | 1000 | `1000base-t` | Tier 2: speed; the dot belongs to the port's name |
| `Te1/1/1` | 6 | 1000 | `10gbase-x-sfpp` | Tier 1: user pattern |
| `TenGigabitEthernet1/0/1` | 6 | 10000 | `10gbase-t` | Tier 2: speed |
| `TenGigabitEthernet1/0/2` | 6 | 1000 | `10gbase-t` | Tier 2: speed, raised to the 10 Gbps the name states |
| `GigabitEthernet1/0/18` | 6 | 100 | `1000base-t` | Tier 2: speed, raised to the 1 Gbps the name states |
| `HundredGigE2/6/0/9/3` | 6 | 25000 | `25gbase-x-sfp28` | Tier 2: speed; a 100G name at a lane's speed gets no minimum |
| `eth0` | 6 | 100 | `100base-tx` | Tier 2: speed; the name states no rate |
| `Port-channel1` | 161 | - | `lag` | Tier 2: SNMP ifType |
| `Port-channel2` | 53 | - | `lag` | Tier 2: LAG name on `propVirtual` |
| `bond0` | 6 | 2000 | `lag` | Tier 2: LAG name on an Ethernet `ifType` |
| `TenGigabitEthernet1/0/3` | 6 | 0 | `10gbase-x-sfpp` | Tier 3: built-in pattern (no usable speed) |
| `CustomInt0` | 999 | 25000 | `other` | Tier 4: default (speed is read only for Ethernet `ifType`s) |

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
- An interface under a built-in LAG name, such as `Port-channel1` or `bond0`, with an Ethernet `ifType`, `ifType=53` (propVirtual) or one with no mapping → `lag`
- Any other Ethernet interface (`ifType=6` and the other Ethernet types) → by its speed, at least at the rate its name states, unless a 40G to 400G name runs at a [breakout lane](#breakout-lanes)'s speed
- Any interface with `ifType=161` (ieee8023adLag) → `lag`
- Any interface with `ifType=24` (softwareLoopback) → `virtual`
- Any interface with `ifType=135` (l2vlan) → `virtual`

**Vendor-Specific via Built-in Patterns** (when the port reports no usable speed):
- Cisco `GigabitEthernet0/0` → `1000base-t`
- Juniper `ge-0/0/0` → `1000base-t`
