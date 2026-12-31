# Device Discovery - Interface Type Matching

The device discovery backend uses an intelligent **six-tier priority system** to automatically determine interface types. This system provides zero-configuration support for common network equipment while allowing fine-grained customization through user-defined patterns.

## Priority Order

Interface types are determined using the following priority order (first match wins):

**1. Structural Detection (Highest Priority)**
   - Subinterfaces (e.g., `GigabitEthernet0/0.100`, `ethernet-1/1.0`) are always assigned type `virtual`
   - This rule applies regardless of any patterns, driver-reported type, or speed data, and also when the interface they run on is [excluded](#interface-exclusion-patterns)

**2. User-Defined Patterns**
   - Patterns configured in `defaults.interface_patterns` are checked first
   - If ANY user pattern matches, the most specific (longest) user match is used
   - User patterns ALWAYS take priority over built-in patterns, even if the built-in pattern would be more specific

**3. Driver-Reported Type**
   - Some backend drivers report the interface type directly from device state (rather than inferring it from the name), which is more reliable on platforms whose interface names do not encode the type — e.g. Ciena SAOS (LAGs), Cumulus Linux (bonds) and MikroTik RouterOS
   - When a driver reports a type, it is honored over the built-in patterns, speed, and default below — but a user pattern (tier 2) still wins, so you retain an explicit override
   - The reported value must be a valid NetBox interface type; an invalid value is ignored (a warning is logged) and matching falls through to the tiers below
   - Drivers that do not report a type skip this tier entirely (no change to behavior)

**4. Built-In Patterns**
   - If no user pattern matches and no driver type applies, built-in vendor patterns are checked
   - Provides zero-configuration support for common network equipment (Cisco, Juniper, Arista, Nokia, etc.)
   - Most specific (longest) built-in match is used
   - A port that reports a higher speed than its name states is typed [by that speed](#speed-based-detection): `ethernet-1/1` at 100 Gbps is `100gbase-x-qsfp28`. A lower speed changes nothing, so a gigabit port that negotiated 100 Mbps stays `1000base-t`. Junos names ports of any rate `et-`, so for these a lower speed counts too
   - A port that reports no speed is typed by its name. Some platforms, such as Nokia SR Linux and Check Point Gaia, report none while the link is down. Where the type should not follow the link, set it with a user pattern

**5. Speed-Based Detection**
   - If nothing above matches, interface speed (from NAPALM) is used to determine type
   - Only applies when speed data is present and greater than 0
   - Maps speeds from 100 Mbps to 800G to appropriate interface types

**6. Default Fallback (Lowest Priority)**
   - If nothing else matches, uses `defaults.if_type`
   - Defaults to `other` if not specified

> **Lanes of a split port.** A colon and one digit after an Ethernet port name with a slash, as in `1/1/49:1` or `Ethernet 0/54:1`, name the lane of a split port. A lane is a port, not a subinterface: it is typed by tiers 2 to 6 and has no parent. If the device lists `1/1/49` too, earlier releases sent the lane as `virtual` with that parent. NetBox keeps the parent and refuses any other type because of it, so clear the parent of these interfaces in NetBox once after upgrading. Until then NetBox refuses the lanes, and with them their subinterfaces and IP addresses. If the agent polls the device at one of those addresses, NetBox refuses changes to the device itself too.

## User-Defined Interface Patterns

You can define custom interface patterns in the `defaults.interface_patterns` list. Each pattern consists of a regular expression match and a NetBox interface type.

**Configuration:**
```yaml
defaults:
  if_type: other  # Fallback type when nothing matches
  interface_patterns:
    - match: "^(GigabitEthernet|Gi).*"
      type: "1000base-t"
    - match: "^(TenGigE|Te).*"
      type: "10gbase-x-sfpp"
    - match: "^Loopback.*"
      type: "virtual"
```

**Pattern Matching Rules:**
- Patterns are **case-sensitive** regular expressions
- Within user patterns, the **most specific match wins** (longest match)
- If multiple patterns have equal length matches, the **first pattern wins**
- User patterns **always override built-in patterns**, regardless of specificity

**Example:**
```yaml
interface_patterns:
  - match: "^Gi.*"              # Matches "Gi" prefix (2 chars)
    type: "10gbase-x-sfpp"
  # Built-in pattern: "^(GigabitEthernet|Gi)\S+" would match 16 chars

# Result for "GigabitEthernet0/0": Uses user pattern "10gbase-x-sfpp"
# User pattern wins even though built-in is more specific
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
- Its subinterfaces are still sent, without a parent. They are `virtual` if the device lists the excluded interface itself, not just an IP address on it. To leave them out as well, use a pattern that matches their names too (`^bond0([.:]|$)` rather than `^bond0$`)
- The `override_defaults` field on a device replaces the global list wholesale (same behaviour as `interface_patterns`)

### Per-Device Override

```yaml
defaults:
  interface_exclude_patterns:
    - "^tap.*"
scope:
  - hostname: 192.168.1.1
    username: admin
    password: secret
    override_defaults:
      interface_exclude_patterns:
        - "^tap.*"
        - "^veth.*"   # this device also excludes veth interfaces
```

### Invalid Patterns

Invalid regex patterns are logged as warnings and skipped. Valid patterns in the same list are still applied.

## Built-In Patterns

When no user patterns are configured (or none match), the system automatically applies built-in patterns for common network equipment:

**Cisco IOS/IOS-XE:**
- `HundredGig*`, `Hu*` → `100gbase-x-qsfp28`
- `FourHundredGig*`, `Fou*` → `400gbase-x-qsfpdd`
- `TwoHundredGig*`, `TwoH*` → `200gbase-x-qsfp56`
- `FiftyGig*`, `Fif*` → `50gbase-x-sfp56`
- `FortyGig*`, `Fo*` → `40gbase-x-qsfpp`
- `TenGig*`, `Te*` → `10gbase-x-sfpp`
- `GigabitEthernet*`, `Gi*` → `1000base-t`
- `FastEthernet*`, `Fa*` → `100base-tx`

**Juniper:**
- `ge-*` → `1000base-t` (Gigabit Ethernet)
- `xe-*` → `10gbase-x-sfpp` (10 Gigabit Ethernet)
- `et-*` → the type of the speed the port reports. Without a speed it is `40gbase-x-qsfpp`, or `defaults.if_type` for the lane of a split port (`et-0/0/1:0`)
- `ae0`, `ae1`, … → `lag` (Link Aggregation)
- `lo*` → `virtual` (Loopback)

**Nokia SR Linux:**
- `ethernet-*` → `1000base-t`

**Virtual/Logical Interfaces:**
- `Loopback0` in any spelling, `lo`, `lo0` → `virtual`
- `Vlan*`, `vlan*` → `virtual`
- `Tunnel*` → `virtual`

**Management Interfaces:**
- `Management1`, `management`, `mgmt0` → `1000base-t`
- `fxp*` → `1000base-t` (Juniper management)

**Linux Interfaces:**
- `eth*`, `ens*`, `enp*`, `swp*` → `1000base-t`

**LAG Interfaces:**
These patterns match the whole name, so a layer on top of a LAG, such as `ae1-mpls`, is not typed `lag`.

- `Port-Channel`, `PortChannel`, `LAG`, `LAGG`, `Trk`, `Bond`, `Eth-Trunk`, `AggregatePort`, `Link Aggregate` or `Link-Aggregation`, in any letter case, and a number, with or without a space or hyphen between them → `lag`: `Port-Channel1`, `Port-channel 1`, `lag10`, `lag 1/1`, `bond0`
- `Po`, `po`, `ae`, `Bundle-Ether`, `BUNDLE-`, `Bridge-Aggregation`, `Route-Aggregation`, `ch`, `sa` or `Ag`, and a number → `lag`: `Po1`, `ae0`, `Bundle-Ether100`, `Bridge-Aggregation1`
- `Port-channel` or `Po`, a number and a capital letter → `lag`: `Port-channel1A`, `Po1A`

> **A LAG that has a cable in NetBox.** NetBox refuses the type `lag` for an interface with a cable. Earlier releases gave some aggregates, such as `bond0`, another type. If you connected a cable to one, delete that cable, or keep the other type with a pattern in [`interface_patterns`](#user-defined-interface-patterns). Until then NetBox refuses the aggregate, and with it its subinterfaces, its IP addresses and, where the agent sends [LAG membership](./README.md#lag-membership), its member ports. If the agent polls the device at one of those addresses, NetBox refuses changes to the device itself too, such as a new platform. Everything else is still updated.

## Speed-Based Detection

When no patterns match, or a port is faster than its name says, the system uses interface speed (in Mbps from NAPALM) to determine the type:

| Speed (Mbps) | Interface Type |
|--------------|----------------|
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
| > 400000 | `800gbase-x-qsfpdd` |

**Note:** Speed-based detection is **skipped** if a user pattern matches the interface name, or if the driver reported a valid type, even if the speed suggests a different type. A speed of 10 or less, or above 800000, does not change the type of a built-in pattern.

A 10 Gbps port typed by its speed is `10gbase-t` whether it is copper or an SFP+ cage: the speed does not say which. Earlier releases sent `10gbase-x-sfpp`. With [`discover_modules: full`](./README.md#modules--modulebays), such a port is `10gbase-x-sfpp` if it holds an optic, or has the type of its XFP, X2 or XENPAK cage. An optic whose part number names a QSFP, OSFP or CFP cage changes nothing. To type other such ports as SFP+, add a [user pattern](#user-defined-interface-patterns). It applies to every interface it matches, at any speed.

## Complete Matching Flow Example

```yaml
defaults:
  if_type: other
  interface_patterns:
    - match: "^Gi.*"
      type: "10gbase-x-sfpp"  # User override for Gigabit interfaces
```

**Interface Matching Results:**

| Interface Name | Has Parent? | User Match? | Driver Type? | Built-in Match? | Speed | Final Type | Reason |
|----------------|-------------|-------------|--------------|-----------------|-------|------------|--------|
| `GigabitEthernet0/0.100` | Yes | - | - | - | - | `virtual` | Tier 1: Subinterface |
| `GigabitEthernet0/0` | No | `^Gi.*` ✓ | - | - | 1000 | `10gbase-x-sfpp` | Tier 2: User pattern |
| `LAG1` (Ciena SAOS) | No | ✗ | `lag` | - | - | `lag` | Tier 3: Driver-reported type |
| `TenGigabitEthernet1/0/1` | No | ✗ | - | `^(TenGig\|Te).*` ✓ | 10000 | `10gbase-x-sfpp` | Tier 4: Built-in |
| `ethernet-1/1` | No | ✗ | - | `^ethernet-\d+/\d+` ✓ | 100000 | `100gbase-x-qsfp28` | Tier 4: Built-in, faster than its name says |
| `Ethernet1` | No | ✗ | - | ✗ | 25000 | `25gbase-x-sfp28` | Tier 5: Speed |
| `UnknownInt0` | No | ✗ | - | ✗ | 0 | `other` | Tier 6: Default |

## Zero-Configuration Support

If no `interface_patterns` are configured, the system automatically applies built-in patterns to provide intelligent defaults for 80-90% of deployments:

```yaml
defaults:
  if_type: other
  # No interface_patterns specified
```

**Automatic Results:**
- Cisco `GigabitEthernet0/0` → `1000base-t`
- Juniper `ge-0/0/0` → `1000base-t`
- Arista `Ethernet1` → typed by its speed
- Any `Loopback0` → `virtual`
- Any `ae0` → `lag`
- Generic interfaces with speed data → Speed-based detection
- Unknown interfaces without speed → `other` (defaults.if_type)