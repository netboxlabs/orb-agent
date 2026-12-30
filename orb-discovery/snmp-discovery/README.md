# snmp-discovery
Orb snmp discovery backend, which is a wrapper over [NMAP](https://nmap.org/) scanner.

### Usage
```sh
Usage of snmp-discovery:
  -diode-app-name-prefix string
    	diode producer_app_name prefix
  -diode-client-id string
    	diode client ID. Environment variable can be used by wrapping it in ${} (e.g. ${DIODE_CLIENT_ID})
  -diode-client-secret string
    	diode client secret. Environment variable can be used by wrapping it in ${} (e.g. ${DIODE_CLIENT_SECRET})
  -diode-target string
    	diode target. Environment variable can be used by wrapping it in ${} (e.g. ${DIODE_TARGET})
  -dry-run
    	run in dry-run mode, do not ingest data
  -dry-run-output-dir string
    	output dir for dry-run mode.  Environment variable can be used by wrapping it in ${} (e.g. ${DRY_RUN_OUTPUT_DIR})
  -help
    	show this help
  -host string
    	server host (default "localhost")
  -log-format string
    	log format (default "TEXT")
  -log-level string
    	log level (default "INFO")
  -otel-endpoint string
    	OpenTelemetry exporter endpoint (e.g. localhost:4317). Environment variable can be used by wrapping it in ${} (e.g. ${OTEL_ENDPOINT})
  -otel-export-period int
    	Period in seconds between OpenTelemetry exports (default 10)
  -port int
    	server port (default 8070)
```

### Policy RFC
```yaml
policies:
  snmp_network_1:
    config:
      schedule: "0 */6 * * *" # Cron expression - every 6 hours
      timeout: 300 # Timeout for policy in seconds (default 2 minutes)
      snmp_timeout: 10 # Timeout for SNMP operations in seconds (default 5 seconds); must be below timeout
      snmp_probe_timeout: 1 # Timeout for SNMP probe operations in seconds (default 1 second)
      retries: 3 # Number of retries
      defaults:
        tags: ["snmp-discovery", "orb"]
        site: "datacenter-01"
        location: "rack-42"
        role: "network"
        tenant: "customer-a" # (Optional) Tenant applied to discovered devices. Accepts a plain string or a mapping: {name, group, description, comments, tags}
        ip_address:
          description: "SNMP discovered IP"
          role: "management"
          tenant: "network-ops"
          vrf: "management"
        interface:
          description: "Auto-discovered interface"
          if_type: "other"
        device:
          description: "SNMP discovered device"
          comments: "Automatically discovered via SNMP"
        interface_patterns:  # (Optional) Custom interface type patterns
          - match: "^mgmt-"
            type: "1000base-t"
          - match: "^uplink-"
            type: "100gbase-x-qsfp28"
          - match: "^Po\\d+"
            type: "lag"
      lookup_extensions_dir: "/opt/orb/snmp-extensions" # (Optional) Directory of extra device data yaml files, merged over the bundled tables (see below). Unset by default, in which case only the bundled tables are used.
    scope:
      targets:
        - host: "192.168.1.1/24" # subnet support
        - host: "192.168.2.1-20" # range support
        - host: "10.0.0.1"
          port: 162  # Non-standard SNMP port
      authentication:
        protocol_version: "SNMPv2c"
        community: "public"
        # For SNMPv3, use these fields instead:
        # security_level: "authPriv"
        # username: "${SNMP_USERNAME}"
        # auth_protocol: "SHA"
        # auth_passphrase: "${SNMP_AUTH_PASS}"
        # priv_protocol: "AES"
        # priv_passphrase: "${SNMP_PRIV_PASS}"
```

**Note:** The following authentication fields support environment variable substitution using the `${VARNAME}` syntax:

- `community`
- `username`
- `auth_passphrase`
- `priv_passphrase`

For example:

```yaml
authentication:
  protocol_version: "SNMPv3"
  security_level: "authPriv"
  username: "${SNMP_USERNAME}"
  auth_protocol: "SHA"
  auth_passphrase: "${SNMP_AUTH_PASS}"
  priv_protocol: "AES"
  priv_passphrase: "${SNMP_PRIV_PASS}"
```

If the referenced environment variable is not set, the service will exit with an error.

### Per-Target Authentication

SNMP discovery supports both policy-level and per-target authentication, allowing you to use different credentials for different network devices.

#### How It Works

- **Target-level authentication**: Specify credentials directly on individual targets
- **Policy-level authentication**: Define fallback credentials at the scope level
- **Automatic fallback**: If a target doesn't have authentication, it uses the policy-level credentials

#### Example Configuration

```yaml
policies:
  mixed_credentials:
    config:
      defaults:
        site: "datacenter-01"
    scope:
      targets:
        # Target with its own SNMPv2c credentials
        - host: "192.168.1.1"
          port: 161
          authentication:
            protocol_version: "SNMPv2c"
            community: "switch-community"

        # Target with its own SNMPv3 credentials
        - host: "core-router.example.com"
          port: 161
          authentication:
            protocol_version: "SNMPv3"
            security_level: "authPriv"
            username: "router-user"
            auth_protocol: "SHA"
            auth_passphrase: "${ROUTER_AUTH_PASS}"
            priv_protocol: "AES"
            priv_passphrase: "${ROUTER_PRIV_PASS}"

        # Target without auth - uses policy-level fallback
        - host: "192.168.1.100"
          port: 161

      # Policy-level authentication (fallback)
      authentication:
        protocol_version: "SNMPv2c"
        community: "public"
```

### Per-Target Override Defaults

SNMP discovery supports per-target default overrides, allowing you to customize site, role, tenant, tags, and other entity defaults for individual targets while maintaining policy-wide defaults as fallbacks. The `tenant` default accepts either a plain string (the tenant name) or a mapping. An override that names the same tenant refines it field by field; one with another name, or with a group other than the policy's, replaces the policy's as a whole, so give its `group` there too.

A target's `override_defaults` can also place its device in a rack at a given U: `rack` (also accepted in the policy `defaults`), `position` (a U, `40.5` for a half U) and `face` (`front` or `rear`). `position` and `face` are accepted only per target, must be set together, need a rack and a single-host target, and no two targets may share a U and face of one rack. See [Rack placement](../../docs/backends/snmp_discovery/README.md#rack-placement).

#### Example Configuration

```yaml
policies:
  multi_site:
    config:
      defaults:
        site: "New York"
        role: "switch"
        tenant:
          name: "customer-a"
          group: "customers"
        tags: ["snmp", "network"]
    scope:
      targets:
        # Uses policy defaults
        - host: "192.168.1.1"

        # Override site and role for this target
        - host: "192.168.1.2"
          override_defaults:
            site: "New York/DC-A"
            role: "router"
            tags: ["core", "production"]

        # Another tenant replaces the policy's whole: restate its group
        - host: "192.168.1.4"
          override_defaults:
            tenant:
              name: "customer-b"
              group: "customers"

        # Override nested defaults
        - host: "192.168.1.3"
          override_defaults:
            site: "Boston"
            device:
              description: "Core Router"
            interface:
              if_type: "1000base-t"
            ip_address:
              role: "loopback"

        # Place this device in rack R12 at U40, on the front face
        - host: "192.168.1.5"
          override_defaults:
            rack: "R12"
            position: 40
            face: "front"

        # Works with IP ranges - all IPs inherit the override
        - host: "192.168.2.0/24"
          override_defaults:
            site: "Chicago"
            role: "access-switch"

      authentication:
        protocol_version: "SNMPv2c"
        community: "public"
```

### Interface Type Pattern Matching

SNMP discovery supports flexible interface type detection through a five-tier priority system that intelligently combines SNMP protocol data with pattern matching:

#### Priority System

0. **Subinterface detection** (highest priority - structural) - Automatic detection of logical interfaces
1. **User-defined patterns** - Your custom pattern rules
2. **LAG names, speed and SNMP ifType** - What the device reports, with speed-based detection for Ethernet interfaces
3. **Built-in patterns** - Vendor-agnostic patterns included by default
4. **Default fallback** - Configured `if_type` or "other"

This priority order ensures that structural relationships (subinterfaces) are always detected first, followed by user intent, while still leveraging SNMP protocol data and providing intelligent fallbacks.

#### Configuration

Interface patterns are defined at the `defaults` level (not under `defaults.interface`). Patterns use Go regex syntax (RE2):

```yaml
defaults:
  interface:
    if_type: "other"  # Fallback type for unmatched interfaces
  interface_patterns:  # At defaults level
    - match: "^mgmt-"
      type: "1000base-t"
    - match: "^uplink-"
      type: "100gbase-x-qsfp28"
    - match: "^Po\\d+"
      type: "lag"
```

#### Pattern Rules

- **User patterns always win**: Your patterns override even SNMP ifType data
- **Most specific match wins**: Within each priority tier, the longest matching pattern is used
- **Case-sensitive**: Patterns are matched case-sensitively
- **Regex syntax**: Uses Go's RE2 regex engine (see [syntax reference](https://github.com/google/re2/wiki/Syntax))
- **Invalid patterns**: Are not caught when the policy is applied; every scan of a target that uses the pattern then fails with an error naming it

#### Built-in Patterns

The following vendor patterns are included automatically and cover 80-90% of common deployments:

**Cisco IOS/IOS-XE:**
- `HundredGig*`, `FortyGig*`, `TenGig*`, `GigabitEthernet*`, `FastEthernet*`
- `TwentyFiveGig*`, `FiveGig*`, `TwoGig*`

**Juniper JunOS:**
- `ge-*`, `xe-*`, `et-*` (Gigabit, 10G, 40G/100G Ethernet)
- `ae*`, `lo*` (Aggregated Ethernet, Loopback)

**Cross-Vendor:**
- LAG: `Port-channel*`, `Po*`, `Bundle-Ether*`, `ae*`, `bond*`, `lag*`, `Trk*`, `Eth-Trunk*`
- Virtual: `Loopback*`, `Vlan*`, `Tunnel*`, `irb`
- Management: `Management*`, `mgmt*`, `fxp*`, `em*`

**Linux/Cumulus:**
- `eth*`, `ens*`, `enp*`, `swp*`

See [interface_patterns.go](mapping/interface_patterns.go) for the complete list.

#### Examples

**Override management interface detection:**
```yaml
defaults:
  interface_patterns:
    - match: "^mgmt-eth"
      type: "1000base-t"
```

**Identify uplink interfaces:**
```yaml
defaults:
  interface_patterns:
    - match: "^(uplink|trunk)-"
      type: "100gbase-x-qsfp28"
```

**Custom naming convention:**
```yaml
defaults:
  interface_patterns:
    - match: "^CORE-"
      type: "100gbase-x-qsfp28"
    - match: "^ACCESS-"
      type: "1000base-t"
    - match: "^MGMT-"
      type: "1000base-t"
```

#### How It Works

For each interface, the system evaluates in order:

0. **Check for subinterface**: If the interface name contains `.` or `:` separators and is not a port's own name, classify as "virtual" immediately (see [Subinterface Detection](#subinterface-detection))
1. **Check user patterns**: If any user pattern matches, use that type immediately
2. **Check SNMP ifType**: If SNMP reports a known interface type (e.g., LAG, virtual), use it
   - If it reports Ethernet, `propVirtual` or an unknown type under a LAG name (`Port-channel1`, `bond0`), use "lag"
   - For Ethernet interfaces, if speed is available, use speed-based detection
3. **Check built-in patterns**: Fall back to vendor patterns if no SNMP match
4. **Use default**: Fall back to `defaults.interface.if_type` or "other"

This ensures maximum flexibility while maintaining intelligent defaults.

### Subinterface Detection

SNMP discovery automatically detects and handles subinterfaces (also known as logical interfaces, VLAN interfaces, or sub-interfaces) across all major network vendors.

#### How It Works

Subinterfaces are identified by the presence of specific separators in the interface name:
- **Dot (`.`)** separator - Common for Cisco, Juniper, Arista, Nokia
- **Colon (`:`)** separator - Legacy Juniper style

Ports can have a dot in their names too (`1.1`, `port1.0.1`). They are typed as ports unless the interface the name points to is on the device; see [the interface documentation](../../docs/backends/snmp_discovery/interface.md#0-subinterface-detection-highest-priority---structural).

When a subinterface is detected:
1. **Type is set to "virtual"** - Regardless of SNMP ifType or speed
2. **Parent interface is tracked** - The parent-child relationship is maintained
3. **Works across all vendors** - No vendor-specific configuration needed

#### Supported Formats

**Cisco IOS/IOS-XE:**
```
GigabitEthernet0/0.100      → Parent: GigabitEthernet0/0
TenGigabitEthernet1/1/1.200 → Parent: TenGigabitEthernet1/1/1
Port-channel1.100           → Parent: Port-channel1
```

**Juniper JunOS:**
```
ge-0/0/0.0    → Parent: ge-0/0/0
xe-1/2/3.100  → Parent: xe-1/2/3
ae0.100       → Parent: ae0
ge-0/0/0:0    → Parent: ge-0/0/0  (legacy colon style)
```

**Arista EOS:**
```
Ethernet1/1.100 → Parent: Ethernet1/1
```

**Nokia SROS:**
```
1/1/1.100 → Parent: 1/1/1
```

**Generic/Linux:**
```
eth0.100   → Parent: eth0
eth0:1     → Parent: eth0  (legacy alias style)
```

#### Priority System

Subinterface detection operates at **Tier 0** (highest priority) in the interface type resolution system:

0. **Subinterface detection** ← Always evaluated first
1. User-defined patterns
2. LAG names, speed and SNMP ifType
3. Built-in patterns
4. Default fallback

This means subinterfaces **always** receive the "virtual" type, even if:
- SNMP reports a different ifType
- A user pattern would match the interface name
- Speed-based detection would assign a different type


### VLAN Discovery

SNMP discovery uses Q-BRIDGE-MIB and vendor-specific overlays to discover VLANs and switchport membership.

On Cisco platforms publishing CISCO-VTP-MIB trunk tables, configured allowed VLANs are intersected with active VLANs to determine trunk membership. Ports configured to allow all VLANs (1–4094) use `tagged-all`; native VLANs are assigned only when carried. Missing or empty active membership data does not overwrite existing switchport configuration.

Cisco VTP VLAN names are used for VLANs discovered through qualifying interface membership. A VTP name alone does not create a VLAN entity. With `create_unknown_vlans: false`, interface-referenced VLANs with device-reported names are still emitted, but unnamed VLANs are not created as placeholders. `tagged-all` trunks do not generate individual VLAN entities from their allowed-VLAN bitmaps.

See [Interface ↔ VLAN associations](../../../docs/backends/snmp_discovery/supported_platforms.md#interface--vlan-associations) for platform-specific behavior and limitations.

### Module / ModuleBay Discovery

Opt-in emission of NetBox `Module` and `ModuleBay` entities on modular chassis, sourced from the standard ENTITY-MIB `entPhysicalTable`. Vendor-neutral — works on any device that populates the MIB (Cisco IOS / IOS-XE / NX-OS, Juniper, Arista, Aruba CX, Nokia SROS, and others).

Controlled by the `discover_modules` option under `config.options`:

| Mode | Behaviour |
|---|---|
| `off` *(default)* | No module / module-bay entities emitted. Zero behaviour change versus prior releases. |
| `linecards` | One `ModuleBay` + `Module` per top-level chassis slot — line cards and supervisors only. PSU and fan modules are classified for metric labelling but NOT emitted. |
| `full` | Everything `linecards` emits, plus one `ModuleBay` + `Module` per transceiver sub-bay. Interfaces are linked to the optic or line module holding them when the device populates `entAliasMappingTable`. |

Virtual-chassis-of-modular targets are supported from day one: when the device reports 2+ chassis members, modules are dispatched per-member using the same chassis inventory the VC path produces.

**Sub-bay rendering note (transient, `full` mode only).** Transceiver sub-bays are currently emitted device-rooted rather than nested under the parent line card, due to a Diode reconciler limitation. The transceiver `Module` still installs into the sub-bay via `Module.ModuleBay`, so per-port optic visibility is preserved; only the bay-under-linecard visual hierarchy is missing. This will be restored once the reconciler supports single-batch plan-and-apply.

#### Example

```yaml
policies:
  snmp_modular_chassis:
    config:
      schedule: "0 */6 * * *"
      options:
        discover_modules: linecards   # off | linecards | full
      defaults:
        site: "datacenter-01"
    scope:
      targets:
        - host: "10.0.0.1"
      authentication:
        protocol_version: "SNMPv2c"
        community: "public"
```


### Device Model Lookup
The `lookup_extensions_dir` specifies a directory containing device data YAML files that map SNMP device OIDs to human-readable device names. This allows snmp-discovery to provide meaningful device identification instead of raw OID values.

The bundled vendor tables are compiled into the `snmp-discovery` binary itself, which the orb-agent image ships alongside the agent, so they are always loaded. This setting is only needed when you want to add OIDs the bundled tables do not cover, or override a name they do. Files in this directory are merged **on top of** the bundled tables rather than replacing them, and where the same OID appears in both, your file wins.

#### File Format
Device lookup files must be in YAML format with a `.yaml` or `.yml` extension. Each file should contain a `devices` section that maps SNMP device OIDs to device names:

```yaml
devices:
  .1.3.6.1.4.1.9.1.1215: ciscoMwr2941DCA
  .1.3.6.1.4.1.9.1.489: catalyst2955C12
  .1.3.6.1.4.1.9.1.2101: ciscoASR92024TZM
  .1.3.6.1.4.1.9.1.2874: Catalyst 9300-48H
  .1.3.6.1.4.1.9.1.2276: Catalyst 6840-X-LE-40G
```

#### Example Device Lookup Files
The repository includes several pre-built device lookup files for popular vendors. These are included in the orb-discovery and orb-agent images.

- **Cisco devices**: `cisco.yaml` - Contains mappings for Cisco routers, switches, and other networking equipment
- **TP-Link devices**: `tplink.yaml` - Contains mappings for TP-Link switches and routers
- **Dell Networking**: `dell-networking.yaml` - Contains mappings for Dell networking equipment
- **Lenovo devices**: `lenovo.yaml` - Contains mappings for Lenovo networking equipment
- **Ruckus devices**: `ruckus.yaml` - Contains mappings for Ruckus wireless equipment

The full list of vendor device files is available [here](https://github.com/netboxlabs/orb-agent/tree/release/orb-discovery/snmp-discovery/lookup_extension).

#### Creating Custom Device Lookup Files
You can create custom device lookup files for your specific hardware or to override the name of a device model by:

1. Identifying the SNMP device ObjectIDs for your equipment (usually found in vendor MIB files)
2. Creating a YAML file with the format shown above. Ensure that ObjectIDs have a `.` prefix.
3. Placing the file in your `lookup_extensions_dir` directory

A file containing only the OIDs you care about is enough. You do not need to copy the bundled vendor files into this directory, because they are already compiled into the `snmp-discovery` binary and are loaded regardless:

```yaml
# /opt/orb/snmp-extensions/custom-cisco.yaml
devices:
  .1.3.6.1.4.1.9.1.3232: Catalyst 1300-24T-4G
  .1.3.6.1.4.1.9.1.3233: Catalyst 1300-24P-4G
```

Each OID is resolved independently, so a single file can cover as many models as you need and every device gets its own name under one policy. A model you add or change here also wins over the part number some vendors' chassis rows report for a standalone device (see the backend docs' Override precedence); stack members keep their own chassis models. A file can also carry a `modules:` section naming the module type for an `entPhysicalVendorType` OID, for modules that report no model name of their own. If you run the agent in a container, mount this directory into it.

The startup logs report how many files were read from the directory and the total number of device and module entries they registered, so you can confirm the directory was found and that your entries were counted. Two problems are called out per file, naming the file:

- a file whose `devices:` or `modules:` section cannot be parsed has that section skipped with a warning, rather than aborting the load, so one bad file does not cost you the others. A wrong value in one section does not drop the other's entries, but a file that is not valid YAML, is not a mapping of sections, or repeats a top-level key such as `devices:` contributes nothing. Indenting with tabs lands here, because YAML rejects them outright
- a file that parses but registers nothing, which is what a wrong or missing top-level key produces, is warned about individually

A file that loads cleanly is counted in the totals rather than logged by name, so if you need to confirm one specific file's contribution, put it in the directory on its own and compare the entry total.

#### How It Works
At startup, snmp-discovery builds a single OID-to-name table:

1. Loads the bundled vendor files, which are compiled into the `snmp-discovery` binary
2. If `lookup_extensions_dir` is set, loads every `.yaml` and `.yml` file in it and merges those entries over the bundled ones, so an OID present in both resolves to your value

Then, for each device it scans:

1. Retrieves the device's SNMP system object ID (sysObjectID)
2. Looks that OID up in the merged table and uses the name it finds
3. If no entry matches, falls back to the raw OID value

This provides much more meaningful device identification in your discovery results, making it easier to understand what equipment has been discovered on your network.

### Primary IP Assignment

When an SNMP discovery scan completes, `snmp-discovery` populates the device's `primary_ip4` field with the target host address — **but only if that address was also discovered as an interface IP during the walk**. The verification step avoids recording unreachable or unvalidated addresses in NetBox.

Hostname targets are resolved via DNS once per scan (2s timeout); only IPv4 results are considered for matching. If the target cannot be resolved, is IPv6, or no discovered interface IP matches, the device is emitted with `primary_ip4` left unset. Only IPv4 is supported today.

## Run snmp-discovery
snmp-discovery can be run by cloning its git repo
```sh
git clone https://github.com/netboxlabs/orb-agent.git
cd orb-agent/orb-discovery/snmp-discovery/
make bin
build/snmp-discovery --diode-target grpc://192.168.31.114:8080/diode  --diode-client-id '${DIODE_CLIENT_ID}' --diode-client-secret '${DIODE_CLIENT_SECRET}'
```

### ⚠️ Warning
Be **AWARE** that executing a policy with only targets defined will use default SNMP parameters:

- **Protocol Version**: v2c (if not specified)
- **Community**: "public" (if not specified for v1/v2c)
- **Port**: 161 (standard SNMP port, if not specified)

Always ensure proper authentication is configured for production environments to avoid security risks.

### Docker Image

`snmp-discovery` is built from source into the `netboxlabs/orb-agent` image
(from `orb-discovery/snmp-discovery` in this repo); there is no standalone
`snmp-discovery` image. Run it via the agent image, which launches the backend
on demand, or use orb-test-lab for local testing.

### Routes (v1)

#### Get runtime and capabilities information

<details>
 <summary><code>GET</code> <code><b>/api/v1/status</b></code> <code>(gets network runtime data)</code></summary>

##### Parameters

> None

##### Responses

> | http code     | content-type                      | response                                                            |
> |---------------|-----------------------------------|---------------------------------------------------------------------|
> | `200`         | `application/json; charset=utf-8` |  `{"start_time": "2024-12-03T17:56:53.682805366-03:00", "up_time_seconds": 3678, "version": "0.1.0" }`                    |

##### Example cURL

> ```sh
>  curl -X GET -H "Content-Type: application/json" http://localhost:8073/api/v1/status
> ```

</details>

<details>
 <summary><code>GET</code> <code><b>/api/v1/capabilities</b></code> <code>(gets snmp-discovery capabilities)</code></summary>

##### Parameters

> None

##### Responses

> | http code     | content-type                      | response                                                            |
> |---------------|-----------------------------------|---------------------------------------------------------------------|
> | `200`         | `application/json; charset=utf-8` | `{"supported_args":["targets, ports"]}`      |

##### Example cURL

> ```sh
>  curl -X GET -H "Content-Type: application/json" http://localhost:8073/api/v1/capabilities
> ```

</details>

#### Policies Management


<details>
 <summary><code>POST</code> <code><b>/api/v1/policies</b></code> <code>(Creates a new policy)</code></summary>

##### Parameters

> | name      |  type     | data type               | description                                                           |
> |-----------|-----------|-------------------------|-----------------------------------------------------------------------|
> | None      |  required | YAML object             | yaml format specified in [Policy RFC](#policy-rfc)                    |
 

##### Responses

> | http code     | content-type                       | response                                                            |
> |---------------|------------------------------------|---------------------------------------------------------------------|
> | `201`         | `application/json; charset=UTF-8`  | `{"detail":"policy 'policy_name' was started"}`                     |
> | `400`         | `application/json; charset=UTF-8`  | `{ "detail": "invalid Content-Type. Only 'application/x-yaml' is supported" }`|
> | `400`         | `application/json; charset=UTF-8`  | Any other policy error                                              |
> | `403`         | `application/json; charset=UTF-8`  | `{ "detail": "config field is required" }`                          |
> | `409`         | `application/json; charset=UTF-8`  | `{ "detail": "policy 'policy_name' already exists" }`               |
 

##### Example cURL

> ```sh
>  curl -X POST -H "Content-Type: application/x-yaml" --data-binary @policy.yaml http://localhost:8073/api/v1/policies
> ```

</details>

<details>
 <summary><code>DELETE</code> <code><b>/api/v1/policies/{policy_name}</b></code> <code>(delete a existing policy)</code></summary>

##### Parameters

> | name              |  type     | data type      | description                         |
> |-------------------|-----------|----------------|-------------------------------------|
> |   `policy_name`   |  required | string         | The unique policy name              |

##### Responses

> | http code     | content-type                      | response                                                            |
> |---------------|-----------------------------------|---------------------------------------------------------------------|
> | `200`         | `application/json; charset=UTF-8` | `{ "detail": "policy 'policy_name' was deleted" }`                  |
> | `404`         | `application/json; charset=UTF-8` | `{ "detail": "policy 'policy_name' not found" }`                    |

##### Example cURL

> ```sh
>  curl -X DELETE http://localhost:8073/api/v1/policies/policy_name
> ```

</details>
