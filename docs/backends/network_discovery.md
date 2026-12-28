# Network Discovery
The network discovery backend leverages [NMAP](https://nmap.org/) to scan networks and discover IP information.

## Diode Entities
The network discovery backend uses [Diode Go SDK](https://github.com/netboxlabs/diode-sdk-go) to ingest the following entities:

* [IP Address](https://github.com/netboxlabs/diode-sdk-go/blob/develop/docs/examples/ip_address/main.go)

IP addresses support VRF, Tenant, Role, Description, Comments and Tags via `defaults`.

The name a reverse lookup returns for an address becomes the IP's `dns_name`,
lowercased. NetBox accepts only letters, digits, hyphens and underscores in a
label. nmap, which does the lookup, prints an asterisk in place of any
character it will not pass, a space inside a DNS label for instance, and lets
a few others through that NetBox rejects; every such character becomes a
hyphen, so a name nmap printed as `abc1234-vendor*model*unit.example.net`
arrives as `abc1234-vendor-model-unit.example.net`. A name with no form
NetBox accepts, one with an empty label, longer than 255 characters or left
with no letter or digit, is left off; the address is still sent, and a
`dns_name` NetBox already holds for it stays as it is. In either case the
name as nmap gave it is kept under `hostnames` in the IP's comments, unless
the policy sets `defaults.comments`, which the backend does not add to, or
turns off `options.emit_scan_metadata`. A name that needed no change is not
recorded, so this changes nothing in the comments of an IP whose name was
already acceptable. Each run logs how many names it replaced or left off. A
name that was already accepted with an asterisk, which NetBox allows as a
leading wildcard label, changes on the next run, since nmap's asterisk never
marks a wildcard.

## Configuration
The `network_discovery` backend does not require any special configuration, though overriding `host` and `port` values can be specified. The backend will use the `diode` settings specified in the `common` subsection to forward discovery results.


```yaml
orb:
  backends:
    common:
      diode:
        target: grpc://192.168.0.100:8080/diode
        client_id: ${DIODE_CLIENT_ID}
        client_secret: ${DIODE_CLIENT_SECRET}
        agent_name: agent01
    network_discovery:
      host: 192.168.5.11 # default localhost
      port: 8863 # default: a free port on a loopback host, 8073 otherwise
      log_level: ERROR # default INFO
      log_format: JSON # default TEXT

```

The `target` in this example is for a self-hosted Diode server. For NetBox Enterprise on Embedded Cluster, or on Helm with the Gateway API, use `grpcs://<host>` with no path: from 2.6.0, a target that ends in `/diode` fails there. For NetBox Enterprise behind an nginx Ingress, use `grpcs://<host>/diode`. See [Client Target](https://netboxlabs.com/docs/enterprise/helm/configuration/diode/#client-target).

## Policy
Network discovery policies are broken down into two subsections: `config` and `scope`.

### Config
Config defines data for the whole scope and is optional overall.

| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| schedule | cron format | no  |  If defined, it will execute scope following cron schedule time. If not defined, it will execute scope only once  |
| defaults | map | no  |  key value pair that defines default values  |
| options | map | no | Per-policy toggles, see [Options](#options). |
| timeout | int | no | Timeout in minutes for the nmap scan operation. The default value is 5 minutes.

#### Options

| Key | Type | Description |
|:---:|:----:|:-----------:|
| emit_scan_metadata | bool | Write the scan result into each discovered IP's comments: every port nmap lists with its state, a count of the ports it summarised, the reverse hostname when it had to change to fit `dns_name` or was left off, the MAC address, and nmap's best OS guess when `scope.os_detection` is on. nmap reports a MAC address only for hosts on the same network segment as the agent, and only when it can send raw packets. In Docker, the default bridge network puts the container on a segment of its own, so the container needs --net=host. Defaults to `true`. Set `false` to send no comments, so the comments in NetBox stay as they are, including ones an earlier run wrote. When `defaults.comments` is set, that text is sent instead of the scan result, whatever this option says. With it off, a reverse hostname that had to change or was left off is not recorded anywhere; each run still logs how many there were. |
| emit_ipv6_link_local_addresses | bool | Send IPv6 link-local addresses (`fe80::/10`) that the IPv6 scan finds, without their zone. Defaults to `false`: a link-local address is only unique on its own link, and Diode matches an IP address by its address and VRF, so the same address found on two links would point at one NetBox IP address. Only a link-local target finds a link-local host, so a run that leaves one out logs a warning with the count. |

```yaml
policies:
  network_1:
    config:
      options:
        emit_scan_metadata: false
    scope:
      targets: [192.0.2.0/24]
```

#### Defaults
Current supported defaults:

|  Key  | Type | Description  |
|:-----:|:----:|:-------------:|
| vrf | string \| map | VRF to assign to discovered IP addresses. Accepts a bare VRF name or a map with `name` + optional `rd` / `tenant` / `description` / `comments` / `tags` (see [VRF map](#vrf-map) below). Use the map form with `tenant` when the VRF belongs to a tenant in NetBox, so Diode matches it instead of creating a second VRF. |
| rd | str | Route Distinguisher (RD) for the VRF (only used when `vrf` is set). Optional; when omitted the VRF is emitted without an RD so NetBox can match an existing VRF whose `rd` is null. Equivalent to `vrf.rd`; a policy that sets both to different values is refused. |
| tenant | string \| map | Tenant to assign to discovered IP addresses. Accepts a bare tenant name or a map with `name` + optional `group` / `description` / `comments` / `tags` (see [Tenant map](#tenant-map) below). Use the map form when the tenant already exists in a tenant group so Diode matches it instead of planning a create. |
| role | str | Role to assign to discovered IP addresses |
| comments | str | Comments for discovered IPs, sent on every run in place of the scan metadata (see [Options](#options)) |
| description | str | NetBox Description data to be added to discovered IP |
| tags | list | NetBox Tags to be added to discovered IP |
| network_mask | int | Default network mask to be applied to IPv4 (default: 32) |
| ipv6_network_mask | int | Default network mask to be applied to IPv6, from 1 to 128 (default: 128). `network_mask` applies to IPv4 only. |

##### Tenant map
The `defaults.tenant` field accepts either a bare string (tenant name) or a map:

| Parameter | Type | Description |
|---------|----|-----------|
| name | string | Tenant name (required when using the map form) |
| group | string | Tenant group name |
| description | string | Tenant description |
| comments | string | Tenant comments |
| tags | list | Tenant tags |

Example — match an existing grouped tenant:

```yaml
defaults:
  tenant:
    name: "Example Tenant GmbH"
    group: "Example Group"
```

##### VRF map
The `defaults.vrf` field accepts either a bare string (VRF name) or a map:

| Parameter | Type | Description |
|---------|----|-----------|
| name | string | VRF name (required when using the map form) |
| rd | string | Route Distinguisher, equivalent to `defaults.rd` |
| tenant | string \| map | Tenant the VRF belongs to, in the same form as `defaults.tenant` (see [Tenant map](#tenant-map)) |
| description | string | VRF description, written to the VRF on every run |
| comments | string | VRF comments, written to the VRF on every run |
| tags | list | VRF tags, added to the VRF's existing tags |

Any other key in the map, or in its tenant map, is refused, so a misspelt key such as `tenant` or `group` is not silently dropped.

`defaults.tenant` applies to the discovered IP addresses only and does not set the VRF's tenant. Diode matches a VRF without an RD by its name and tenant, so when the VRF belongs to a tenant in NetBox, name that tenant under `vrf`. Otherwise Diode creates a second VRF with the same name and no tenant.

When the VRF has an RD in NetBox, set `rd` too. Diode then finds the VRF by its RD alone and writes the policy's VRF name, and tenant when set, onto it, so both must match what NetBox holds.

When `defaults.tenant` and `vrf.tenant` name the same tenant, write them identically, for example with the anchor below. Diode trims names and, when a tenant's name and group match no tenant, falls back to its slug whatever its group, so names with the same slug, for example ones that differ only in case or accents, or by a space against a hyphen, are one tenant to it. If the two copies of that tenant disagree on its name, group, `description`, `comments`, `tags` or the order of its tags, Diode refuses every address, rewrites the tenant on every run or creates a second tenant of that name, depending on what NetBox already holds, so such a policy is refused, as is one that writes a tenant group two ways.

If an earlier run already created the extra tenant-less VRF, discovered addresses are created again in the tenant's VRF once the policy names its tenant. Reassign or delete the addresses left in the extra VRF, then delete that VRF.

Example: match an existing VRF that belongs to a grouped tenant:

```yaml
defaults:
  vrf:
    name: "Example VRF"
    tenant:
      name: "Example Tenant GmbH"
      group: "Example Group"
```

When the IP addresses and the VRF share a tenant, a YAML anchor avoids repeating it:

```yaml
defaults:
  tenant: &owner
    name: "Example Tenant GmbH"
    group: "Example Group"
  vrf:
    name: "Example VRF"
    tenant: *owner
```

### Scope
The scope defines a list of targets to be scanned.

| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| targets | list | yes  | The targets that NMAP will scan. These can be specified as IP addresses (192.168.1.1, 2001:db8::1), IPv4 ranges (192.168.1.10-20), IP subnets with mask (192.168.1.0/24, 2001:db8::/120) or resolvable domain names. IPv6 targets are scanned in their own nmap run; see [IPv6 targets](#ipv6-targets). |
| fast_mode | bool | no | Fast mode - Scan fewer ports than the default scan (-F). |
| timing | int | no | Set timing template, higher is faster (-T<0-5>). |
| ports | list | no | Only scan specified ports (-p). Sample: [22,161,162,443,500-600,8080]. |
| exclude_ports | list | no | Exclude the specified ports from scanning. Sample: [23, 9000-12000]. |
| ping_scan | bool | no | Ping Scan (-sn) - disable port scan. If `scan_types` is defined, `ping_scan` will be ignored. |
| top_ports | int | no | Scan <number> most common ports (--top-ports). |
| max_retries | int | no | Caps number of port scan probe retransmissions (--max-retries). |
| scan_types | list | no | Scan technique to be used by NMAP. Supports [udp,connect,syn,ack,window,null,fin,xmas,maimon,sctp_init,sctp_cookie_echo,ip_protocol]. If more than one TCP scan type (`connect,syn,ack,window,null,fin,xmas,maimon`) is defined, only the fist one will be applied. |
| dns_servers | list | no | Specify alternate DNS servers for DNS resolution (--dns-servers). |
| os_detection | bool | no | Enables NMAP OS detection (-O), which needs raw-socket privileges. The best guess (its name and accuracy, and its vendor, family, OS generation, type and CPEs) is written into each discovered IP's comments as `os`, with the rest of the scan result, so not when `defaults.comments` is set or `options.emit_scan_metadata` is `false`. nmap's guess and its accuracy can differ from one scan to the next, so a scheduled policy can rewrite those comments on a run where nothing else changed. |
| use_target_masks | bool | no | When enabled (default: True), applies the most specific subnet mask from the defined targets to discovered IPs. Only affects targets defined as subnets (e.g., 192.168.1.0/24), not ranges or individual IPs. An IPv6 subnet target is /112 or narrower, so its mask is rarely the link's real prefix; see [IPv6 targets](#ipv6-targets) before using it with IPv6 subnets. |
| icmp_echo      | bool | no | Enables ICMP Echo discovery (-PE). Sends ICMP Echo Request (ping) probes to detect live hosts. |
| icmp_timestamp | bool | no | Enables ICMP Timestamp discovery (-PP). Uses ICMP Timestamp Requests to discover hosts that respond to this type of probe. IPv4 only: the IPv6 scan runs without it. |
| icmp_netmask   | bool | no | Enables ICMP Netmask discovery (-PM). Sends ICMP Address Mask Request packets to identify responsive hosts. IPv4 only: the IPv6 scan runs without it. |
| skip_host      | bool | no | Enables skip host discovery (-Pn). This option skips the host discovery stage altogether. |

### IPv6 targets
nmap scans one address family at a time, so a policy runs nmap once for each address family it has targets in: first over its IPv4 addresses, ranges and subnets and its domain names, then over its IPv6 addresses and subnets with `-6`. Both runs share the policy's `timeout`, and the hosts they find are sent to Diode in one ingest. A domain name is scanned over IPv4 only.

- nmap scans IPv6 addresses and subnets, not ranges: a policy with a target such as `2001:db8::1-20` is refused. So is any other target with a colon that is not an IPv6 address or subnet, such as `192.0.2.1:22` (ports go in `ports`), and an IPv4 address written as IPv6, such as `::ffff:192.0.2.1` (write `192.0.2.1`).
- nmap probes a subnet address by address, and an IPv6 /64 holds 2^64 addresses, so a scan of one never ends. A policy with an IPv6 subnet wider than /112 (65,536 addresses, as many as an IPv4 /16) is refused; list the host addresses or narrower subnets instead.
- An IPv6 address gets `defaults.ipv6_network_mask` (default 128) when no subnet target holds it or `use_target_masks` is off.
- With `use_target_masks` on (the default), an address found through an IPv6 subnet target gets that subnet's mask, /112 or narrower, which is rarely its link's real prefix (usually /64). Diode matches an IP address by its address and VRF, so that mask replaces the one NetBox holds. To send the real prefix instead, turn `use_target_masks` off and set `defaults.ipv6_network_mask`, for example to 64. That turns target masks off for the policy's IPv4 targets too, so keep those in a policy of their own.
- An IPv6 link-local address (`fe80::/10`) is sent only when `options.emit_ipv6_link_local_addresses` is on, and then without its zone (`fe80::1%eth0` becomes `fe80::1/128`).
- `icmp_timestamp` and `icmp_netmask` are IPv4 pings, and nmap stops when `-6` comes with either, so the IPv6 run goes without them and the run logs a warning.
- When a policy has targets of both families and one of the two nmap runs fails, the hosts the other found are still sent. The policy's run is marked failed with the error of each run that failed, prefixed `ipv4 scan:` or `ipv6 scan:`, and counted once in `discovery_failure`, with the first failure's reason. A timeout in the IPv4 run leaves the IPv6 one unrun.
- The agent needs an IPv6 route to the targets. Docker's default bridge network gives a container none unless IPv6 is enabled on it; with `--net=host` the container uses the host's.

### Sample
A sample policy including all parameters supported by the network discovery backend.
```yaml
orb:
  ...
  policies:
    network_discovery:
      discovery_1:
        config:
          schedule: "* * * * *"
          timeout: 5
          options:
            emit_scan_metadata: true
            emit_ipv6_link_local_addresses: false
          defaults:
            description: IP discovered by network discovery
            tags: [net-discovery, orb-agent]
            # ipv6_network_mask: 64
            # tenant: customer-a
            # tenant: { name: customer-a, group: customers }
            # vrf: { name: example-vrf, tenant: customer-a }
        scope:
          targets: 
            - 192.168.7.32
            - 192.168.7.30-40 # IP range
            - 192.168.7.0/24 # IP subnet
            - 2001:db8::/120 # IPv6 subnet, scanned with -6
            - google.com # dns lookup
          fast_mode: True
          max_retries: 0

```
### ⚠️ Warning
Be **AWARE** that executing a policy with only targets defined is equivalent to running `nmap <targets>`, which in turn is the same as executing `nmap -sS -p1-1000 --open -T3 <target>`:

- `-sS` → SYN scan (stealth scan, requires root privileges)
- `-p1-1000` → Scans the top 1000 most common ports
- `--open` → Only shows open ports
- `-T3` → Uses the default timing template (T3 is the standard speed)

## Metrics

When the agent's [`common.otlp`](../configs/agent_yaml.md#commonotlp) `grpc` endpoint is set, network discovery exports these metrics. The run metrics carry the policy name in `policy`.

| Metric | Type | Description |
|--------|------|-------------|
| `policy_executions` | counter | Runs started. |
| `discovery_success` | counter | Runs that completed: the scans left no address to send, or the ingest succeeded. |
| `discovery_failure` | counter | Runs that failed, with the reason in `error` (below). |
| `discovered_hosts` | gauge | Hosts the run's scans found, IPv4 and IPv6 together. Not recorded when a scan failed, since the count would be short. |
| `discovery_latency` | histogram | Time a run took, from the start of its scan to the end of its ingest, in milliseconds. |
| `active_policies` | up-down counter | Policies running. |
| `api_requests`, `api_response_latency` | counter, histogram | Requests to the backend's API, and the time each took. |

A run stopped with its policy counts in neither `discovery_success` nor `discovery_failure`. The `error` attribute of `discovery_failure` is one of:

| Value | The run failed because |
|-------|------------------------|
| `timeout` | the scan ran past the policy's `timeout`. |
| `requires_root` | nmap needs raw-socket privileges for an option the policy sets. See [Rootless Podman Deployment](#rootless-podman-deployment). |
| `nmap_not_installed` | there is no nmap binary on the backend's `PATH`. |
| `resolve_name` | nmap could not resolve a name, such as a target's. |
| `parse_output` | nmap's output could not be read. |
| `out_of_memory` | nmap could not allocate memory. |
| `scanner_setup` | the scan could not be set up from the policy. |
| `ingest` | the scan succeeded, but Diode did not take its results. |
| `scan_failed` | of any other nmap failure. |

The run's status and the backend's log carry the full error.

## Rootless Podman Deployment

Network discovery can be run with podman in two modes: privileged (with sudo) or rootless (without sudo). The choice depends on your security requirements and the scan types you need.

### Limitations

NMAP's default behavior uses privileged network operations that require raw socket access:
- **SYN scans** (`-sS`) require `CAP_NET_RAW` capability
- **ICMP host discovery** (ping scans) requires raw socket creation
- **Rootless containers** cannot obtain true privileged capabilities, even with `--privileged` flag

When running podman without root privileges, these operations will fail with "Operation not permitted" errors.

### Option 1: Privileged Mode (with sudo)

For full NMAP functionality including SYN scans, ICMP discovery, and OS detection, run podman with sudo:

```bash
sudo podman run -d --privileged --net=host \
  --name orb \
  -v /home/user/orb:/opt/orb \
  -e DIODE_CLIENT_ID \
  -e DIODE_CLIENT_SECRET \
  netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```

**Advantages:**
- All NMAP scan types available
- ICMP host discovery works
- OS detection supported
- No configuration restrictions

**Disadvantages:**
- Requires sudo/root access
- Higher security risk

### Option 2: Rootless Mode (without sudo)

For rootless operation, use TCP connect scans which don't require raw sockets:

```bash
podman run -d --privileged --net=host \
  --name orb \
  -v /home/user/orb:/opt/orb \
  -e DIODE_CLIENT_ID \
  -e DIODE_CLIENT_SECRET \
  netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```

**Required Configuration:**

Your policy **must** include these settings:

```yaml
orb:
  policies:
    network_discovery:
      rootless_policy:
        scope:
          targets: [192.168.1.0/24]
          scan_types: [connect]  # TCP connect scan only
          skip_host: true         # Skip ICMP host discovery
          # fast_mode must be false (default) or omitted
          ports: [22, 80, 443, 8080]  # Recommended: specify ports
```

**Critical Requirements:**
1. `scan_types: [connect]` - Uses TCP connect scan (`-sT`) which doesn't require raw sockets
2. `skip_host: true` - Skips ICMP host discovery (`-Pn` flag), assumes all hosts are up
3. `fast_mode` must be `false` or omitted - Fast mode triggers operations requiring privileges

**Advantages:**
- No sudo/root required
- Lower security risk
- Suitable for restricted environments

**Disadvantages:**
- TCP connect scan only (slower, more detectable)
- No ICMP host discovery
- No OS detection
- Must manually specify or skip certain scan options

### Troubleshooting

**Error: "Couldn't open a raw socket. Error: Operation not permitted"**
- Cause: NMAP trying to use privileged scan types in rootless mode
- Solution: Ensure `scan_types: [connect]` and `skip_host: true` are set

**Error: "dnet: Failed to open device eth0"**
- Cause: NMAP attempting ICMP or privileged operations
- Solution: Add `skip_host: true` to skip host discovery

**Error: "this feature requires root privileges" or "exit status 1" in logs**
- Cause: NMAP command failed, often due to privilege issues
- Solution: Check that `fast_mode` is not set to `true`, verify rootless configuration

**Scan completes but finds no hosts:**
- Cause: `skip_host: false` (default) attempts ICMP discovery which fails silently
- Solution: Set `skip_host: true` to assume all targets are up
