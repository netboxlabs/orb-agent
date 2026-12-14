# Flow

Handler type: `flow`

- [Example of policy](#example-of-policy-with-input-flow-and-handler-flow)
- [Metrics Group](#metrics-group)
- [Filters](#filters)
- [Configurations](#configurations)

## Example of policy with input flow and handler FLOW

```yaml
handlers:
    window_config:
        deep_sample_rate: 95
        num_periods: 6
    modules:
        my_flow:
            type: flow
            config:
                sample_rate_scaling: false
                topn_count: 7
                device_map:
                  192.168.3.32:
                    name: Device1
                    description: This is a device map example
                    interfaces:
                      2:
                        name: Prov1
                        description: This is an interface map example
                summarize_ips_by_asn: true
                exclude_unknown_asns_from_summarization: true
                exclude_asns_from_summarization:
                  - 16509
                exclude_ips_from_summarization:
                  - 192.168.3.32/32
            metric_groups:
                enable:
                    - cardinality
                    - counters
                    - top_geo
                    - by_packets
                    - by_bytes
                    - conversations
                    - top_ports
                    - top_ips
                    - top_interfaces
                    - top_ips_ports
                    - top_tos
            filter:
                only_ports:
                    - 10853
                    - 10860-10890
                only_device_interfaces:
                    192.0.2.10:
                        - 2
                only_directions: ["in"]
                only_ips:
                  - 192.168.2.1/24
                  - 192.0.2.38/32
                geoloc_notfound: true
                asn_notfound: true
input:
  input_type: flow
  tap: default_flow
kind: collection
```


## Summarizing by ASN

A busy flow collector produces far more distinct IPs than are useful to store.
Summarizing by ASN collapses them, and the exclusions keep the aggregate
meaningful: drop the ASNs you do not want folded in, and drop the addresses that
resolve to no ASN at all rather than letting them pile into one bucket.

`only_device_interfaces` narrows this further to named devices and their SNMP
interface indices. It is a map keyed by device IP.

```yaml
handlers:
  modules:
    flow_by_asn:
      type: flow
      config:
        summarize_ips_by_asn: true
        exclude_unknown_asns_from_summarization: true
        exclude_asns_from_summarization:
          - 64496
        subnets_for_summarization:
          - 0.0.0.0/24
          - ::/64
      filter:
        only_device_interfaces:
          192.0.2.1: [1, 2, 3]
          192.0.2.2: [1, 2, 3]
      metric_groups:
        disable:
          - all
        enable:
          - counters
          - by_bytes
          - top_ports
          - top_ips
          - top_tos
input:
  input_type: flow
  tap: my_flow_tap
kind: collection
```

## Metrics Group

- [Check the flow metrics belonging to each group](../metrics.md#flow-metrics)

|   Metric Group   | Default  |
|:----------------:|:--------:|
|  `cardinality`   | enabled  |
|    `counters`    | enabled  |
|   `by_packets`   | enabled  |
|    `by_bytes`    | enabled  |
|    `top_ips`     | enabled  |
|   `top_ports`    | enabled  |
| `top_ips_ports`  | enabled  |
|    `top_geo`     | disabled |
| `conversations`  | disabled |
| `top_interfaces` | disabled |
|    `top_tos`     | disabled |

## Filters

|                       Filter                        |  Type   | Input |
|:---------------------------------------------------:|:-------:|:-----:|
| [`only_device_interfaces`](#only_device_interfaces) |  *map*  | FLOW  |
|        [`only_directions`](#only_directions)        | *str[]* | FLOW  |
|            [`only_ips`](#only_ips)             | *str[]* | FLOW  |
|          [`only_ports`](#only_ports)           | *str[]* | FLOW  |
|     [`geoloc_notfound`](#geoloc_notfound)      | *bool*  | FLOW  |
|        [`asn_notfound`](#asn_notfound)         | *bool*  | FLOW  |

### only_device_interfaces

Type: *map*

Input: FLOW

`only_device_interfaces` filters data by only retaining flows coming from the specific devices and interfaces defined in this filter.

The difference between `only_device_interfaces` and `only_ips` is that `only_ips` filters based on the IPs observed *inside* the flows, while `only_device_interfaces` filters based on the device and interface *sending* the flows.

A device is keyed by its IP address: for Netflow and IPFIX, the address the datagrams come from; for sFlow, the agent address inside them. When that address is IPv4, the key is the IPv4 address, even when the datagrams reach a [dual-stack `::` listener](../inputs/README.md#choosing-a-port-and-flow-type) or the sFlow agent address is carried in IPv4-mapped form. A key written in that form, such as `::ffff:192.0.2.10`, matches the same device as `192.0.2.10`. If both are present, the `192.0.2.10` entry is used. Other IPv6 keys must be written as pktvisor prints them: lowercase, without leading zeros in a group, and with the longest run of two or more zero groups shortened to `::`, such as `2001:db8::1`.

The `only_device_interfaces` filter usage syntax is:

```yaml
only_device_interfaces:
  device:
    - interface
```
Example:
```yaml
only_device_interfaces:
  192.0.2.10:
    - 2 #interface index as int
    - 4-10 #a range: interfaces 4 to 10 inclusive
    - "1" #interface index as str
  192.0.2.38: [9, 4-10]
  192.0.2.32:
    - "*" #all interfaces
```

### only_directions

Type: *str[]*

`only_directions` filters data by its direction. Options are: "in" and/or "out".

The `only_directions` filter usage syntax is:

```yaml
only_directions: [str]
```
Example:
```yaml
only_directions:
    - "in"
```

### only_ips

Type: *str[]*

Input: FLOW

To filter data only from certain source OR destination, you can use `only_ips` filter, for which CIDR (Inter-Domain Routing Classes) ranges are supported.

The `only_ips` filter usage syntax is:

```yaml
only_ips:
  - array
```
Example:
```yaml
only_ips:
  - 192.168.1.1/24
  - 192.0.2.38/32
```

### only_ports

Type: *str[]*

Input: FLOW

`only_ports` filter only filters data being sent to or received on one of the selected TCP/UDP ports (or range of ports).

The `only_ports` filter usage syntax is:

```yaml
only_ports:
  - array
```
Example:
```yaml
only_ports:
  - 10853 #port can be passed as int
  - "10854" #port can be passed as str
  - 10860-10890 #range from 10860 to 10890. All ports in this interval will be accepted
```

### geoloc_notfound

Type: *bool*

Input: FLOW

The source and destination IPs are used to determine the geolocation to know where the data is from and where it is going. When the IPs refer to a region found in the standard databases, the city, state and country (approximated) are returned. However, when it is not possible to determine the IP geolocation, a `not found` is returned.

The `geoloc_notfound` filter usage syntax is:

```yaml
geoloc_notfound: true
```

### asn_notfound

Type: *bool*

Input: FLOW

Based on source and destination IP, it is possible to determine the ASN (Autonomous System Number). When the IP of the source or destination belongs to some not known ASN in the standard databases, a `not found` is returned.

The `asn_notfound` filter usage syntax is:

```yaml
asn_notfound: true
```

## Configurations

- [sample_rate_scaling](#sample_rate_scaling): *bool*


- [enrichment](#enrichment): *bool*

- [device_map](#device_map): *map*

- [summarize_ips_by_asn](#summarize_ips_by_asn): *bool*

- [exclude_asns_from_summarization](#exclude_asns_from_summarization): *str[]*

- [exclude_unknown_asns_from_summarization](#exclude_unknown_asns_from_summarization): *bool*

- [subnets_for_summarization](#subnets_for_summarization): *str[]*

- [exclude_ips_from_summarization](#exclude_ips_from_summarization) *str[]*

- [recorded_stream](#recorded_stream). Presence-based.

- [Abstract configurations](README.md#abstract-configurations).

### sample_rate_scaling

Routers usually sample flow: they report 1 packet in N, and the counts in each flow record
are of the sampled packets. The flow handler multiplies the packets and bytes of each flow by
its sampling rate, so the metrics show the traffic that crossed the device. It is on by
default. To show the counts as the exporter sent them:

```yaml
sample_rate_scaling: false
```

Where the handler finds the rate:

| Protocol | Rate |
| --- | --- |
| sFlow | the sampling rate of each sample |
| NetFlow v5 | the sampling interval in the datagram header. The 2 bits of sampling mode in front of it are ignored. |
| NetFlow v9 | the `SAMPLING_INTERVAL` (34) or `FLOW_SAMPLER_RANDOM_INTERVAL` (50) field of the record |
| IPFIX | the `samplingInterval` (34) or `samplerRandomInterval` (50) field of the record. Without it, `samplingPacketInterval` (305) and `samplingPacketSpace` (306) together, then `samplingProbability` (311): the first that gives a rate is used. |

A rate is a whole number from 1 to 4294967295. The rates that IPFIX gives as packets taken
and skipped, or as a probability, are rounded to the nearest whole number: a probability of
0.3 is 1 packet in 3. A rate field of 0 is no rate. The scaled count of a flow record stops
at 18446744073709551615 instead of wrapping.

The handler does not yet read the rate from NetFlow v9 and IPFIX options records, which is
where most exporters send it. For an exporter that sends no rate with its flows, set the
device's [`sample_rate`](#sampling-rate-of-a-device) in `device_map`. Two metrics of each
device show the rates in use, both in the `counters` group:

- `flow_top_sampling_rates`, with the label `sampling_rate`: the number of flow records that
  had each rate. `topn_count` limits it, but `topn_percentile_threshold` does not apply to
  it: a rate that few records have is still shown.
- `flow_records_unknown_sampling_rate`: the number of flow records with no known rate.
  NetFlow and IPFIX records with no rate are counted as sent, so a device with many of them
  probably shows a small part of its traffic. An sFlow sample with a rate of 0 counts no
  packets and no bytes while `sample_rate_scaling` is on.

Both count only the flow records that pass the [filters](#filters), as `flow_records_flows`
does, and the handler reports both when `sample_rate_scaling` is false too.

Scaling NetFlow and IPFIX needs an orb-agent release later than 2.18.0. Up to 2.18.0 only
sFlow is scaled. After the upgrade, the counts of a NetFlow or IPFIX exporter that sends its
rate in the fields above, in the NetFlow v5 header or in its flow records, are multiplied by
that rate. A rate sent only in options records still leaves the counts as sent. Set
`sample_rate_scaling: false` to keep the counts as they were. The same release also reads a
NetFlow v9 or IPFIX byte or packet count sent in 8 bytes whole: up to 2.18.0, a count of
4294967296 or more was cut to its low 32 bits.

### enrichment

Enrichment applies the [`device_map`](#device_map) names to the flow data. A device's
[sampling rate](#sampling-rate-of-a-device) applies whether enrichment is on or off.

It is **on by default**: it is active unless the key is set to `false`, so
setting it to `true` changes nothing. To turn it off:

```yaml
enrichment: false
```

### device_map

This configuration allows the user to assign a custom name to devices and interfaces, and to set the [sampling rate](#sampling-rate-of-a-device) of a device. The names apply only while [enrichment](#enrichment) is on, which it is unless `enrichment: false` is set.

Devices are keyed by IP address as in [`only_device_interfaces`](#only_device_interfaces), including keys written in IPv4-mapped form.

The `device_map` configuration usage syntax is:

```yaml
device_map:
  device_ip:
    name: "str" #name is required
    description: "Optionally set a description"
    interfaces: #required
        interface:
            name: "str" #required
            description: "Optionally set a description"
```
Example:
```yaml
device_map:
  192.168.2.32:
    name: Cisco
    description: This is a device map example
    interfaces:
      2:
        name: GoogleProv
        description: This is an interface map example
```

#### Sampling rate of a device

A `device_map` entry can also give the device's sampling rate, for an exporter that sends
no rate with its NetFlow or IPFIX flows (see [`sample_rate_scaling`](#sample_rate_scaling)):

```yaml
device_map:
  192.0.2.1:
    name: router-a
    sample_rate: 1000
    interfaces: {}
```

`sample_rate` is a whole number from 1 to 4294967295: the device samples 1 packet in that
many. It applies only to NetFlow and IPFIX flows that carry no rate: a rate that the exporter
sends is used instead. If the exporter sends a wrong rate, `sample_rate_override: true` makes
`sample_rate` apply to all of the device's NetFlow and IPFIX flows:

```yaml
device_map:
  192.0.2.1:
    name: router-a
    sample_rate: 1000
    sample_rate_override: true
    interfaces: {}
```

`pktvisord` refuses the policy when:

- `sample_rate` is not a whole number from 1 to 4294967295;
- `sample_rate_override` is not `true` or `false`;
- `sample_rate_override` is `true` and there is no `sample_rate`.

The agent does not check these keys before it sends the policy, so an edit with one of these
mistakes removes the running version and runs nothing; see [Edits](../README.md#edits).

Unlike the names, both keys apply when `enrichment` is false. Neither applies to sFlow, which
sends a rate with each sample. Both need an orb-agent release later than 2.18.0; 2.18.0
ignores them.

A `device_map` entry needs a `name` and `interfaces` even when it is there only for its rate,
and while enrichment is on, the `name` replaces the device's address in the `device` label.
To keep the series of a device under its address, use the address as its `name`.

### Summarization

Summarization is a useful strategy for visualization, but also for decreasing the cardinality of the data, and two types of summarization are supported: by [asn](#summarize_ips_by_asn) and by [subnets](#subnets_for_summarization), and summarization by ASN is dominant over subnet, i.e. If both configurations are present, only the IPs of an excluded asn or an unknown asn (if [exclude_unknown_asns_from_summarization](#exclude_unknown_asns_from_summarization) is true) will be summarized by subnet.

### summarize_ips_by_asn

When True, it summarizes data by ASN (Autonomous System Number).

The `summarize_ips_by_asn` configuration usage syntax is:

```yaml
summarize_ips_by_asn: true
```

### exclude_asns_from_summarization

This configuration must be used in conjunction with [summarize_ips_by_asn](#summarize_ips_by_asn), in order to exclude ASNs from summarization. In this case, packets transacted by excluded ASNs will be exposed by IPs.

The `exclude_asns_from_summarization` configuration usage syntax is:

```yaml
exclude_asns_from_summarization:
  - 8075
  - 16509
```

### exclude_unknown_asns_from_summarization

This configuration must be used in conjunction with [summarize_ips_by_asn](#summarize_ips_by_asn), in order to expose IPs from packets transacted by unknown ASNs.

The `exclude_unknown_asns_from_summarization` configuration usage syntax is:

```yaml
exclude_unknown_asns_from_summarization: true
```

### subnets_for_summarization

This configuration allows the summarization of flow data by subnets. Attention: This configuration will only work properly if the [summarize_ips_by_asn](#summarize_ips_by_asn) configuration is not set for the IP, since [summarize_ips_by_asn](#summarize_ips_by_asn) is dominant.

The `subnets_for_summarization` configuration usage syntax is:

```yaml
subnets_for_summarization:
  - 192.168.2.1/24
```

> **Tip:**
>
> It is possible to define a summary pattern by defining the CIDR only. In this way, all present IPs will be summarized.
> For this to be done, just pass the default host mask for IPv4 or/and IPv6 and the desired CIDR for grouping.
> This pattern has less priority than the explicitly defined subnets, so only IPs not belonging to any set subnet will be summarized following the general pattern.

```yaml
subnets_for_summarization:
  - 0.0.0.0/16
  - ::/64
```

### exclude_ips_from_summarization

This configuration must be used in conjunction with [summarize_ips_by_asn](#summarize_ips_by_asn) or [subnets_for_summarization](#subnets_for_summarization) and will remove the specified IPs from the summarization.

The `exclude_ips_from_summarization` configuration usage syntax is:

```yaml
exclude_ips_from_summarization:
  - 192.168.2.1/31
```

### recorded_stream

> The key is presence-based: the handler checks only whether `recorded_stream`
> is set, never its value, so `recorded_stream: false` still enables it. Omit
> the key entirely to disable.

This configuration is useful when a pcap_file is used in taps/input configuration. Set it to True when you want to load an offline traffic (from a pcap_file).

The `recorded_stream` configuration usage syntax is:

```yaml
recorded_stream: true
```

## Attributes

A `flow` policy takes the policy-level [`attributes`](../README.md#policy-attributes) only, and
every series of the policy carries them; there are no per-flow-device attributes. `device_map`,
which names the exporting devices and their interfaces, is unchanged. A key may not be one of the
labels the flow handler sets itself: `device`, `device_interface`, `lat`, `lon`, `conversation`,
`geo_loc`, `asn`, `ip`, `port`, `ip_port`, `dscp`, `ecn`, `interface` or `sampling_rate`. The agent refuses them
before it sends anything, so an edit that uses one leaves the running version running; see
[Edits](../README.md#edits). Needs orb-agent 2.18.0; `sampling_rate` is refused from the first
release after 2.18.0.
