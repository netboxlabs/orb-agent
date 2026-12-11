# Netprobe

Handler type: `netprobe`

- [Example of policy](#example-of-policy-with-input-netprobe-and-handler-netprobe)
- [Metrics Group](#metrics-group)
- [Filters](#filters)
- [Configurations](#configurations)
- [Target attributes](#target-attributes)

## Example of policy with input netprobe and handler NETPROBE

```yaml
handlers:
  modules:
    default_netprobe:
      type: netprobe
      metric_groups:
        enable:
          - counters
          - quantiles
          - histograms
input:
  input_type: netprobe
  tap: default_netprobe
  config:
    targets:
      primary_site:
        target: www.example.com
      secondary_site:
        target: www.example.net
kind: collection
```


## Metrics Group

- [Check the netprobe metrics belonging to each group](../metrics.md#netprobe-metrics)

| Metric Group | Default  |
|:------------:|:--------:|
| `quantiles`  | disabled |
|  `counters`  | enabled  |
| `histograms` | enabled  |
| `http_response_phases` | disabled |
| `availability` | disabled |

### availability

The `availability` group writes the same counters as `counters`, for many targets at a low
series count. A target's failure counters are written only in a window where they are above
0, so with `histograms` also disabled, as in the example below, a healthy HTTPS target is 4
series instead of about 10. The names and labels are those of `counters`.

- Written for every target in every window in which it was probed or a result for it
  arrived: `netprobe_attempts` and `netprobe_successes`, 0 included.
- Written as under `counters`, only in a window with at least one response:
  `netprobe_top_status_codes`, and `netprobe_tls_cert_expiry_epoch_sec` once a response has
  carried a certificate.
- Written only in a window where they are above 0: `netprobe_connect_failures`,
  `netprobe_dns_lookup_failures`, `netprobe_packets_timeout`, `netprobe_http_status_failures`,
  `netprobe_content_failures` and, for `doh` and `dns` targets, `netprobe_dns_response_failures`.
- Never written: `netprobe_top_rcodes`, `netprobe_response_min_us` and
  `netprobe_response_max_us`.

A failure counter that is missing in a window in which the target's `netprobe_attempts` is
written was 0 in that window. A query that reads a failure counter's instant value therefore
gets no data for a healthy target, not 0: query it over a range, such as
`sum_over_time(netprobe_connect_failures[5m]) > 0`, or add a fallback such as
`or (netprobe_attempts * 0)`. Pushed over OpenTelemetry, a series that stops has no staleness
marker, so its last value stays visible to instant queries for the query lookback (5 minutes
by default) after the target recovers.

The presence of a target's series does not mean it was probed in that window. A `ping` or
`tcp` probe counts its attempt when it is sent. A `ping` reply or timeout, and a `tcp`
timeout, counts in the window in which it arrives, which can be the next one; a `tcp` connect
that completes after its window closed is not counted. A window in which no probe was sent can
then have the target with `netprobe_attempts` 0. `http`, `doh` and `dns` count the attempt
with its result.

A `ping` or `tcp` probe that fails before it sends, for example because its target's name
does not resolve, counts the failure with no attempt. A target whose name stops resolving
then has `netprobe_attempts` and `netprobe_successes` at 0 and
`netprobe_dns_lookup_failures` above 0 in every window, so a ratio of successes to attempts
gets no data rather than 0. This is the same under `counters`.

Use `availability` only with windows that rotate (`num_periods` 2 or more). With
`num_periods: 1` the counts are cumulative from the policy's start, and a failure counter
first appears at its first failure, with no 0 before it, so `increase()` and `rate()` do not
see that failure. Use `counters` there. With `counters` enabled as well, `counters` wins: every
metric is written in every window. `counters` is on by default, so disable it, as in the
example below; enabling `availability` alone changes nothing.

```yaml
handlers:
  modules:
    netprobe_http:
      type: netprobe
      metric_groups:
        enable:
          - availability
        disable:
          - counters
          - histograms
```

`availability` needs an orb-agent release later than 2.18.0. The `pktvisord` in 2.18.0 refuses
a policy that names it, in `enable` or in `disable`: `availability is an invalid/unsupported
metric group`.

## Filters

- No filters available.

## Configurations

- [Abstract configurations](README.md#abstract-configurations).

The netprobe handler accepts `recorded_stream`, `xact_ttl_secs` and
`xact_ttl_ms`. `recorded_stream` is presence-based, so setting it to `false`
still enables it; omit the key to disable.

What is probed, including the required `targets` map, is configured on the
netprobe input instead. See [Netprobe input](../inputs/netprobe.md) for the test
types, their settings and the HTTP response checks.

Netprobe settings describe the probe rather than the host the agent runs on, so
they are often worth setting on the policy's `input` rather than on the tap. A
policy input may override any of the tap's netprobe settings; see
[Input in a policy](../inputs/README.md#input-in-a-policy).

```yaml
handlers:
  modules:
    default_netprobe:
      type: netprobe
      metric_groups:
        enable:
          - counters
          - quantiles
          - histograms
input:
  input_type: netprobe
  tap: default_netprobe
  config:
    targets:
      primary_site:
        target: www.example.com
      secondary_site:
        target: www.example.net
    test_type: ping
    interval_msec: 2500
    timeout_msec: 2000
    packets_per_test: 5
    packets_interval_msec: 20
    packet_payload_size: 56
kind: collection
```

## Target attributes

Besides the policy's own [`attributes`](../README.md#policy-attributes), each target can set
`attributes` under `input.config.targets.<name>.attributes`. Needs orb-agent 2.18.0.

```yaml
kind: collection
attributes:
  netbox.site.name: dc-west
  netbox.tenant.name: acme
input:
  input_type: netprobe
  config:
    test_type: ping
    targets:
      gw1:
        target: 192.0.2.1
        attributes:
          netbox.site.name: dc-east
          netbox_id: "42"
          device_ip: 192.0.2.1
handlers:
  modules:
    probe_metrics:
      type: netprobe
```

- The target's attributes are laid over the policy's, key by key, and the target's value wins.
  Here the series of `gw1` carry `netbox.site.name: dc-east`, `netbox.tenant.name: acme`,
  `netbox_id`, `device_ip` and `target`.
- The same rules apply as for the policy's attributes: values are exported as text, so quote a
  number whose exact text matters, and the agent refuses the policy for the reasons listed under
  [Checks before the policy is applied](../README.md#checks-before-the-policy-is-applied). The
  limits apply to the merged set of each target. A target key whose Prometheus name matches a
  different policy key is a clash; the same key written the same way is an override.
- A key may not be `target`, `status_code` or `rcode`, the labels the handler sets itself. The
  agent refuses them before it sends anything, so an edit that uses one leaves the running version
  running; see [Edits](../README.md#edits).
- Target attributes are not part of the input's config: policies that differ only in them share
  one input. pktvisor's own netprobe documentation has the same section.
