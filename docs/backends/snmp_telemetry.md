# SNMP Telemetry
The SNMP telemetry backend polls SNMP devices under policies and exports the collected metrics over OTLP through the agent's `common.otlp` settings. A policy may also receive SNMP traps and informs from the devices it names and count them. It ingests nothing into Diode.

The backend's own [README](../../orb-telemetry/snmp-telemetry/README.md) is the reference for the metric model, the bundled SNMP profiles, the security posture and trap reception. This page covers how to reach the backend through the agent.

## Configuration
`common.otlp.grpc` is required: every metric the backend produces leaves over OTLP. With `snmp_telemetry` enabled and no endpoint, the agent reports the missing setting and refuses to start, the way it does for any backend that fails to configure. Every other key is optional.

```yaml
orb:
  backends:
    common:
      otlp:
        grpc: "grpc://otel-collector:4317"
    snmp_telemetry:
      start_mode: on_demand              # the image declares this backend on demand; see the README's Backends section
      host: 127.0.0.1                    # default localhost
      port: 8078                         # default: a free port on a loopback host, 8078 otherwise
      log_level: INFO                    # default INFO (DEBUG, INFO, WARN, ERROR)
      log_format: TEXT                   # default TEXT (TEXT, JSON)
      otel_export_period: 10             # seconds between checks for newly polled values, default 10
      policy_env_vars: [SNMP_COMMUNITY]  # unset by default: every ${NAME} reference in a policy is refused
      # Both directories must exist; the image creates neither, so they are shown commented out.
      # snmp_profiles_root: /opt/orb/profiles   # unset by default: every per-policy profiles_dir is refused
      # snmp_profiles_dir: /opt/orb/overrides   # unset by default: only the bundled profiles are used
```

| Parameter | Type | Default | Description |
|:---------:|:----:|:-------:|:------------|
| host | str | `localhost` | Address the backend's API binds. The agent reaches it on loopback; the API has no authentication, so widen it only behind your own access control, and set `expose_api: true` for a host that is not loopback. |
| port | int | free port | Port of the backend's API, 1 to 65535. Unset, a loopback `host` gets a port free at each start and any other `host` gets 8078; see [Backend keys](../configs/agent_yaml.md#backend-keys). |
| log_level | str | `INFO` | `DEBUG`, `INFO`, `WARN` or `ERROR`; any other value is refused. The agent passes `DEBUG` when the backend has `debug: true` or the agent runs with its debug flag. At `DEBUG` it logs every SNMP request it sends and reply it receives, with the community shown as `[REDACTED]`. |
| log_format | str | `TEXT` | `TEXT` or `JSON`; any other value is refused. |
| otel_export_period | int | 10 | Seconds between checks for newly polled values to export, 1 to 31536000: the longest a poll's values wait before they are sent. Each check exports a device's latest poll once, so keep it at or below the shortest `metrics_interval` of any policy; see [When metrics are exported](#when-metrics-are-exported). |
| policy_env_vars | str or list | unset | Environment variable names a policy may read through `${NAME}` in `community`, `username`, `auth_passphrase` or `priv_passphrase`. A comma-separated string or a list of names, never `${...}` references. Unset refuses every reference. |
| snmp_profiles_root | str | unset | Directory a policy's own `profiles_dir` must resolve inside. Unset refuses every per-policy `profiles_dir`. |
| snmp_profiles_dir | str | unset | Directory of profile YAML files overlaid on the bundled profiles. |

The environment variables `policy_env_vars` names must be present in the agent's environment; the backend inherits it.

## Policy
A policy names the targets to poll and the SNMP credentials to use. `metrics_interval` is the number of seconds between collection runs for every target in the policy.

```yaml
orb:
  policies:
    snmp_telemetry:
      core_metrics:
        config:
          metrics_interval: 60
        scope:
          targets:
            - host: "192.168.1.1"
            - host: "192.168.1.2"
          authentication:
            protocol_version: "v2c"
            community: "public"
```

A policy receives traps by declaring the address they arrive on:

```yaml
orb:
  policies:
    snmp_telemetry:
      core_traps:
        scope:
          authentication:
            protocol_version: "v3"
            security_level: "authPriv"
            username: "netbox-poller"
            auth_protocol: "SHA"
            auth_passphrase: "authpass123"
            priv_protocol: "AES"
            priv_passphrase: "privpass123"
          targets:
            - host: "10.0.0.0/24"
          traps:
            listen: "0.0.0.0:162"
```

A credential may be read from the agent's environment as `${NAME}` only when `policy_env_vars` in the backend configuration names it; otherwise the policy is refused.

Three rules matter when writing agent config:

- Policies naming the same `listen` string share one socket, opened when the first of them starts and closed when the last stops.
- The string is the identity. `0.0.0.0:162` and `:162` are two bind attempts at one port, and the second policy fails to apply with the bind error, which the agent logs. Spell `listen` identically across policies.
- A policy may omit `metrics_interval` to receive traps only, as `core_traps` above does. Its targets are still expanded: they are the addresses the socket accepts traps from.

The full parameter tables are in the backend README under [Policy Configuration](../../orb-telemetry/snmp-telemetry/README.md#policy-configuration) and [Receiving traps](../../orb-telemetry/snmp-telemetry/README.md#receiving-traps).

A key the backend does not know in `config`, `scope`, a target, `authentication` or `traps` refuses the policy: it fails to apply, and its error names each such key by its path in the policy, such as `unknown policy key: config.snmp_timout: "snmp_timout" is not a key of config`. The error names a path rather than a line because the agent sends the backend the policy re-encoded, with its keys in another order. A credential written directly under `scope` or a target is named with the path it belongs at, as in `scope.community: "community" is not a key of scope, it belongs at scope.authentication.community`. The names under `policies` and the keys inside `attributes` are yours to choose and are never refused. An older agent drops such a key with a warning in its log and runs the policy without it.

### Attributes
A policy can put attributes of its own on every series of its targets, exported as OTLP datapoint attributes. `scope.attributes` applies to every target, and `attributes` on a target applies to that target, a key it sets taking the target's value over the scope's:

```yaml
orb:
  policies:
    snmp_telemetry:
      edge_metrics:
        config:
          metrics_interval: 60
        scope:
          authentication:
            protocol_version: "v2c"
            community: "public"
          attributes:
            netbox.site.name: "dc-west"
            netbox.tenant.name: "tenant-a"
          targets:
            - host: "192.168.1.1"
            - host: "192.168.1.2"
              attributes:
                netbox.site.name: "dc-east"
                rack_units: 2
```

- Keys start with an ASCII letter, are valid UTF-8 and are case-sensitive; no other convention is enforced. OTel-style names keep them clear of the names the profiles export: a `netbox.` namespace with the property named, such as `netbox.site.name`, which Prometheus shows as `netbox_site_name`. A string, `true` or `false`, an integer within 64 bits or a float is exported as a string, a boolean, a 64-bit integer or a double.
- A target's attributes are bounded in number, in the length of each key and string value, and in their size together, since every series and every export repeats them; the limits are under [Attributes](../../orb-telemetry/snmp-telemetry/README.md#attributes).
- The policy is refused, with an error naming the policy, the target and the key, for a null, map, list, empty string or unquoted date, an integer past 64 bits, an empty key, a key the backend sets itself (`device_ip`, `device_port`, `netbox_id`, `snmp_context`, `row_index`, `reason`, `trap_name`, `version`), `policy_name` (the policy scope key of earlier releases), a key in the `orb` namespace (`orb.`, `orb_` and the like), which the Orb platform strips, or, for a policy that polls, a key a profile of the policy's profile set exports, such as `model` or `serial_number` in the bundled set.
- Keys are also compared as Prometheus writes them, every character outside `[A-Za-z0-9_]` turned into an underscore: `netbox.id` is refused because it becomes `netbox_id`, `netbox.site.name` beside `netbox_site_name` because the two become one label, and `job`, `instance` or a key starting with `otel_scope_` because Prometheus sets or reserves those labels itself, the `otel_scope_` ones from the instrumentation scope every policy's series carry. A key must start with a letter because Prometheus prefixes any other: `2 cents` would become `key_2_cents`.
- `snmp.traps_received` carries the attributes of the target its `device_ip` came from, only the keys every target at that address agrees on, and none on the overflow series.
- A change takes effect when the policy is applied again: an edit reaches the backend as a removal followed by an apply.
- The agent re-encodes a policy before posting it, so some numbers change type on the way: a float with no fractional part below 1,000,000 in magnitude, such as `3.0`, arrives as the integer `3`; and an integer of 2^64 or more, or below -2^63, arrives as a float. This holds whether Fleet delivers the policy as YAML or as a JSON object. Quote a number to keep its exact text.

`attributes` needs orb-agent 2.18.0 (snmp-telemetry 1.2.0). With an older agent, the backend logs `ignoring unrecognized policy key` with `key=attributes` and runs the policy without them. The full rules are under [Attributes](../../orb-telemetry/snmp-telemetry/README.md#attributes) in the backend README.

## Metrics
Every series of a policy is exported under an instrumentation scope carrying `orb.policy.name`, one scope per policy; datapoints carry the device attributes (`device_ip`, `device_port`, `netbox_id`, `snmp_context`), the profile's tags, and the policy's own `attributes` for the target. Poll metrics are described in the backend README. Trap reception adds these:

- `snmp.traps_received{device_ip, trap_name, version}` counts traps and informs attributed to a policy, under that policy's scope, with the policy's `attributes` for the device.
- `snmp.traps_dropped{reason}` counts datagrams that produced no trap. Each policy has its own, under its scope, for the datagrams from its devices, with every reason but `unknown_source`, written from 0. The process also has one total, in the scope that names no policy.
- `orb_agent_snmp_traps_dropped_total{reason="unknown_source"}` counts the datagrams from a source no policy names. No policy can carry them, so the agent sends the series as one of its own, under its own resource.
- `snmp.traps_datagrams` counts every datagram read from any trap socket.

One more counter is about the exports themselves: `snmp.exports_failed` counts, under each policy's scope, the exports carrying the policy's values that failed after the OTLP exporter's retries. A policy has it from the moment it starts, at 0 while none failed, whether it polls or only receives traps.

The `trap_name` set and the drop reasons are listed under [Receiving traps](../../orb-telemetry/snmp-telemetry/README.md#receiving-traps).

Every poll also writes `snmp.target_up` for its target, under the policy's scope: 1 when the poll collected from the target, 0 when it failed. A failed poll exports none of the device's values, so this is what tells a device that stopped answering from a policy that collects nothing, and a target that has failed since its first poll has a series too.

| Series | Type | Attributes | Value |
|:-------|:-----|:-----------|:------|
| `snmp.target_up` | gauge | `device_ip`, `device_port`, `netbox_id` and `snmp_context` when the target has them, the policy's `attributes` for the target, and `reason` when the value is 0 | 1 when the target's last poll collected from it, 0 when it failed |
| `snmp.target_last_success_timestamp_seconds` | gauge | The same, without `reason` | When the target's last poll that collected from it ended, as a Unix time in seconds. A poll that fails writes it again as it was. |

`reason` is one of four values, never the error's text, which is in the policy's `last_error`:

| `reason` | The poll failed because |
|:---------|:------------------------|
| `timeout` | The device did not answer in time, or the poll did not finish within `metrics_interval`. A wrong SNMPv1 or v2c community reads as this, since a device drops such a request without an answer, and so does a wrong SNMPv3 privacy passphrase. |
| `auth_failed` | SNMPv3 only: the device reported that it refuses the credential. |
| `no_profile` | The device answered and no profile matches its `sysObjectID`, so nothing is collected from it. |
| `error` | Anything else, such as a host name that does not resolve. |

- It carries no profile tag: those are read from the device, and a device that does not answer gives none.
- `reason` makes a target's 0 and its 1 two series downstream. A query over a range a little wider than one `metrics_interval`, such as `last_over_time(snmp_target_up[90s])` at `metrics_interval: 60`, limits how long an old outcome stays visible, but it reads each series separately: both outcomes can still appear for a short time after a change, so it does not select only the target's latest poll.
- A policy over a prefix has one series at 0 for every address with no device behind it.
- `snmp.target_last_success_timestamp_seconds` says since when a target has been failing: every poll writes it beside `snmp.target_up`, and `time() - snmp_target_last_success_timestamp_seconds` is how long ago the target last collected. A target that has not collected since its policy started has none, and a policy that is edited or applied again starts without it.
- A profile symbol that would export as `snmp.target_up` or `snmp.target_last_success_timestamp_seconds` is skipped with a warning, as is one that would export as `snmp.exports_failed` or `snmp.traps_dropped`, and a policy with no `metrics_interval`, which only receives traps, has neither of the first two.

More is under [Whether a target answers](../../orb-telemetry/snmp-telemetry/README.md#whether-a-target-answers) in the backend README.

Tag values read from an OCTET STRING are rendered as valid UTF-8 before export, since one value that is not would drop the whole export of every policy:

- UTF-8 text is kept, and a value of only NUL bytes, an unset string, is empty.
- Anything else, such as a MAC read without a `hwaddr` conversion or text that is not UTF-8, reads as the colon-separated hex of its bytes: `00:1b:21:bb:e6:f0`, the same value `hwaddr` gives for a MAC.

`snmp.invalid_utf8_repaired{attribute}` counts any string the exporter still had to repair, which should stay at zero. The rules are in the backend README under [SNMP Profiles](../../orb-telemetry/snmp-telemetry/README.md#snmp-profiles).

## When metrics are exported
Each poll's values are exported once, by the first export after the poll. `otel_export_period` is how often the backend checks for newly polled values, so it is the longest a poll's values wait before they leave, not how often they are sent. At `metrics_interval: 60` a device is exported once a minute and the backend downstream stores one sample per series per poll; policies on different intervals in one backend each export once per poll.

- A check exports a device's latest poll, so a policy whose `metrics_interval` is shorter than `otel_export_period` has only its latest poll before each check exported; the polls in between are not. Starting such a policy logs a warning naming both periods. Keep `otel_export_period` at or below the shortest `metrics_interval` of any policy.
- A declaration throttled by `poll_time_sec` leaves with every poll, from the reading it kept, so every series of a device has one sample per poll.
- A run that fails or is cut short exports none of the device's values: the earlier ones are not sent again as if they were current. It exports the target's `snmp.target_up` at 0, once, like any poll's values, unless the policy was removed or edited under it.
- An export that would carry no policy's values, only the backend's own counters (`snmp.traps_datagrams`, `snmp.traps_dropped`, `snmp.invalid_utf8_repaired`, and each policy's `snmp.exports_failed` and `snmp.traps_dropped`), is sent at most once a minute. The counters are cumulative, so the next export carries their totals, and the export made at shutdown is sent whatever it carries, so they leave with their final totals.
- Trap counts are not polled: `snmp.traps_received` is exported at every check while a policy holds it, as before.
- A poll whose export still fails after the OTLP exporter's own retries is not sent again. `snmp.exports_failed` counts such exports for each policy whose values they carried, under that policy's scope, and leaves with the next export that gets through. When the agent's OTLP bridge has no room for an export, it asks the exporter to send it again after 5 seconds, which the exporter does once within its 10 second export timeout.
- With a `metrics_interval` of five minutes or more, samples are as far apart as Prometheus' default five-minute lookback, so a panel showing the latest value can show gaps between polls. Query such a policy's series with a range at least one interval wide, such as `last_over_time(metric[6m])` at `metrics_interval: 300`.

Why this way. The backend used to export every `otel_export_period` whatever the interval, re-sending each stored value, and every export stamps a value with the time it is collected, so each poll was stored `metrics_interval / otel_export_period` times, six at the defaults: six times the broker traffic, the platform's processing and the samples stored downstream. Of the ways to send a poll once:

- An export period tied to `metrics_interval` cannot serve two policies on different intervals in one backend, and a poll that drifts against the export tick is still sent twice or not at all.
- An export right after each poll sends one export per device per poll, since each target is polled as its own job: a policy over a /24 would send about 254 exports a minute instead of 6.
- Delta temporality changes how counters and histograms report, not gauges, and every polled value is a gauge whose callback reads the stored value again at every export, so the repeats would stay.

So the backend keeps one periodic export and hands each poll's values to it once.

## A policy's errors in the heartbeat
Every 10 seconds the agent reads the backend's status (`GET /api/v1/status`), which lists each policy it runs with `running`, or `running_with_errors` and the policy's `last_error`: every target whose last poll failed, such as `metrics collection failed: 10.0.0.1:161: request timeout`. A policy running with errors stays `running` in the heartbeat, its `error` set to that `last_error`, and the next read that finds it `running` sends an empty `error` again. The error is masked as a run's reason is, so a value of one of the policy's secret references that it quotes is sent as `********`, and it is kept to 1 KB, ending `... (truncated)` past that, since the heartbeat goes out every few seconds. The collection errors of all the agent's policies are kept to 8 KB together in each heartbeat, so that it stays small however many policies fail: when they add up to more, each gets an equal share, an error shorter than its share is sent whole, and the others are cut to theirs, ending `... (truncated)`. An error the backend recorded (its `last_error_at`) before the policy now under that name began to run is not sent: it is the error of a policy removed from under the name, and one without that time is masked with that policy's values too, while the agent keeps them. A policy that failed to apply keeps sending why, not its collection error.

## When a policy starts or changes
Every target polls as soon as its policy starts, then every `metrics_interval`. A policy starts when it is applied, when it is edited, and when the agent or the backend restarts, so its first values are exported within one `otel_export_period` (10 seconds by default) plus the time the poll takes, rather than one interval later. In a large policy the last target's first values follow up to 10 seconds after that.

- A large policy spreads its first polls about 10 milliseconds apart, counted from when it starts, closer when needed to fit a policy of more than 1,000 targets into 10 seconds and every policy into one interval. Each target keeps its offset afterwards, so the policy's polls do not all run in the same instant.
- An edit, even to one device, reaches the backend as a removal followed by an apply. The devices the edit keeps poll again as it applies, so their series miss no sample: the next one comes early, or at most 10 seconds late. Added devices poll at once, and removed devices stop.
- Removing or editing a policy cancels any poll still in flight at once, so it does not wait out `snmp_timeout` on a device that does not answer.

## Traps and the container
The trap socket is the one listener in the backend that must be reachable from the device network. With `--net=host` the port a policy's `listen` names is already exposed. In bridge mode publish it, `-p 162:162/udp` for a policy listening on 162. The container runs as root by default, the image sets no other user, so binding a port below 1024 inside it needs no capability.

What a policy body can do through `listen`, and why the listen address is not access control, is described under [Binding and access control](../../orb-telemetry/snmp-telemetry/README.md#binding-and-access-control) and [Receiving traps](../../orb-telemetry/snmp-telemetry/README.md#receiving-traps).
