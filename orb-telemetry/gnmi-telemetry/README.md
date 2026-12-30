# gnmi-telemetry

Orb telemetry backend that subscribes to gNMI streaming telemetry from network
devices under policies and exports what arrives as OTLP metrics.

For each target the backend dials gNMI, asks the device for its Capabilities,
selects a metric profile from the vendor and network OS it reports, and opens
one subscription carrying every path that profile names. Each notification is
matched back to the profile, converted, and written into a last-value store that
observable instruments read on the export cadence. Every series of a policy is
exported under an instrumentation scope named `gnmi-telemetry` with the
attribute `orb.policy.name` set to the policy, one scope per policy. Every series
carries `device_ip`, plus `netbox_id` when the target sets an `id`,
whatever path keys its profile promotes, such as `interface_name`, and the
policy's own `attributes` for the target. The SDK
keeps a meter, and an instrument per metric name, for every distinct policy
name seen over the process lifetime; a restart clears it.
Metrics are sent only when `--otel-endpoint` is set; without it, targets are
still subscribed but nothing is exported.

`--otel-endpoint` accepts either a bare `host:port` (e.g. `localhost:4317`)
or a full URL with a scheme (e.g. `grpc://collector:4317`,
`https://collector.example.com:4317`). Both forms dial the given address. A
URL written without a port dials the OTLP gRPC default, 4317, whatever its
scheme.

A URL can carry a login, as `grpc://user:password@collector:4317`, which the
exporter does not send: it dials the host and the port alone. The startup
line and the errors about the endpoint write the login masked, as
`grpc://********@collector:4317`. A bare `host:port` carries none, so
`user:password@collector:4317` is refused.

The scheme decides transport security. `https://` and `grpcs://` connect over
TLS, verified against the host's root CAs; `http://` and `grpc://` connect in
plaintext. A bare `host:port` carries no scheme and connects in plaintext, the
same reading the agent applies to this value for its own exporters, so an
endpoint that must use TLS has to say so with a scheme.

### Usage
```sh
Usage of gnmi-telemetry:
  -help
    	show this help
  -host string
    	server host (default "localhost")
  -log-format string
    	log format (TEXT, JSON) (default "TEXT")
  -log-level string
    	log level (DEBUG, INFO, WARN, ERROR) (default "INFO")
  -otel-endpoint string
    	OpenTelemetry exporter endpoint (e.g. localhost:4317). Environment variable can be used by wrapping it in ${} (e.g. ${OTEL_ENDPOINT})
  -otel-export-period int
    	seconds between checks for new values to export, from 1 to 31536000 (one year); each check exports a series' latest value once, so keep this at or below the shortest metrics_interval of any policy, or the samples between two checks are not all exported (default 10)
  -policy-env-vars string
    	comma-separated environment variable names a policy may read through a ${NAME} reference in username, password or a tls file path. Empty, the default, rejects every reference.
  -port int
    	server port (default 8079)
  -profiles-dir string
    	directory of metric profile YAML files overlaid on the profiles bundled into the binary; a file replaces the bundled profile of the same name. Environment variable can be used by wrapping it in ${} (e.g. ${GNMI_PROFILES_DIR})
  -profiles-root string
    	directory a policy's own profiles_dir must resolve inside. A policy names an absolute path under it, or one relative to it. Empty, the default, rejects every per-policy profiles_dir. Environment variable can be used by wrapping it in ${} (e.g. ${GNMI_PROFILES_ROOT})
```

### Binding and access control

The policy API has no authentication. Anyone who can reach the listener can
create a policy, and a policy names the credentials to send and the host to send
them to, so reaching the listener is enough to make the backend dial arbitrary
hosts with whatever credentials the caller supplies. `--host` therefore defaults
to `localhost`: the agent runs this backend as a child process and reaches it
over the loopback interface, so nothing legitimate needs a wider bind. The API
listens on port 8079 by default.

Passing `--host 0.0.0.0` publishes that unauthenticated API on every interface.
Do it only behind access control of your own, such as a network policy or a
reverse proxy that authenticates callers.

An IPv6 address is passed as the bare literal, with no brackets: `--host ::1`
binds the IPv6 loopback and `--host ::` binds every interface, with the same
caveat as `0.0.0.0`.

This default differs from the discovery backends in `orb-discovery`, which still
default to `0.0.0.0`. The difference is deliberate rather than an oversight: the
agent passes `--host localhost` explicitly to every backend it launches, so the
wider default is what a standalone run gets, and there it is a listener nothing
is guarding.

This backend opens no listener of its own besides the policy API. Every gNMI
connection is outbound, dialed from this process to the device.

### What a subscription puts on the wire

The section above is about who can reach this backend. This one is about what
the backend sends outward, which is the part an operator has to reason about
before pointing a policy at a subnet.

Each target connection begins with a Capabilities RPC. Its answer supplies two
things: the vendor string, and the network OS when the device names one, which
select the profile unless the target pins one with `profile`, and the encodings
the device advertises. Subscriptions are requested as PROTO when the device
advertises it, because a target that serializes a stream as JSON emits a subtree
per update rather than one flat leaf per update; when PROTO is absent, the
negotiated Get encoding is used instead. Gets, the path probes and the Get rung
alike, ask for the first of JSON_IETF, JSON and PROTO the device advertised,
whatever order it listed them in, and JSON_IETF when it advertised none of them:
a device that named PROTO alone refuses a request in any other encoding, which
left one that cannot stream reconnecting for ever instead of polling. Encodings
the backend does not know are ignored rather than treated as a failure, since
devices advertise private ones. Nothing the backend
sends waits on a target indefinitely: the Capabilities call and each
subscription-path probe are bounded by the probe timeout, each notification of a
stream's initial dump is due within that same probe deadline of the one before
it until the sync response closes the dump, and each Get poll is bounded by
`metrics_interval`, so a device that accepts the connection and then goes silent
costs one call rather than the life of the policy. A dump sent in pieces is
therefore not cut, and a stream that stalls partway through one, with no sync
response to say the dump is complete, ends the attempt instead of holding the
target up on a dump that never finished. Past the sync a stream is bounded by
nothing but the policy, because a subscription with nothing to report is quiet
by design. That bound applies to a call
whose context carries no deadline of its own; a caller that already set one, the
sweep below, keeps its own and the reading it draws from it.

Then the paths of the profile are subscribed as STREAM subscriptions, each
path with the mode the profile gives it: `sample` paths at the policy's
`metrics_interval`, `on_change` paths as such, and each with its own origin. A
device takes one origin per Subscribe request, so the paths go on one request
per origin, one for most profiles and two for one that adds a native path to
the OpenConfig set, as the SR Linux profile does; the streams are one attempt
to the ladder below, which reads one sync response once every stream has
answered its own and is refused or reconnected for all of them at once. Each
stream has to answer, with data or its sync response, within the probe
deadline on its own: another stream's traffic does not keep it open.
TARGET_DEFINED is never requested, so a device's own idea of a sample interval
never replaces the policy's.

The first subscribe on a session probes each of those paths first, with a
one-path Get under that path's own origin, and leaves out the ones the target
rejects, logging each with the error it gave. A subscription is atomic on a
strict target, so one path the device does not carry would otherwise sink every
other path with it. Each probe is bounded, by `probe_timeout_ms` when the policy
sets one and by ten seconds when it does not, so a target that answers
Capabilities and then goes silent under one path costs that probe rather than
the whole subscription. A verdict, accepted or refused, is remembered for the
session, so a rung change does not probe it again. A probe that reached no
verdict, one that missed its deadline or found the target unavailable, is
neither remembered nor acted on: the path stays in the subscription and the
stream decides, since a device that does not model it rejects it there, where
the ladder and the reconnect handle it, and one that was merely slow serves it.
Dropping such a path instead left a healthy partial stream that never asked for
it again. A probe answered NotFound keeps the path the same way: a device
answers a Get that way for a path it models and holds nothing under, a list
with no entries in it above all, while accepting a subscription over it, so
pruning there kept an element created a moment later off the stream for the
life of the session. Only InvalidArgument and Unimplemented prune. A target that rejects every probe is sent the full set rather than
nothing. The
stream's sync response names the paths it ended up carrying, so a reconnect
withdraws only the series of the subtrees that streamed: a pruned path restates
nothing because it was never subscribed.

A device that refuses that request is not abandoned. The delivery mode walks a
ladder, and each step down counts one `gnmi.mode_fallback_total` for the
target's policy:

1. The profile's own modes, with `on_change` paths streaming on change.
2. Every path as SAMPLE at `metrics_interval`, which is where a device that
   rejects ON_CHANGE lands. A stream that reports InvalidArgument or
   Unimplemented is read as a refusal too, as long as that stream has not
   delivered data yet, whatever another stream of the attempt has delivered,
   since a device may accept the RPC and fail the subscription on the stream, and
   so is one that ends with no error at all, or sends nothing at all within the
   probe deadline, before its first sync response or data; a stream the device
   ends after its sync response is a close, not a refusal. A stream that fails
   under any other code does not step down from the rung it held: the
   reconnect starts the ladder over, before the sync response as well as
   after, an initial dump that stalled after data among them: an
   Unavailable during the initial dump is the
   connection going, not the mode being refused, and a subscription over an empty
   subtree sends a sync and no data at all.
3. Get polling at `metrics_interval`, last. A subscription whose profile gives
   it an origin of its own is skipped here and logged once, because one Get
   carries one origin; a native path is reachable only by streaming. A Get asks
   for the subscription path exactly as the profile writes it, keyed wildcards
   included, so a target that answers a wildcard Get with an error cannot use
   this rung at all.

A policy that names a mode chooses which of those rungs are tried. `mode:
on_change` keeps the mode the profile gives each path, so counters still stream
as SAMPLE, and skips the all-SAMPLE rung. `mode: sample` asks for SAMPLE on
every path. Both still fall to Get, on a request the device refuses, on a stream
that reports InvalidArgument or Unimplemented, and on one that ends with no error
or sends nothing at all before its first sync response or data. The rung a
target settled on is reported as its `mode` in `GET /api/v1/status` and as the
`mode` attribute of that device's `gnmi.target_up` gauge.

A target's `host` may name more than one address, as a CIDR prefix or an address
range, and those are swept before anything is subscribed. A sweep probe is a
Capabilities call carrying no credentials, bounded by `probe_timeout_ms`
(3 seconds by default), and only the addresses that answered it are then dialed
with the policy's credentials. A single host is never probed; it is subscribed
directly. `rescan_interval_ms`, when set, re-probes the addresses the policy is
not subscribed to, so a device that comes up later is picked up; it is off by
default and must be at least 60000 when set.

The probe is what makes a wide target safe to write, and it is also why the
credential rule exists: **a CIDR or range target that carries a credential, a
username, a password, or a client certificate, is rejected unless the policy's
TLS block verifies the server, or the policy sets
`send_credentials_to_unverified_targets: true`.** Without verification, the sweep
admits whatever answered on the port, and an unrelated service inside the range
would be handed the credential. Name a CA (and leave `skip_verify` and
`insecure` off), or name the devices individually, or accept the risk
explicitly. A single-host target is not covered by the rule: an operator who
wrote one address chose the host the credential goes to.

The address budget bounds the rest: one target may expand to 1024 addresses, and
one policy's targets together to 65536 distinct addresses. Overlapping ranges
are bounded on top of that: every entry is expanded before the results are
deduplicated, and on every rescan tick, so a policy's targets may enumerate at
most 131072 addresses per sweep however few devices they describe. A host the
backend cannot expand, such as a malformed prefix, is rejected and the whole
policy fails to start rather than running with fewer targets than it names. Two
explicit targets naming the same device are rejected as well: a policy
subscribes to a device once.

### Policy Configuration

A policy names the targets to subscribe to and the credentials to reach them
with. Everything under `scope` is inherited by every target, and any target may
override a field with its own value.

A key the backend does not know in `config`, `scope`, a target or `tls`
refuses the request: `POST /api/v1/policies` answers 400, naming each such key
by its path in the policy (`unknown policy key:
scope.targets[0].authentication: "authentication" is not a key of a target`),
and starts none of its policies. A path starts at the policy when the body
holds one policy, and at `policies.<name>` when it holds several. Policy names
and the keys inside `attributes` are free.

```yaml
policies:
  core:
    config:
      metrics_interval: 30        # seconds, SAMPLE cadence; required
      mode: auto                  # auto | on_change | sample; optional
      profiles_dir: overlays      # optional, resolved inside --profiles-root
      send_credentials_to_unverified_targets: false
    scope:
      username: admin
      password: admin-pass
      port: 57400
      origin: openconfig          # request origin; "" for origin-less targets
      tls:
        skip_verify: false
        insecure: false
        ca: /opt/orb/ca.pem
        cert: ""
        key: ""
      targets:
        - host: 192.0.2.0/24
        - host: 192.0.2.11
          id: "42"                # exported as netbox_id
          username: other
          mode: sample
          profile: nokia_srlinux  # pins a profile; else auto-detect from Capabilities
```

A credential (`username`, `password`) or a TLS file path (`ca`, `cert`, `key`)
may be written as `${NAME}` instead of a literal, and is then read from the
environment, but only for a name the operator listed in `--policy-env-vars`. A
reference to any other name is rejected, and so is every reference when the flag
is unset; an allowed name that is unset in the environment is rejected too.

```sh
gnmi-telemetry --policy-env-vars GNMI_USERNAME,GNMI_PASSWORD
```

The list is a security boundary, not a convenience. A policy arrives over the
API and names both a credential and the host to send it to, and this backend
runs as a child of the agent and inherits its whole environment, so a resolver
that read any variable would let a policy send the agent's own secrets to a host
of the policy author's choosing. The names are matched exactly; there is no
prefix or pattern form. `--otel-endpoint`, `--profiles-dir` and
`--profiles-root` accept `${NAME}` too and are not restricted, because they are
set on the command line rather than by a policy.

#### `config`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `metrics_interval` | seconds, 1 to 31536000 | required | The SAMPLE cadence asked of the device, the Get polling interval on the last rung, and the basis of the staleness window. |
| `mode` | `auto`, `on_change` or `sample` | `auto` | Which rungs of the ladder above are tried. `auto` walks all three. `on_change` keeps the profile's own per-path modes and skips the all-SAMPLE rung; `sample` asks for SAMPLE on every path. Both still fall to Get, on a refused request, on a stream that reports InvalidArgument or Unimplemented, and on one that ends with no error or sends nothing at all before its first sync response or data. A stream that fails under any other code reconnects on the rung it holds. |
| `profiles_dir` | path | none | A profile overlay directory for this policy alone, in place of `--profiles-dir`. Resolved inside `--profiles-root`; rejected when that flag is unset. |
| `probe_timeout_ms` | milliseconds, 0 to 31536000000 | `3000` sweep, `10000` path probe | How long one sweep probe waits for an address to answer Capabilities. Set, it also bounds a dialed session's own Capabilities call and each subscription-path probe, which are the calls it makes under a context carrying no deadline of its own; unset, the sweep waits 3 s and either of those 10 s. The sweep bounds its own probe and keeps that bound whatever this is set to. |
| `rescan_interval_ms` | milliseconds | `0` (off) | How often addresses the policy is not subscribed to are probed again. Must be from 60000 to 31536000000 when set. |
| `send_credentials_to_unverified_targets` | boolean | `false` | Permits a CIDR or range target to carry a credential while TLS does not verify the server. |

#### `scope`

Every field here is a default for the policy's targets, and a target that sets
the same field keeps its own value, an explicitly empty one included.
`attributes` is the exception: it merges key by key, so a target's own block
overrides the keys it names and keeps the rest of the scope's, an empty block
keeps them all, and a target cannot remove a scope key.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `username` | string | none | The gNMI username sent to every target. |
| `password` | string | none | The password sent with it. See the credential rule above before pairing one with a CIDR or range target. |
| `port` | 1 to 65535 | `9339` | The port every target is dialed on. |
| `origin` | string | `openconfig` | The origin every request path is sent under. An explicit `""` uses the target's native schema. |
| `tls.skip_verify` | boolean | `false` | Keeps TLS but does not verify the server's certificate. |
| `tls.insecure` | boolean | `false` | Opts out of TLS entirely, in the clear. |
| `tls.ca` | path | none | The CA bundle the server certificate is verified against, instead of the host's roots. |
| `tls.cert`, `tls.key` | path | none | A client certificate and key, for a device that authenticates the caller with one. |
| `attributes` | map | none | Attributes every series of every target carries; see [`attributes`](#attributes) below. |
| `targets` | list | required | The devices, below. |

#### `targets`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `host` | address, hostname, CIDR prefix or range | required | One device, or a span of addresses to sweep. A port belongs in `port`, not in this string. |
| `id` | string | none | Exported as the `netbox_id` attribute of every series this target produces. |
| `username`, `password` | string | the scope's | This target's credentials. |
| `port` | 1 to 65535 | the scope's, else `9339` | This target's port. |
| `tls` | block | the scope's | This target's TLS settings, as a whole block. |
| `origin` | string | the scope's | This target's request origin. |
| `mode` | `auto`, `on_change` or `sample` | the policy's | The delivery mode for this target alone. |
| `profile` | profile name | auto-detect | Pins the metric profile instead of matching the NOS or vendor from Capabilities. An unknown name falls back to matching, with a warning. |
| `attributes` | map | the scope's | Attributes every series of this target carries. A key set here takes this value; every other key keeps the scope's. |

A policy request body is capped at 1 MiB, and a larger one is rejected with HTTP
413 before it is parsed. That ceiling is far above any policy this backend
expects: a target's `host` can be a CIDR prefix, so covering a whole `/16` costs
one line rather than 65536 of them.

That cap bounds how many bytes a request may carry, not how long they may take,
so the API also sets connection deadlines: 10 seconds to finish the request
headers, 30 seconds for headers and body together, 60 seconds from the headers
to the last byte of the response, and 60 seconds idle on a kept-alive
connection.

#### `attributes`

A policy can put key/value pairs of its own on every series a target produces,
exported as OTLP datapoint attributes beside the device identity. `attributes`
under `scope` applies to every target, and `attributes` on a target applies to
that target: a key the target sets takes the target's value, and every other
key keeps the scope's. Unlike the other scope fields, which a target's own
value replaces whole, the merge is key by key, so an empty block on a target
still carries the scope's keys and a target cannot remove one; leave it out of
the scope instead.

```yaml
policies:
  edge_metrics:
    config:
      metrics_interval: 30
    scope:
      username: admin
      password: admin-pass
      attributes:
        netbox.site.name: dc-west
        netbox.tenant.name: tenant-a
      targets:
        - host: 192.0.2.10
        - host: 192.0.2.11
          attributes:
            netbox.site.name: dc-east
            rack_units: 2
```

Every series of `192.0.2.10` carries `netbox.site.name="dc-west"` and
`netbox.tenant.name="tenant-a"`; every series of `192.0.2.11` carries
`netbox.site.name="dc-east"`, `netbox.tenant.name="tenant-a"` and
`rack_units=2`. `gnmi.target_up` carries them too.

Keys and values:

- A key is a valid UTF-8 string of at most 128 bytes that starts with an
  ASCII letter (A-Z or a-z), and keys are case-sensitive. No other convention
  is enforced. OTel-style names keep clear
  of the names the profiles promote: a `netbox.` namespace with the property
  named, such as `netbox.site.name`, which Prometheus shows as
  `netbox_site_name`.
- A value is a YAML scalar, exported as the OpenTelemetry type of the same
  kind: a string as a string, `true` or `false` as a boolean, an integer as a
  64-bit integer and a float as a double.
- A target carries at most 32 attributes, the scope's included, and a string
  value is at most 256 bytes. Its keys and string values together are at most
  1024 bytes. Every exported datapoint repeats them, and one export carries
  every policy's telemetry, which the agent's OTLP bridge receives up to
  64 MiB at a time. The per-key limits alone would let a datapoint carry
  about 12 KiB of attributes, enough to fill that with some 5,300
  datapoints and drop the whole export; the total holds it to 1 KiB.

The policy is refused, with an error naming the policy, the target and the
key, when:

- a key is empty, not valid UTF-8, or too long, or the target's attributes
  are too many or too large together;
- a key does not start with an ASCII letter. Translation to Prometheus puts
  `key_` before a name that starts with a digit and `key` before one that
  starts with a single underscore, so `2 cents` would land on `key_2_cents`,
  a name another key can have;
- a value is null, a map, a list, an empty string, a string too long or not
  valid UTF-8, an unquoted date (quote it to send it as a string), or a float
  that is not finite. An empty string is refused rather than sent, since a
  Prometheus-style backend reads an empty label as no label at all; leave the
  key out instead;
- an integer does not fit a signed 64-bit integer. The YAML decoder reads one
  as a float or an unsigned integer, and either would export a different
  number from the one written;
- a key is one the collector sets itself: `device_ip`, `netbox_id` and the
  `mode` and `reason` of `gnmi.target_up`; or `policy_name`, the policy scope key of earlier
  releases, which stays reserved;
- a key is in the `orb` namespace: lowercase `orb` followed by a character
  that is not an ASCII letter or digit, such as `orb.site`, `orb_site` or
  `orb-site`. The Orb platform sets its own `orb_*` labels and strips every
  such key from each series. `orbit.site`, `orb2` and `ORB.site` are not in it;
- a key is one a profile of the policy's profile set promotes from a path
  key. Which profile serves a target is only known once it answers
  Capabilities, so a key any profile promotes would meet that profile's
  attribute on some target. This is checked when the policy starts, and the
  error names the profile. The bundled set promotes `interface_name`,
  `component_name`, `cpu_index` and `slot`;
- two keys collide once translated to Prometheus, which replaces every
  character outside `[A-Za-z0-9_]` with an underscore and joins two labels
  that land on one name with `;`. A key that becomes a reserved or promoted
  name, such as `netbox.id` (`netbox_id`), would corrupt a label that
  identifies the series, and two keys of one target that become one name,
  such as `netbox.site.name` and `netbox_site_name`, would corrupt each
  other. `netbox.site.name` on its own is fine;
- a key becomes, in Prometheus form, a label Prometheus sets or reserves
  itself: `job` and `instance`, which it sets from the resource after copying
  the datapoint's attributes, so a key of that name would be overwritten; and
  any name starting with `otel_scope_`, the
  labels it makes from the instrumentation scope every policy's series carry,
  such as `otel_scope_name` and `otel_scope_orb_policy_name`, which a key of that
  name would duplicate;
- two range targets share an address and give it different attributes. The
  sweep keeps whichever of them expanded to the address first, so the other's
  attributes would be dropped without a word. Ranges and prefixes are IPv4
  arithmetic, so this is decided when the policy is applied, before anything
  is probed. Give the two ranges the same attributes, or split them so they
  share no address. A target naming a single address inside a range is not a
  conflict: it wins over the range's candidate for that address and keeps its
  own attributes, as it keeps its own port and credentials. It does not clear
  a conflict between two ranges, which share their other addresses still.

Changes, the agent and older versions:

- The attributes are fixed for a target, so they never split or merge its
  series. A change takes effect when the policy is applied again: the agent
  applies an edit as a removal followed by an apply, so the series carrying
  the old values end and the next update carries the new ones.
- The agent decodes a policy and encodes it again before posting it, which
  changes some numbers, and the backend cannot tell what was written:
  - A float with no fractional part below 1,000,000 in magnitude, such as
    `3.0`, arrives as the integer `3`.
  - From a YAML body, an integer from 2^63 up to 2^64 - 1 arrives as written
    and is refused, but one of 2^64 or more, or below -2^63, arrives already
    turned into a float, such as `1e+20`, and is exported as a double.
  - When Fleet delivers the policy as a JSON object, every number is a float
    to the agent, so an integer of magnitude 1,000,000 or more (1,000,000 or
    more, or -1,000,000 or less) arrives as a float, such as `1.234567e+06`,
    and is exported as a double, losing digits past 2^53.

  Quote a number whose exact text matters, so it is sent as a string.
- They are datapoint attributes, not resource attributes, because one
  resource serves every target of the backend, and a Prometheus-style backend
  turns resource attributes into a separate `target_info` series rather than
  labels on each series, so they could not filter a dashboard.

`attributes` needs orb-agent 2.18.0, which ships gnmi-telemetry 1.2.0. An
older backend logs `ignoring unrecognized policy key` with `key=attributes`,
once for the scope and once for each target that sets it, and runs the policy
without the attributes.

### Metrics

Every metric name comes from the profile: a metric named `if_in_octets` is
exported as `gnmi.if_in_octets`. Nothing derives a name from the device, so the
names a policy produces are known before it runs, from the profile it will
match. A metric name has one kind and one unit across every profile the process
loads: a profile is judged as a whole, so one that loses on a name claims none
of its names; a profile that disagrees with a name another profile already defines is
skipped with a warning, and a series that disagrees at export time is dropped
with reason `schema_conflict`.

Every series carries:

- `device_ip`, the target's host as the policy named it. The policy is not a
  datapoint attribute: it is the `orb.policy.name` of the instrumentation scope
  the series is exported under, so two policies watching one device keep
  separate series on separate scopes.
- `netbox_id`, when the target sets `id`.
- Whatever the profile's subscription promotes from the path keys:
  `interface_name` on the interface subtrees, `cpu_index`, `component_name`,
  and `slot` on the SR Linux native memory paths.
- The policy's own [`attributes`](#attributes) for the target.

A profile metric of type `counter` becomes an observable counter reported as a
cumulative total, and one of type `gauge` becomes an observable gauge. A gauge
whose profile entry carries an `enum` maps the device's string to the integer
that entry names, and one carrying `bool: true` maps true to 1 and false to 0. A
value that fits none of those, such as an unmapped string, is dropped and
counted rather than exported as a zero.

Each update is exported once, by the first export after it arrives. The
backend checks for new values every `--otel-export-period` (10 seconds by
default), so the period is the longest an update waits before it is sent, not
how often a value is sent: a 30 second SAMPLE subscription is exported every 30
seconds, each sample once, rather than at every check with a new timestamp,
which would store three samples of each reading downstream. A check exports a
series' latest value: an ON_CHANGE leaf that changed three times between two
checks reports the last of the three, as the gauge it is always has, and a
policy sampling faster than the checks come has only its latest sample before
each check exported. So keep the period at or below the shortest
`metrics_interval` of any policy; starting a policy whose interval is shorter
logs a warning naming both periods. A leaf the device streams on change is
sent again once per `metrics_interval` while its value holds, because the
device sends nothing until it changes and the series would otherwise go quiet
downstream; `gnmi.target_up` is sent when it changes and otherwise once per
`metrics_interval` too, and `gnmi.target_last_success_timestamp_seconds` with
it. A check that finds none of a policy's values to send,
only the backend's own counters (the process's, and each policy's counters
about its own collection), sends an export at most once a minute; the
counters are cumulative, so the next export carries their totals, and the
export made at shutdown is sent whatever it carries, so they leave with their
final totals. An update whose export still fails after the OTLP exporter's own
retries is not sent again by a later one; `gnmi.exports_failed_total` counts
such exports for each policy whose values they carried. When the agent's OTLP bridge has no room for an export, it asks
the exporter to send it again after 5 seconds, which the exporter does once
within its 10 second export timeout. The device timestamp is not
exported, because the SDK stamps an observation at collection time.

Staleness is what keeps a quiet device from reporting a stale value as current.
A SAMPLE or Get series is withheld from export and dropped from the store when
no update arrived for three `metrics_interval`s, and reappears when the device
sends the leaf again. The window is measured by arrival at the agent, not by
the device clock, so a device whose clock lags never blanks itself.

An ON_CHANGE series carries no window at all, because it refreshes only when
the leaf changes: it keeps its last value until the device deletes the element
or the policy stops, and `gnmi.target_up` is what says whether the stream is
still alive. A path the profile marks `on_change` is aged like any other when
the target settled on the SAMPLE rung or on Get, since there it arrives at the
interval. An ON_CHANGE series is also withdrawn when a reconnected stream's
initial dump no longer includes it, whichever mode that stream settled on, or
when the first Get snapshot of a target that fell through to polling no longer
includes it: an element removed while the stream was down is never deleted on
the stream, so the dump the replacement opens with is what says which elements
the device still carries. A snapshot speaks only for the paths the snapshot
fetched, so the series of a subscription Get polling skips for carrying an
origin of its own, and those of a path whose own Get failed, are left where they
are. A reconnect that selects a different profile, because the device now
advertises another NOS than it did before, withdraws every series of that target
before the new stream opens: the new profile's dump speaks for its own paths
alone, so a series of a metric only the old profile carried would be restated by
nothing and reconciled away by nothing.

Two other things withdraw a series: a delete notification, which withdraws the
deleted element and everything under it, and stopping the policy, which
withdraws every series that policy wrote.

A counter whose new value is below the last is read as a device-side reset: the
series continues at the new value, and the consumer sees the drop as the reset
it is. A counter value that does not fit a signed 64-bit integer is dropped
rather than wrapped into a false reset.

Cardinality is bounded at ten thousand attribute sets per instrument, the SDK's
limit, and the backend holds its own series one short of it so a series it chose
is never the one folded into the SDK's overflow bucket. That bound is one for
the process, and stricter than the SDK's own: each policy has its own
instrument for a metric name, on its own scope, but the backend keeps its
bound on the name across every policy's instrument, so every policy running
draws on the same allowance. Series are the product of the devices the
policies name and the path keys their profiles promote, so policies over a
wide prefix whose devices each have hundreds of interfaces are what approach
it. An update refused by that bound is
counted for its policy, not exported. `gnmi.target_up` and
`gnmi.target_last_success_timestamp_seconds` draw on the same allowance, one
series each per target, so a target refused a slot keeps collecting and those
two points alone stand down until a slot frees.

Nine metrics describe the backend itself rather than a device. Two are the
process's, written under a scope that names no policy. The other seven are a
policy's, written under its scope with the policy's other series:

| Metric | Kind | Attributes | Meaning |
| --- | --- | --- | --- |
| `gnmi.targets_active` | up-down counter | none (the process's scope) | Targets with a running loop, across every policy. |
| `gnmi.notifications_total` | counter | none (the process's scope) | Notifications received from any target. |
| `gnmi.target_up` | gauge | `device_ip`, `mode`, `netbox_id` when the target has one, the target's `attributes`, and `reason` when the value is 0 and an attempt has failed (under the policy's scope) | 1 while the target has a live stream or poll, 0 while it is reconnecting. `mode` is the rung it settled on. |
| `gnmi.target_last_success_timestamp_seconds` | gauge | `device_ip`, `netbox_id` when the target has one, and the target's `attributes` (under the policy's scope) | When the target last collected, as a Unix time in seconds: the time of the export while its stream or poll is live and has answered, and the time the stream or poll ended once the target is down. |
| `gnmi.subscription_reconnects_total` | counter | none (under the policy's scope) | Reconnects of the policy's targets after a stream ended or failed. Backoff runs from one second to a thirty second cap, and resets after an attempt that served: one that delivered data, or one whose stream answered the sync response closing its initial dump, which is all a subscription over an empty subtree ever carries. |
| `gnmi.updates_dropped_total` | counter | `reason` (under the policy's scope) | Updates of the policy's targets that produced no series: `unmatched_path` for a path no profile metric claims, `unconvertible_value` for a value the metric's type cannot take, `series_limit` for one refused by the cardinality bound, `schema_conflict` for one whose metric name is already exported with another kind or unit. A `gnmi.target_up` point refused by the cardinality bound counts as `series_limit` too, once for the target. |
| `gnmi.mode_fallback_total` | counter | none (under the policy's scope) | Delivery-mode downgrades of the policy's targets, one per step down the ladder. |
| `gnmi.profile_fallback_total` | counter | none (under the policy's scope) | Dial attempts of the policy's targets whose NOS or vendor matched no overlay and used `_base`. One target counts once per attempt, so a device that reconnects counts again. |
| `gnmi.exports_failed_total` | counter | none (under the policy's scope) | Exports carrying the policy's values that still failed after the OTLP exporter's own retries. The updates they carried are not sent again, so this is where their loss shows; the count leaves with the next export that gets through. An export that carried several policies counts for each of them, and one the receiver took in part (an OTLP partial success) is not counted. |

The five counters under a policy's scope are written from the policy's first
collection, at 0 while there is nothing to count, so an alert on an increase
has a series to start from. `gnmi.updates_dropped_total` is one series for
each of its four `reason` values, which are a fixed set and never an error's
text. The counts are kept by policy name for as long as the backend runs: a
policy stopped and applied again under its name goes on from the count it
had, and its counters are not written while it is stopped. They draw nothing
from the cardinality bound.

On `gnmi.target_up`,
`reason` says why the target's last attempt failed, never with the error's
text: a label value is a series, and an error's text is unbounded. It is one
of three values, and a 0 before the target's first attempt has ended carries
none. Every target is served by a profile (`_base` when no other matches), so
there is no reason for a device no profile matches, as SNMP has.

| `reason` | The attempt failed because |
|---|---|
| `unreachable` | The collector could not reach the target, or it did not answer in time: the connection refused, no route to it, a name that does not resolve, a TLS handshake that failed, a stream whose initial dump stalled or that served nothing in time, a stream the device ended, or gRPC's `Unavailable` or `DeadlineExceeded`. |
| `auth_failed` | The target refused the credential: gRPC's `Unauthenticated` or `PermissionDenied`. |
| `error` | Anything else, such as a target that answered and refused what was asked of it. |

The agent's status API (`/api/v1/status`) carries the same `reason` beside
the target's `last_error`.

`gnmi.target_last_success_timestamp_seconds` says since when a target has
been down. It is sent with `gnmi.target_up`: while the target is collecting
it follows the clock, and once the target is down it holds the time the
stream or poll ended, for as long as the target stays down. It carries
neither `mode` nor `reason`, so a target is one series whatever becomes of
it, and `time() - gnmi_target_last_success_timestamp_seconds` is how long ago
the target last collected.

- A stream or poll the target accepted counts once it has answered: with a
  notification, or with the sync response that closes its initial dump.
- A target that has not collected since its policy started has none.
- The time is kept by the running policy. A policy that is edited or applied
  again, or a backend that restarts, starts without it and sends the gauge
  again once the target collects. What was already exported stays downstream.

`unmatched_path` is expected in small numbers: a subscription is to a subtree,
so a device that serves more leaves under it than the profile names counts one
drop per extra leaf per notification. A rate that matches the notification rate
is the signal worth reading, since it means the profile matches nothing the
device sends.

### Metric Profiles

A metric profile is one YAML file that says which paths to subscribe to, in
which mode, and which leaf under each becomes which metric. The bundled profiles
are embedded into the binary at build time, so the backend runs with a working
set out of the box.

```yaml
match: {}                          # nos, vendor aliases; empty matches nothing, _base is the fallback
subscriptions:
  - path: /interfaces/interface[name=*]/state/counters
    mode: sample                   # sample | on_change
    attributes:
      interface_name: name         # attribute name: path key name
    metrics:
      - {leaf: in-octets, name: if_in_octets, type: counter, unit: By}
      - {leaf: in-errors, name: if_in_errors, type: counter, unit: "{error}"}
  - path: /interfaces/interface[name=*]/state/oper-status
    mode: on_change
    attributes:
      interface_name: name
    metrics:
      - leaf: .
        name: if_oper_status
        type: gauge
        enum: {UP: 1, DOWN: 0, TESTING: 2, UNKNOWN: 3, DORMANT: 4, NOT_PRESENT: 5, LOWER_LAYER_DOWN: 6}
```

- The profile's name is its file name without `.yaml`, so `_base.yaml` is the
  profile `_base`. There is no `name` key in the file.
- `path` is the subscription, with `[key=*]` wildcards for keyed lists. `mode` is
  `sample` or `on_change` and decides what is asked of the device for that path.
  A path element matches an update element only when the two carry the same
  keys, so a list element must be written with its key: `/interfaces/interface`
  matches nothing the device sends for `interface[name=eth0]`. Writing the key
  is also what gives `attributes` something to promote, without which every
  element of the list would share one series. Every `path`, and every `path`
  joined with a metric's `leaf`, is checked at load with the same gNMI path
  parser the subscribe and Get requests are built with, so a malformed one is
  rejected there instead of failing the whole request on the device. A `path` is
  unique within the resolved profile: two subscriptions on one path are matched
  at the same depth, so only the first would ever be written, and a repeat is
  rejected. Uniqueness is judged on what the path parses to, so two spellings of
  one path, a trailing `/` or a multi-key element written in the other key order,
  are one subscription.
- `leaf` is relative to `path` and may contain `/`, as `total/instant` does under
  a CPU's state. A `leaf` of `.` is the subscription path itself, for a
  subscription made directly to a leaf, and must then be the only metric in it.
  A `leaf` may not carry a `[key=...]` predicate: it is matched by element name
  alone, so a keyed list belongs in `path`, where an attribute promotes its key.
  A `path` is written with bare element names too; a module-qualified element
  is rejected at load for the same reason.
  A `leaf` is written in its canonical form, with no leading, trailing or
  repeated slash, because the matcher compares the canonical spelling of an
  incoming path against the leaf as written.
  A `leaf` is written as a bare name, never module-qualified: the matcher drops
  the module prefix from every element of an incoming path, so a leaf written
  `openconfig-interfaces:in-octets` would match nothing and each update under
  the subscription would be counted as an unmatched path. One leaf maps to one
  metric within its subscription: an update carries a single value and the first
  metric mapping the leaf takes it, so a second on the same leaf would name a
  series nothing ever writes.
- `name` is lower-case letters, digits and underscores, and is exported as
  `gnmi.<name>`. It is at most 250 characters, because the metric SDK refuses an
  instrument name longer than 255 and the exported name carries the `gnmi.`
  prefix. It must be unique within the resolved profile, and may not be
  one of the health metric names the backend registers for itself
  (`targets_active`, `target_up`, `target_last_success_timestamp_seconds`,
  `subscription_reconnects_total`,
  `notifications_total`, `updates_dropped_total`, `mode_fallback_total`,
  `profile_fallback_total`, `exports_failed_total`), because the backend
  exports each of those itself.
- `type` is `counter` or `gauge`. `unit` is a UCUM string handed to the
  instrument. `enum` and `bool` map non-numeric values and are valid on gauges
  only.
- `match.nos` names one network OS, compared whole and case-insensitively, and
  is tried ahead of `match.vendor`; a NOS is not a manufacturer, so a target that
  reports one still reports its hardware OEM as the vendor.
- `attributes` promotes path keys to attributes: `interface_name: name` reads the
  `name` key of the matched path element and exports it as `interface_name`. The
  key named on the right must be one the subscription path carries, and must be
  unique along it: a key name two elements of the path share reports one value
  for both attributes. Every key the path wildcards must be promoted by some
  attribute, since the key value is the only thing telling the elements of the
  list apart and an unpromoted one has them all write a single series. The
  attribute name on the left may not be `device_ip` or `netbox_id`, which the
  collector sets on the datapoint. `orb.policy.name`, the policy's scope key,
  and `policy_name`, the policy scope key of earlier releases, are reserved
  too.
- `origin` may be set per subscription, and overrides the target's for that path
  alone. `origin: ""` asks under the target's native schema, which is how the SR
  Linux overlay reads memory paths OpenConfig does not carry. A path with its own
  origin streams, but is skipped by Get polling.

An overlay names its parent with `extends` and inherits everything it does not
restate. A subscription whose `path` equals one of the parent's replaces that
one; any other path is added. An overlay that restates no `match` keeps its
parent's match criteria.

A profile must resolve to at least one subscription. A placeholder that states
none of its own is fine, since it carries its parent's, but a profile that
inherits nothing and declares nothing is rejected: its `match` criteria would
still win it targets, and every one of them would subscribe to nothing and
export nothing.

Profile selection per target, in order: the target's `profile` if it names a
loaded profile; else the profile whose `match.nos` equals the network OS from
Capabilities; else the vendor string from Capabilities matched against each
profile's `match.vendor` aliases, the longest matching alias winning; else the
organizations the device reported to Capabilities, each `match.vendor` alias
compared whole and case-insensitively against the words of one, the first
profile in name order winning, which is what reaches an overlay written for a
vendor the backend derives no vendor string from; else
`_base`, which also counts one `gnmi.profile_fallback_total`. The choice is
reported per target in `GET /api/v1/status`.

`--profiles-dir` overlays a directory of `.yaml` files on the bundled set. A
file there whose name matches a bundled profile replaces it, and a file with any
other name is added as a new profile. An override that fails to parse, fails to
resolve its `extends`, or breaks a schema rule is logged and the bundled profile
it displaced is restored, so one bad file cannot take down a working set. An
override that fails on its own is dropped before the profiles are judged against
each other over a metric name's kind and unit, so it cannot take a valid one
down with it.

A policy may set `profiles_dir` under `config` to use a directory of its own
instead. That value arrives over the API and names a tree the backend reads, so
it is confined to `--profiles-root`. Without that flag no policy may set
`profiles_dir` at all; with it, a policy names either an absolute path inside the
root or a path relative to it, and anything else is rejected, `..` included. The
root confines the resolved path as well as the name, so a symlink inside the root
pointing out of it is refused rather than followed.

```sh
gnmi-telemetry --profiles-root /opt/orb/gnmi-profiles \
               --profiles-dir /opt/orb/gnmi-profiles/default
```

Policies naming one directory share a single loaded profile set. It is loaded on
the first policy to use it and released with the last, so a directory no running
policy names is not held.

The bundled set:

| Profile | Vendor match | Contents |
| --- | --- | --- |
| `_base` | none, it is the fallback | Interface counters and admin and oper status, system CPU and memory, component temperature and oper status, over OpenConfig paths. |
| `nokia_srlinux` | `nokia` | Extends `_base` with the native `/platform/control[slot=*]/memory` paths for free memory and utilization, which OpenConfig does not carry here. Validated against a device. |
| `arista_eos` | `arista` | Inherits `_base` unchanged, not yet validated against a device. |
| `cisco` | `cisco` | Inherits `_base` unchanged, not yet validated against a device. |
| `juniper` | `juniper` | Inherits `_base` unchanged, not yet validated against a device. |

The three placeholders exist so that a target of that vendor selects a named
profile rather than falling back, and so that vendor-specific paths have a file
to be added to. Until then they export exactly what `_base` exports, and only
the paths a given platform actually serves within it.
