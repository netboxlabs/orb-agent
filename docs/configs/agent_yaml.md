# Agent Configuration File (`agent.yaml`)

The agent configuration file is the single file passed to the agent at startup via the `-c` flag. It defines the agent's identity, how policies are loaded, which backends are active, and optional secrets management.

```bash
docker run ... netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```

## Top-Level Structure

```yaml
version: 1.0          # Optional
orb:
  labels: ...         # Agent identity labels
  config_manager: ... # How policies are loaded (required)
  backends: ...       # Which backends are enabled (required)
  policies: ...       # Inline policies (only with config_manager.active: local)
  secrets_manager: .. # Optional: Vault secret resolution
```

| Key | Required | Description |
|-----|----------|-------------|
| `version` | No | Config schema version (informational) |
| `orb.labels` | No | Key/value pairs that identify this agent instance. Used by the Git config manager to match `selector.yaml` entries |
| `orb.config_manager` | Yes | Defines where policies come from (`local` or `git`) |
| `orb.backends` | Yes | Declares which discovery backends to run and their common settings |
| `orb.policies` | Only with `local` | Inline policy definitions. Ignored when `config_manager.active` is `git` |
| `orb.secrets_manager` | No | Configures Vault to resolve `${vault://...}` references at runtime |

---

## `orb.labels`

Free-form key/value pairs that identify this agent instance. When using the Git config manager, labels are matched against `selector.yaml` to determine which policies apply to this agent.

```yaml
orb:
  labels:
    region: EU
    pop: ams02
    environment: production
```

---

## `orb.config_manager`

Controls how the agent loads policies. Exactly one source is active at a time.

```yaml
orb:
  config_manager:
    active: local   # or: git
    sources:
      local: ...
      git: ...
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `active` | string | Yes | Which source to use: `local` or `git` |

### `local`

Policies are read directly from `orb.policies` in the same config file. No additional parameters required.

```yaml
orb:
  config_manager:
    active: local
```

### `git`

Policies are fetched from a Git repository. See the full [Git configuration manager documentation](git.md).

```yaml
orb:
  config_manager:
    active: git
    sources:
      git:
        url: "https://github.com/myorg/policyrepo"
        branch: main
        schedule: "*/5 * * * *"
        auth: basic
        username: myuser
        password: ${GIT_TOKEN}
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `url` | string | Yes | Git repository URL |
| `branch` | string | No | Branch to use (default: repository default branch) |
| `schedule` | cron | No | How often to poll for changes. If omitted, policies are fetched once at startup |
| `auth` | string | No | `basic` (password or token), `ssh`, or `github_app`. Omit for public repositories |
| `username` | string | No | Username for basic auth |
| `password` | string | No | Password or token for basic auth; passphrase for SSH keys |
| `private_key` | string | No | Path to SSH private key file |
| `skip_tls` | bool | No | Skip TLS certificate verification (default: `false`) |
| `github_app.client_id` | string | With `github_app` | GitHub App Client ID (preferred) or numeric App ID |
| `github_app.installation_id` | string | With `github_app` | Numeric id of the app's installation on the repo owner |
| `github_app.private_key` | string | With `github_app` | Path to the app's `.pem` key, or the PEM content itself |

---

## `orb.backends`

Declares which backends are enabled. Each key activates a backend. The `common` sub-key holds settings shared across all backends.

```yaml
orb:
  backends:
    common:
      diode:
        target: grpc://192.168.0.100:8080/diode
        client_id: ${DIODE_CLIENT_ID}
        client_secret: ${DIODE_CLIENT_SECRET}
        agent_name: agent01
    device_discovery:   # enabled, using defaults
    snmp_discovery:     # enabled, using defaults
```

### `common.diode`

Shared Diode connection settings used by all discovery backends.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `target` | string | Yes* | Diode server gRPC endpoint, e.g. `grpc://host:8080/diode`. For NetBox Enterprise, see [Client Target](https://netboxlabs.com/docs/enterprise/helm/configuration/diode/#client-target). |
| `client_id` | string | Yes* | Diode client ID |
| `client_secret` | string | Yes* | Diode client secret |
| `agent_name` | string | No | Label attached to all ingested data |
| `dry_run` | bool | No | When `true`, writes output to files instead of sending to Diode (default: `false`) |
| `dry_run_output_dir` | string | No | Directory for dry-run output files (default: current directory) |

\* Not required when `dry_run: true`.

Diode authenticates the agent with `client_id` and `client_secret` only, so leave any login out of `target`. No backend can use one: the Go discovery backends drop it, and the worker and `device_discovery`, written in Python, send it as HTTP basic auth with their token request, then put it into the address they dial, which no resolver reads, so they cannot ingest (`Misformatted domain name`). The agent masks a login in `target` where it logs it, as for a [`common.otlp`](#commonotlp) URL, except when the login holds an unencoded `/`, `?` or `#`: a URL parser can then read part of the user or the password as the host or the port, which a backend may dial before it fails, and its error can show that part unmasked, as in `invalid port ":<start of the password>" after host` from the Go discovery backends or `HTTPConnectionPool(host='********', port=<the password's leading digits>)` from the Python ones. The same holds for the `common.otlp` `grpc` URL, which the backends take as their Diode target when `target` is not set.

### `common.otlp`

Optional OpenTelemetry export for backend metrics.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `grpc` | string | No | gRPC endpoint for OTLP export, e.g. `grpc://collector:4317` |
| `http` | string | No | HTTP endpoint for OTLP export, e.g. `http://collector:4318` (used by pktvisor) |
| `agent_labels` | map | No | Extra key/value labels attached to all exported telemetry |

A `grpc` or `http` URL can carry a login, as `grpc://user:password@collector:4317`, or `user:password@collector:4317` without a scheme. No component sends that login to the collector as a credential, and with one some cannot export at all:

- Every discovery backend, the worker, `snmp_telemetry` and `gnmi_telemetry` are given the `grpc` URL as written, in `--otel-endpoint`. The discovery backends and the worker are also given it as their Diode target when no Diode target is set. `pktvisor` is given only the host and the port of the `http` URL: an `https://` scheme does not turn on TLS, and it pushes to the path `/v1/metrics`, whatever path the URL has. To push to another path, set `otel_path` under `orb.backends.pktvisor`. Up to 2.18.0, `pktvisord` reads `otel_path` only when `otel_host` is set there too, with any value: the host still comes from the `http` URL. The agent's own log export, outside the fleet config manager, uses the `grpc` URL's host and port, and a value without a scheme as written.
- With a scheme, the Go backends and the agent's own log export drop the login and export to the host and port without it. The worker and `device_discovery`, written in Python, put the login into the address they dial, which no resolver reads, so every export fails (`Misformatted domain name`).
- Without a scheme, every export fails: of the agent's own log, of the worker and `device_discovery`, and of every other Go backend, which dials an address holding the login. `gnmi_telemetry` refuses it and does not start.
- Percent-encode a `%`, `/`, `?`, `#` or `@` in the user or the password, as `%25`, `%2F`, `%3F`, `%23` and `%40`. Unencoded, a `/`, `?` or `#` ends the URL's authority early, and part of the login can be read as the host and the port, which are then dialled; a `%` is read as the start of an escape. In the lines the agent relays, a password holding one is masked in the two parts a parser reads it as (below), but not in a part a library writes on its own, such as the start of the password as a port.

Wherever the agent or a backend logs the URL, or an error quotes it, the user and the password are masked together as `********`, as in `grpc://********@collector:4317`: in each backend's startup lines, in the lines a backend's process prints, which the agent relays, and in the errors of the agent's own log export. In those relayed lines the login is masked before an `@` as written, percent-decoded, as a gRPC client writes the address it cannot dial (an invalid escape kept, and a byte that is not UTF-8 written as Latin-1 or as `�`), and escaped, as a JSON line or a quoted error writes it. A user and a password are masked wherever they come; a user alone only where it starts a word, so another address's user that ends in it is kept. A user and a password are also masked with no `@` after them, where they start a word and end one, as before a port's `:` or a sentence's `.`, so not at the start of a longer word. That covers a password holding an unencoded `/`, `?` or `#`, which a URL parser reads as the end of the authority: the user and the start of the password, which the parser writes as a whole authority, are masked wherever they start a word, as in the worker's `Failed to parse: '********' is not a valid host or port`, and the rest of the password before its `@`. A password that starts with one, or holds only a port number before it, as `user:80/rest`, leaves the user as the host the parser reads, with that port or none: the user is then masked where a host is written too, as written and lowercased, as urllib3 writes a host, as in `host='********'` and `********:80`. The port, the start of the password, is not masked. The configuration the agent logs at start (`backends loaded`, `requested backends`) masks the URL as it masks any URL in its configuration (see [Secrets management](../secretsmgr/README.md)): a user alone written without a scheme or a port, as `token@collector`, reads there as an e-mail address and is shown, and so is the user before a password that holds a space. The backend's command line still carries the URL as written, and any user of the host can read it there, with `ps` for example.

### Backend keys

Each backend key enables that backend. An empty value (no sub-keys) uses all defaults. All discovery backends, `snmp_telemetry` and `gnmi_telemetry` accept optional `host` and `port` overrides.

A backend's API has no authentication, so it listens on loopback. A `host` that is not loopback (`localhost`, `127.0.0.0/8` or `::1`) is refused at startup unless that backend also sets `expose_api: true`, for every backend including `pktvisor` and `opentelemetry_infinity`. With it, the agent starts the backend and logs a warning that its API is exposed. `expose_api` takes `true` or `false`, and the agent removes it before configuring the backend. An empty or null `host` is the default, `localhost`. A host name other than `localhost` is refused without `expose_api` even when it resolves to loopback.

A backend left without a `port` on a loopback `host`, such as `localhost` (the default), `127.0.0.1` or `::1`, is given a port that is free on every address of that host, picked again each time it starts, so several agents can share one host network (`network_mode: host`). The agent logs the port in the backend's startup line: `--port`, or `-p` for `pktvisor` and `--server_port` for `opentelemetry_infinity`. A backend whose `host` is not loopback, such as `0.0.0.0` with `expose_api: true`, keeps the fixed port in the table below, since whatever reaches it there has to know the port. Set `port` to fix the port in either case.

Under the fleet config manager, the OTLP bridge the backends export to follows the same rule: while `otlp_bridge_bind_host` is loopback (the default), `otlp_bridge_grpc_port` and `otlp_bridge_http_port` default to free ports, kept for as long as the agent runs, and to 4317 and 4318 when the bind host exposes the bridge.

Every backend, these and `pktvisor` and `opentelemetry_infinity` alike, is refused before it is spawned when another process already holds the `host`:`port` it would listen on, with an error naming the address. Its readiness check asks that address and would otherwise take the other process's answer as its own. With a fixed port, that happens when two agents share a host network with the same backend ports, or when a backend process from an earlier run of the agent still holds its port. Give each agent its own ports in the first case; end the leftover process in the second. A backend on a picked port starts beside such a leftover process instead of being refused, so the leftover keeps running until it is ended.

| Key | Backend | Fixed port | Notes |
|-----|---------|-------------|-------|
| `device_discovery` | NAPALM-based device discovery | 8072 | Optional `host`/`port` overrides |
| `snmp_discovery` | SNMP-based discovery | 8070 | Optional `host`/`port` overrides |
| `network_discovery` | Network/port scan discovery | 8073 | Optional `host`/`port` overrides |
| `gnmi_discovery` | gNMI-based discovery | 8075 | Optional `host`/`port` overrides. See [gNMI Discovery docs](../backends/gnmi_discovery.md) |
| `worker` | Custom worker backend | 8071 | Optional `host`/`port` overrides |
| `pktvisor` | pktvisor packet analytics | 10853 | See [pktvisor docs](../backends/pktvisor/README.md) |
| `opentelemetry_infinity` | OpenTelemetry Infinity | 10222 | See [OTel Infinity docs](../backends/opentelemetry_infinity.md) |
| `snmp_telemetry` | SNMP metrics and traps | 8078 | Optional `host`/`port` overrides; requires `common.otlp.grpc`. See [SNMP Telemetry docs](../backends/snmp_telemetry.md) |
| `gnmi_telemetry` | gNMI streaming telemetry metrics | 8079 | Optional `host`/`port` overrides; requires `common.otlp.grpc`. See [gNMI Telemetry docs](../backends/gnmi_telemetry.md) |

---

## `orb.policies`

Defines policies inline. Only used when `config_manager.active: local`. Each top-level key matches a backend name; beneath it, each named entry is an independent policy.

```yaml
orb:
  policies:
    device_discovery:
      my_policy:
        config:
          schedule: "0 * * * *"
          defaults:
            site: New York NY
        scope:
          - hostname: 192.168.0.5
            username: admin
            password: ${PASS}
            driver: ios
    network_discovery:
      scan_policy:
        config:
          schedule: "0 */2 * * *"
        scope:
          targets: [192.168.1.0/24]
```

### Policy names

The key beneath a backend is the policy name. `my_policy` and `scan_policy` above are names, not reserved words.

- **Forwarded verbatim.** Nothing along the path slugifies, trims or case-folds the name, and it is the name that appears in backend status and in telemetry.
- **Spaces and non-ASCII are supported.** `My Office Network #2` and `café` are valid. The agent percent-escapes the name when it addresses the policy over the backend's API, so `#`, `?` and `%` are safe to use.
- **A name must not contain `/`.** It is the one character escaping cannot carry: the backend decodes the escape before routing, so the name would address a different policy. The agent refuses such a policy at apply time and reports it as failed, rather than starting one it could never remove.
- **Must be distinct within a backend.** The name is a YAML mapping key, and a duplicate key is a YAML error, so the agent rejects the whole configuration file rather than starting with one of the two.
- **Best kept distinct across backends too.** The agent indexes policies by name alone, so the same name under two backends can attach one policy's dataset IDs to the other's telemetry.

For the full list of parameters per backend, see:
- [Device Discovery](../backends/device_discovery/README.md)
- [SNMP Discovery](../backends/snmp_discovery/README.md)
- [Network Discovery](../backends/network_discovery.md)
- [Worker](../backends/worker.md)
- [SNMP Telemetry](../backends/snmp_telemetry.md)
- [gNMI Telemetry](../backends/gnmi_telemetry.md)

---

## `orb.secrets_manager`

Configures an external secrets source. When active, `${<scheme>://...}` references in policy and config values are resolved at runtime against the selected backend.

Supported backends (set one in `active`):

| `active` | Backend | Placeholder scheme | Docs |
|---|---|---|---|
| `vault` | HashiCorp Vault (KV v2) | `${vault://...}` | [Vault](../secretsmgr/vault.md) |
| `delinea` | Delinea Secret Server | `${delinea://...}` | [Delinea](../secretsmgr/delinea.md) |
| `doppler` | Doppler | `${doppler://...}` | [Doppler](../secretsmgr/doppler.md) |
| `cyberark` | CyberArk PAM (Central Credential Provider) | `${cyberark://...}` | [CyberArk](../secretsmgr/cyberark.md) |
| `dsv` | Delinea DevOps Secrets Vault | `${dsv://...}` | [DSV](../secretsmgr/dsv.md) |
| `fleet` | Fleet (NetBox Labs cloud) | — | — |

### Vault

Three placeholder grammars are supported, in priority order:

- **Fully qualified** — `${vault://<mount>//<path>/<key>}`. The `//` separator delimits the mount, so multi-segment mounts (e.g. `foo/bar`) work unambiguously.
- **Short form** — `${vault://<path>/<key>}`. Requires `sources.vault.mount` to be configured; the configured mount is used.
- **Legacy** — `${vault://<mount>/<path>/<key>}`. Single-segment mount only; preserved for backward compatibility with placeholders that pre-date the `//` separator.

Single-segment mount, legacy form:

```yaml
password: ${vault://kv/myapp/db/password}
```

Single-segment mount, qualified form (recommended for new configs):

```yaml
password: ${vault://kv//myapp/db/password}
```

Multi-segment mount — only the qualified form parses correctly:

```yaml
password: ${vault://foo/bar//myapp/db/password}
```

```yaml
orb:
  secrets_manager:
    active: vault
    sources:
      vault:
        address: "https://vault.example.com:8200"
        auth: token
        auth_args:
          token: ${VAULT_TOKEN}
        schedule: "*/5 * * * *"
```

See the full [Vault secrets manager documentation](../secretsmgr/vault.md) for all parameters and authentication methods.

### Doppler

Doppler placeholders take a short form (using project/config defaults from the agent config) or a fully qualified form:

```yaml
# Short form — uses sources.doppler.project and sources.doppler.config defaults
password: ${doppler://API_KEY}

# Fully qualified — useful with Service Account / Personal tokens spanning configs
password: ${doppler://orb/prd/API_KEY}
```

```yaml
orb:
  secrets_manager:
    active: doppler
    sources:
      doppler:
        token: ${DOPPLER_TOKEN}
        project: orb
        config: prd
        schedule: "*/5 * * * *"
```

See the full [Doppler secrets manager documentation](../secretsmgr/doppler.md) for all parameters, authentication, and change-detection semantics.

### CyberArk

CyberArk placeholders take a short form (using the AppID default from the agent config) or a fully qualified form, with an optional field selector for non-password fields:

```yaml
# Short form — returns the Content (password) field
password: ${cyberark://<Safe>/<Object>}

# Short form with field selector
username: ${cyberark://<Safe>/<Object>/UserName}

# Fully qualified, overriding the configured AppID
password: ${cyberark://<AppID>//<Safe>/<Object>}
```

```yaml
orb:
  secrets_manager:
    active: cyberark
    sources:
      cyberark:
        url: https://ccp.corp.example.com
        app_id: orb-agent
        client_cert: /opt/orb/secrets/orb.crt
        client_key:  /opt/orb/secrets/orb.key
        schedule: "*/5 * * * *"
```

See the full [CyberArk secrets manager documentation](../secretsmgr/cyberark.md) for all parameters and authentication options.

### DSV

Delinea DevOps Secrets Vault placeholders reference a secret path plus a key in the secret's data map (split on the last `/`):

```yaml
password: ${dsv://servers/prod-db/password}
```

```yaml
orb:
  secrets_manager:
    active: dsv
    sources:
      dsv:
        tenant: acme
        client_id: ${DSV_CLIENT_ID}
        client_secret: ${DSV_CLIENT_SECRET}
        schedule: "*/5 * * * *"
```

See the full [DSV secrets manager documentation](../secretsmgr/dsv.md) for all parameters and authentication.

Plain `${VAR_NAME}` references are **not** resolved by the secrets manager — those are handled by environment variable substitution as described below.

---

## Environment Variable Substitution

Values can reference environment variables using `${VAR_NAME}` syntax. Resolution is handled at different layers depending on the field:

| Scope | Supported fields | Resolved by |
|-------|-----------------|-------------|
| Git config manager | `url`, `password` | Go agent at startup |
| Vault secrets manager `auth_args` | All fields | Go agent at startup |
| CyberArk secrets manager | `url`, `app_id`, `reason`, `ca_bundle`, `client_cert`, `client_key` | Go agent at startup |
| `device_discovery` policy (all fields) | Any string value in `scope` and `defaults` | Python backend at policy execution |
| `snmp_discovery` policy authentication | `community`, `username`, `auth_passphrase`, `priv_passphrase`, `context_name` | Go SNMP backend at policy execution |
| `snmp_telemetry` policy authentication | `community`, `username`, `auth_passphrase`, `priv_passphrase`, only for variables named in `backends.snmp_telemetry.policy_env_vars`; unset refuses every reference | Go SNMP telemetry backend at policy execution |
| `gnmi_telemetry` policy credentials | `username`, `password`, `tls.ca`, `tls.cert`, `tls.key`, only for variables named in `backends.gnmi_telemetry.policy_env_vars`; unset refuses every reference | Go gNMI telemetry backend at policy execution |

```yaml
# Git config (resolved by Go agent)
password: ${GIT_TOKEN}

# device_discovery policy scope (resolved by Python backend)
scope:
  - hostname: 192.168.0.5
    username: admin
    password: ${DEVICE_PASS}
```

For fields not listed above (e.g. `network_discovery` scope), use the Vault secrets manager to inject values at runtime.
