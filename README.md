# Orb Agent - the NetBox Discovery agent
Orb agent is a component of the NetBox Discovery solution. It provides network discovery and observability capabilities and is developed by NetBox Labs.

## Project status
The Orb agent project is currently in the Public Preview stage. For details, please see [NetBox Labs Product and Feature Lifecycle](https://docs.netboxlabs.com/product_feature_lifecycle/). We actively welcome feedback to help us identify and prioritize bugs, features, and improvements.

## Getting Started
To get started with `orb-agent`, first pull the Docker image from [Docker Hub](https://hub.docker.com/r/netboxlabs/orb-agent):

```sh
docker pull netboxlabs/orb-agent:latest
```

## Orb Agent Configuration
The Orb agent requires a configuration file (`agent.yaml`). For a full reference of all supported keys see the [Agent Configuration File reference](./docs/configs/agent_yaml.md).

This file consists of three main sections: `config_manager`, `backends`, and `policies`.

### Config Manager
The `config_manager` section specifies how Orb agent should retrieve it's configuration information. The configuration manager is responsible for processing the configuration to retrieve policies and pass them to the appropriate backend.

```yaml
orb:
  config_manager:
    active: local
  ...
```

Currently, only the `local` and `git` sources are supported for config manager.
- [Local](./docs/configs/local.md)
- [Git](./docs/configs/git.md)

### Secrets Manager
The `secrets_manager` section specifies how Orb agent should retrieve and inject secrets into policies. The secrets manager can reference external secret stores like HashiCorp Vault, Doppler, CyberArk, Delinea Secret Server, or Delinea DevOps Secrets Vault to retrieve sensitive information such as credentials without hardcoding them in configuration files.

```yaml
orb:
  secrets_manager:
    active: vault
    sources:
      vault:
        address: "https://vault.example.com:8200"
        namespace: "my-namespace"
        timeout: 60
        auth: "token"
        auth_args:
          token: "${VAULT_TOKEN}"
        schedule: "*/5 * * * *"
  ...
```

Supported secrets managers:
- [HashiCorp Vault](./docs/secretsmgr/vault.md)
- [Doppler](./docs/secretsmgr/doppler.md)
- [CyberArk (CCP)](./docs/secretsmgr/cyberark.md)
- [Delinea Secret Server](./docs/secretsmgr/delinea.md)
- [Delinea DevOps Secrets Vault (DSV)](./docs/secretsmgr/dsv.md)

Whichever provider is active also resolves the provider-agnostic
[`${secret://…}` scheme](./docs/secretsmgr/secret_references.md).

The secrets manager to use, and its connection settings, can also be selected and configured entirely via environment variables — independently of the config manager and without editing the YAML file. See [Environment-Driven Configuration](./docs/advanced_config/env_config.md).

### Environment variable configuration
Any `orb.*` configuration value can be set or overridden with `ORB_*` environment variables layered on top of the `--config` file(s), using `__` as the path delimiter (for example `ORB_SECRETS_MANAGER__ACTIVE=vault`). This is most commonly used to select and configure the secrets manager per deployment without editing or templating the YAML, but it applies to any config key. See [Environment-Driven Configuration](./docs/advanced_config/env_config.md) for the full scheme, precedence rules, and worked examples.

### Backends
The `backends` section specifies what Orb agent backends should be enabled. Each Orb agent backend offers specific discovery or observability capabilities and may require specific configuration information.  

```yaml
orb:
  ...
  backends:
    network_discovery:
    ...
```

Each backend entry may carry two lifecycle keys:

| Key | Values | Default | Description |
|:---:|:------:|:-------:|:------------|
| start_mode | `eager`, `on_demand` | `eager` | `eager` starts the backend at agent start and a start failure aborts the agent. `on_demand` configures it at agent start (a bad configuration still aborts) but starts it when the first policy for it arrives; a failed start is retried every five minutes. Once started, it keeps running until the agent stops, also after its last policy is removed. |
| start_timeout | 1 to 300 | 30 | Seconds an on-demand start may take to answer its API before it is treated as failed. Only valid with `start_mode: on_demand`. |

Both keys work on any backend, not only the ones the image declares that way: an entry with `start_mode: on_demand` is configured at agent start like every other, and its process starts when the first policy names it. Since every backend is policy driven, on demand suits any backend an agent may never be asked to use.

An on-demand backend is not listed in the agent's capabilities until it has started and the agent reconnects; its declaration is visible in the agent config string the capabilities message carries.

```yaml
  backends:
    snmp_discovery:
    gnmi_telemetry:
      start_mode: on_demand
      start_timeout: 60
    common:
      otlp:
        grpc: "grpc://otel-collector:4317"
```

The image's default configuration declares `snmp_telemetry`, `gnmi_telemetry` and `pktvisor` on demand, so a telemetry or pktvisor policy starts its backend and an agent without one runs nothing extra. A pktvisor `netprobe` or `flow` policy can name no tap and run on a tap the agent manages. A `pcap` or `dnstap` policy still needs its tap declared on the agent; see [Taps](./docs/backends/pktvisor/README.md#taps).

A backend listening on loopback, the default, is given a free port each time it starts unless its entry sets `port`, so several agents can share one host network; see [Backend keys](./docs/configs/agent_yaml.md#backend-keys).

#### Discovery Backends
Only the `network_discovery`, `device_discovery`, `worker`, `snmp_discovery` and `gnmi_discovery` backends are currently supported. They do not require any special configuration.
- [Device Discovery](./docs/backends/device_discovery/README.md) ([supported platforms](./docs/backends/device_discovery/supported_platforms.md))
- [Network Discovery](./docs/backends/network_discovery.md)
- [Worker](./docs/backends/worker.md)
- [SNMP Discovery](./docs/backends/snmp_discovery/README.md) ([supported platforms](./docs/backends/snmp_discovery/supported_platforms.md))
- [gNMI Discovery](./docs/backends/gnmi_discovery.md)

#### Observability Backends
Observability backends focus on collecting and exporting rich telemetry from network traffic, probes or device polling so you can feed metrics into your monitoring stack. SNMP Telemetry polls SNMP devices and receives their traps, exporting metrics over OTLP.

- [pktvisor](./docs/backends/pktvisor/README.md)
- [OpenTelemetry Infinity](./docs/backends/opentelemetry_infinity.md)
- [SNMP Telemetry](./docs/backends/snmp_telemetry.md)
- [gNMI Telemetry](./docs/backends/gnmi_telemetry.md)

#### Common
A special `common` subsection under `backends` defines configuration settings that are shared with all backends. Currently, it supports passing [diode](https://github.com/netboxlabs/diode) server settings and OpenTelemetry configuration to all backends.

```yaml
  backends:
      ...
      common:
        diode:
          target: grpc://192.168.0.22:8080/diode
          client_id: ${DIODE_CLIENT_ID}
          client_secret: ${DIODE_CLIENT_SECRET}
          agent_name: agent01
          dry_run: false
          dry_run_output_dir: /opt/orb
        otlp:
          grpc: "grpc://otel-collector:4317"
          agent_labels:
            environment: "production"
            datacenter: "us-east-1"
            service: "network-monitoring"
```

The Diode `target` in this example is for a self-hosted Diode server. For NetBox Enterprise, use the target that fits the install:

- **Embedded Cluster, or Helm with the Gateway API**: `grpcs://<host>`, with no path. From NetBox Enterprise 2.6.0, a target that ends in `/diode` fails on these installs.
- **Helm, or the Admin Console on an existing cluster, behind an nginx Ingress**: `grpcs://<host>/diode`

### Policies
The `policies` section specifies what discovery policies should be passed to each backend. Policies define specific settings for discovery (such as scheduling and default properties) and the scope (targets). Backends can run multiple policies simultaneously, but for each backend all policies must have a unique name. These policies are defined in the `policies` section and are grouped under a subsection for each backend:

 ```yaml
orb:
  ...
  policies:
    device_discovery:
      device_policy_1:
        # see docs/backends/device_discovery/README.md
    network_discovery:
      network_policy_1:
       # see docs/backends/network_discovery.md
    worker:
      worker_policy_1:
       # see docs/backends/worker.md
    snmp_discovery:
      snmp_policy_1:
       # see docs/backends/snmp_discovery/README.md
    snmp_telemetry:
      snmp_telemetry_policy_1:
       # see docs/backends/snmp_telemetry.md
    gnmi_telemetry:
      gnmi_telemetry_policy_1:
       # see docs/backends/gnmi_telemetry.md
 ```

## System Requirements

### Quick Reference

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| **CPU** | 2 cores | 4 cores |
| **Memory** | 1.5 GB | 2 GB |
| **Disk Space** | 1 GB | 2 GB |

### Container Runtime

| Runtime | Minimum Version | Recommended Version |
|---------|-----------------|---------------------|
| Docker Engine | 20.10 | 24.0+ |
| Podman | 4.0 | 5.0+ |

### Operating System

| OS | Support | Notes |
|----|---------|-------|
| Linux (x86_64) | ✅ Full | Required for `--net=host` |
| Linux (arm64) | ✅ Full | Tested on ARM64 |
| macOS | ⚠️ Limited | No host networking support |
| Windows | ⚠️ Limited | No host networking support |

## Running the agent

Orb Agent is a long-running process: it stays resident and executes each policy on the `schedule` defined for it, rather than exiting after a single discovery run.

The commands below run the agent in the foreground, which is useful for validating a new `agent.yaml` while watching the logs. For an ongoing deployment, see [Running as a service](#running-as-a-service) below.

To run `orb-agent`, use the following command from the directory where your created your `agent.yaml` file:

```sh
 docker run --net=host -v ${PWD}:/opt/orb/ netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```
The container needs sufficient permissions, to send `icmp` and `tcp` packets. This can either be achieved by setting the network-mode to `host` or by running the container as `root`, which is the image default: 

```sh
 docker run -u root -v ${PWD}:/opt/orb/ netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```

Or if using podman
```sh
podman run --privileged --net=host \
  -v ${PWD}:/opt/orb/ \
  -e DIODE_CLIENT_ID \
  -e DIODE_CLIENT_SECRET \
  netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```

**Note for rootless podman users:** If running podman without root/sudo privileges, network discovery requires specific configuration to avoid raw socket limitations. The command above requires `sudo` for full NMAP functionality. For rootless operation, see the [Network Discovery backend documentation](./docs/backends/network_discovery.md#rootless-podman-deployment) for TCP connect scan configuration.

An `snmp_telemetry` policy that receives traps binds the UDP port its `listen` names on the agent host, conventionally 162, which `--net=host` already exposes. In bridge mode publish that port, `-p 162:162/udp` for a policy listening on 162. There is no default port: `listen` is required and the policy chooses it. The container runs as root by default, the image sets no other user, so binding a port below 1024 inside it needs no capability.

### Running as a service

So that the agent survives a logout, a crash, or a host reboot without an interactive session being left open, start it detached with a restart policy:

```sh
docker run -d --name orb-agent --restart unless-stopped \
  --stop-timeout 60 \
  --log-driver local \
  --net=host \
  -v /local/orb:/opt/orb/ \
  --env-file /local/orb/.env \
  netboxlabs/orb-agent:latest run -c /opt/orb/agent.yaml
```

The restart policy is enforced by the container runtime, so the runtime itself must also be set up to act on it at boot. Docker needs its daemon enabled; Podman has no daemon and applies restart policies at boot through a separate unit:

```sh
sudo systemctl enable --now docker                    # Docker
sudo systemctl enable --now podman-restart.service    # Podman, rootful
```

For rootless Podman, enable that unit for the user and allow their services to run without an active login session:

```sh
systemctl --user enable --now podman-restart.service
sudo loginctl enable-linger "$USER"
```

Note that Podman treats `unless-stopped` as a synonym for `always`, so a container stopped by hand still comes back after a reboot.

`--stop-timeout` matters because the agent shuts its backends down one at a time before finalizing in-flight policy runs, which can outrun Docker's 10 second default. `--log-driver local` bounds log growth: the default `json-file` driver never rotates, so a permanently running agent can fill the host's disk, while `local` keeps 5 compressed files of 20MB each.

From there, `docker logs -f orb-agent` tails the agent, `docker restart orb-agent` applies a change to `agent.yaml`, and `docker stop orb-agent` takes it down. To update the image, stop the container rather than using `docker rm -f`, which sends `SIGKILL` immediately:

```sh
docker pull netboxlabs/orb-agent:latest
docker stop orb-agent && docker rm orb-agent
# re-run the docker run command above
```

The same approach works through Docker Compose (`restart: unless-stopped` with `stop_grace_period: 60s`) or a systemd unit wrapping the container, if either fits your environment better.

### Running as a non-root user
The image runs the agent as root by default, and it can run as another UID with `user:` in Docker Compose or `--user` on `docker run`. See [Running as a Non-Root User](./docs/advanced_config/non_root_user.md) for what runs unchanged, the passwd entry that SSH config files need, and the features that still need root.

### Outbound proxy
If the agent must send outbound traffic to your Diode target through a corporate forward proxy, see the [Outbound Proxy Support](./docs/advanced_config/outbound_proxy.md) guide for the supported proxy environment variables and examples.

### Configuration samples
You can find complete sample configurations [here](./docs/config_samples.md) of how to configure Orb agent to run network and device discoveries, as well as the relevant `docker run` commands.

## Required Notice
Copyright NetBox Labs, Inc.
