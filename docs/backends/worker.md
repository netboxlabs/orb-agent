# Worker
The worker backend allows to run custom implementation as part of Orb Agent.

## Diode Entities
The worker backend can ingest any [supported entity](https://github.com/netboxlabs/diode-sdk-python?tab=readme-ov-file#supported-entities-object-types) of Diode Python SDK.

## Configuration
The `worker` backend does not require any special configuration, though overriding `host` and `port` values can be specified. The backend will use the `diode` settings specified in the `common` subsection to forward discovery results.

```yaml
orb:
  backends:
    common:
      diode:
        target: grpc://192.168.0.100:8080/diode
        client_id: ${DIODE_CLIENT_ID}
        client_secret: ${DIODE_CLIENT_SECRET}
        agent_name: agent01
    worker:
      host: 192.168.5.11 # default localhost
      port: 8857 # default: a free port on a loopback host, 8071 otherwise

```

The `target` in this example is for a self-hosted Diode server. For NetBox Enterprise on Embedded Cluster, or on Helm with the Gateway API, use `grpcs://<host>` with no path: from 2.6.0, a target that ends in `/diode` fails there. For NetBox Enterprise behind an nginx Ingress, use `grpcs://<host>/diode`. See [Client Target](https://netboxlabs.com/docs/enterprise/helm/configuration/diode/#client-target).

## Policy
Worker policies are broken down into two subsections: `config` and `scope`. 

### Config
Config defines data for the whole scope and is optional overall.

| Parameter | Type | Required | Description |
|:---------:|:----:|:--------:|:-----------:|
| package | str | yes  |  custom python package that implements Backend Class  |
| schedule | cron format | no  |  If defined, it will execute scope following cron schedule time. If not defined, it will execute scope only once  |


### Scope
The scope can be defined as either a `list` or a `map`, allowing the user to parse it according to their preference.

### Sample
A sample policy including all parameters supported by the device discovery backend.
```yaml
orb:
  ...
  policies:
    worker:
      custom_policy:
        config:
          package: nbl_custom
          schedule: "* * * * *"
          custom_config: custom
        scope:
          custom: any
```

### Workers delivered by Fleet
Workers that Fleet delivers as bundles are installed under the agent's files root, `/opt/orb/files` by default. orb-worker loads them from the directory in `BUNDLES_ROOT_PATH`, which the image sets to `/opt/orb/files`. If you set `files_manager.root` to another directory, set `BUNDLES_ROOT_PATH` to the same one.

### Custom Workers
To specify required custom workers packages, use the environment variable `INSTALL_WORKERS_PATH`. Ensure that the required files are placed in the mounted volume (`/opt/orb`).

Mounted folder example:
```sh
/local/orb/
├── agent.yaml
├── workers.txt
├── my-worker/
└── nbl-custom-worker-1.0.2.tar.gz
```

Example `workers.txt`:
```txt
my-custom-wkr==0.1.2 # try install from pypi
nbl-custom-worker-1.0.2.tar.gz # try install from a tar.gz
./my-worker # try to install from a folder that contains project.toml
```