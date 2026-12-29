# CyberArk (CCP)

The Orb Agent can integrate with [CyberArk Privileged Access Manager (PAM)](https://www.cyberark.com/products/privileged-access-manager/) via the Central Credential Provider (CCP) to retrieve secrets at runtime. This feature allows you to reference accounts stored in CyberArk directly in your policy configurations without hardcoding sensitive values.

## Prerequisites

Before configuring the agent, the CyberArk administrator must provision:

1. An **AppID** record in the Vault representing the orb-agent instance.
2. **Authentication evidence** on the AppID: a matching certificate identity (CyberArk supports Issuer, Subject DN, or Subject Alternative Name — see the [CyberArk Application Authentication Methods documentation](https://docs.cyberark.com/credential-providers/latest/en/content/cp%20and%20ascp/application-authentication-methods-general.htm)), an IP allowlist of the agent hosts, an OS user, or a hostname.
3. **Safe access**: every Safe the agent will read from must grant the AppID the `Retrieve Accounts` permission.
4. **Account naming**: pick a consistent Object naming scheme so YAML placeholders are stable across rotations.

## Configuration

The CyberArk secrets manager is configured in the `secrets_manager` section of your Orb Agent configuration file:

```yaml
orb:
  secrets_manager:
    active: cyberark
    sources:
      cyberark:
        url: "https://ccp.corp.example.com"        # required — CCP server base URL, or the full endpoint URL (see below)
        app_id: "orb-agent"                        # required — provisioned in the Vault
        reason: "orb-agent policy resolution"      # optional — written to the CyberArk audit log on every fetch
        ca_bundle:   "/opt/orb/secrets/ccp-ca.pem" # optional — PEM CA chain for the CCP server cert
        client_cert: "/opt/orb/secrets/orb.crt"    # optional — client cert for mTLS to CCP
        client_key:  "/opt/orb/secrets/orb.key"    # optional — client key for mTLS to CCP
        timeout: 60                                # optional — HTTP timeout in seconds (default 60)
        schedule: "*/5 * * * *"                    # optional — cron format for polling interval
```

### Configuration Options

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `url` | string | Yes | Base URL of the CCP server, e.g. `https://ccp.corp.example.com`, to which the agent appends `/AIMWebService/api/Accounts`. A URL whose path already ends in `/api/Accounts` is used as the endpoint unchanged; see [CCP under another web service name](#ccp-under-another-web-service-name). A trailing slash is trimmed automatically. |
| `app_id` | string | Yes | CyberArk AppID provisioned for this agent. Used in every short-form lookup and as the default for qualified ones. |
| `reason` | string | No | Free-text reason written to the CyberArk audit log on every fetch. Increases audit fidelity at the cost of one log line per fetch (including polling re-fetches). |
| `ca_bundle` | string | No | Path to a PEM file containing the CA chain that signed the CCP server cert. Only needed when the CCP cert is not signed by a publicly-trusted CA. |
| `client_cert` / `client_key` | string | No (must be set together) | Paths to a client cert/key pair for mTLS to CCP. Required when the CyberArk admin authenticates this AppID by client certificate. |
| `skip_tls_verify` | bool | No | Disables peer-cert verification. Logged at WARN at startup. Lab / development only. |
| `timeout` | int | No | HTTP timeout in seconds (default `60`). |
| `schedule` | string | No | Cron expression for periodic polling of cached secrets. When omitted, a secret is read when a policy that references it is applied, and not checked again while it resolves. |

The following fields accept an environment-variable placeholder of the form `${VAR_NAME}`: `url`, `app_id`, `reason`, `ca_bundle`, `client_cert`, `client_key`. Placeholders are resolved at agent startup; an unset variable causes the agent to fail startup with a clear error.

### CCP under another web service name

`AIMWebService` is only the default name of the IIS application CCP is installed under. When your CCP uses another name, for example a separate application that requires client certificates, set `url` to the full endpoint URL instead of the base URL:

```yaml
orb:
  secrets_manager:
    active: cyberark
    sources:
      cyberark:
        url: "https://ccp.corp.example.com/AIMWebServiceCustom/api/Accounts"
        app_id: "orb-agent"
        client_cert: "/opt/orb/secrets/orb.crt"
        client_key:  "/opt/orb/secrets/orb.key"
```

Any URL whose path ends in `/api/Accounts`, compared case-insensitively, is used as the endpoint, minus any trailing slash. Any other URL, including one with a path prefix for a reverse proxy, gets `/AIMWebService/api/Accounts` appended. The agent logs the endpoint it resolved at startup.

A `url` can carry a user and a password, as `https://user:password@host`, which the agent sends as basic auth. In the lines the CyberArk secrets manager logs and the errors it returns, the user and the password are masked together as `********`, for example `https://********@ccp.corp.example.com/AIMWebService/api/Accounts`. A `url` written without `https://` or `http://` is refused at startup, and the error masks everything before its last `@`.

A lookup that fails with `HTTP 404 … without a CCP error body` most likely means the URL does not point at the CCP web service, for example a base URL on a server where CCP is installed under another name. A missing account is reported as `account not found`, with CCP's own error code.

## Authentication

CCP authenticates the *requesting application* (the orb-agent process), not a user. CyberArk supports several mechanisms; pick whichever fits your environment:

- **Client certificate (recommended for production)**: set `client_cert` and `client_key`, and have the CyberArk admin add a matching certificate-identity authenticator to the AppID. CyberArk supports matching by Issuer, Subject DN, or Subject Alternative Name (see the [Application Authentication Methods documentation](https://docs.cyberark.com/credential-providers/latest/en/content/cp%20and%20ascp/application-authentication-methods-general.htm) for the exact attribute names and how to provision each one). The agent has no preference between SAN and Subject — pick whichever matches the cert your PKI issues to orb-agent.
- **IP allowlist**: nothing on the agent side; the CyberArk admin allowlists the agent host's IP on the AppID.
- **OS user / hostname**: nothing on the agent side; rarely used cross-OS.

The agent does not eagerly authenticate at startup — the first secret fetch is what surfaces a 401/403, with the error visible in the policy-apply log.

## Usage

The Orb Agent supports four reference shapes. Use whichever is most concise for your environment. In any of these forms, `${secret://…}` may be used instead of `${cyberark://…}` — see [Provider-agnostic secret references](./secret_references.md).

> **Reserved characters.** The `/` character is reserved by the placeholder grammar and may not appear inside any AppID, Safe, Object, or Field name referenced from a placeholder. CyberArk itself permits a wider character set for these names; if your existing accounts use `/` in their identifiers, you must either rename them or open a follow-up issue requesting percent-escape (`%2F`) support.

### Short form

```
${cyberark://<Safe>/<Object>}
```

Uses the AppID from `sources.cyberark.app_id` and returns the `Content` field (the password). Example:

```
${cyberark://Lab-DB/cisco-svc-account}
```

### Short form with field selector

```
${cyberark://<Safe>/<Object>/<Field>}
```

Returns the named field instead of `Content`. Useful for `UserName`, `Address`, `Database`, etc.

```
${cyberark://Lab-DB/cisco-svc-account/UserName}
```

### Fully qualified

```
${cyberark://<AppID>//<Safe>/<Object>}
```

Overrides the configured AppID for this one placeholder. Useful when the same orb-agent instance fetches from multiple CyberArk tenants. The `//` separator marks the end of the AppID.

```
${cyberark://OtherTenant//Lab-DB/cisco-svc-account}
```

### Fully qualified with field selector

```
${cyberark://<AppID>//<Safe>/<Object>/<Field>}
```

```
${cyberark://OtherTenant//Lab-DB/cisco-svc-account/UserName}
```

### Example

```yaml
orb:
  policies:
    device_discovery:
      discovery_1:
        schedule: "0 * * * *"
        defaults:
          site: NY
        scope:
          - driver: ios
            hostname: 10.1.2.24
            username: "${cyberark://Lab-DB/cisco-svc-account/UserName}"
            password: "${cyberark://Lab-DB/cisco-svc-account}"
```

The Orb Agent will resolve the CyberArk references and use the actual values when the policy is applied.

## Secret Polling

If you configure the `schedule` parameter, the Orb Agent will periodically re-fetch every cached secret. When a value changes, the related policies are automatically updated. The change is logged at INFO as `Detected changed secret scheme=cyberark ref=<body>` so operators can confirm a rotation has propagated. If the Credential Provider answers that a secret can no longer be read (account deleted, AppID revoked or failing its authentication check, a missing or empty field), the agent stops the policies that use it, reports them failed, and re-applies them once a re-fetch succeeds. If it gives no answer (a network failure, a 5xx such as `APPAP282E` while the password is being changed, a 408 or 429, a 400 with `APPBC007E` or `APPAP007E` because it can't reach the Vault or its backend, or a 404 without its error body), the policies keep running with the value the agent holds; see [Rotation](README.md#rotation).

This is useful for credential rotation scenarios, where you want to update credentials in CyberArk without restarting the Orb Agent or manually updating policies.
