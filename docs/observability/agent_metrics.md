# The agent's own metrics

Next to the metrics its backends collect, the agent exports OTLP metrics about itself: whether it is up, what its OTLP bridge dropped, and the state of the backend that runs each telemetry policy. Nothing has to be configured. They leave through the OTLP bridge, which only the `fleet` config manager runs, so an agent under another one exports none of these.

## Metrics

| Metric | Type | Labels | Meaning |
|--------|------|--------|---------|
| `orb_agent_up` | gauge | `version` | 1 while the agent runs and is connected. It is never 0 (see below) |
| `orb_agent_otlp_bridge_dropped_total` | counter | `signal`, `reason` | Exports and data points the agent's OTLP bridge dropped, since the agent started |
| `orb_agent_backend_up` | gauge | `backend` | 1 when the backend that runs the policy is running, 0 when it is not |
| `orb_agent_backend_restarts_total` | counter | `backend` | Times the agent restarted the backend that runs the policy, since the agent started |

The first two are about the agent. The last two are sent once for each policy of `pktvisor`, `snmp_telemetry` and `gnmi_telemetry`, so two policies on one backend each have the backend's state and restarts. Discovery policies have none.

`signal` and `reason` take these values together:

| `signal` | `reason` | What was dropped |
|----------|----------|------------------|
| `metrics`, `logs` | `too_large` | An export, or a single data point, that is too large to send |
| `metrics`, `logs` | `publish_failed` | A message that was refused, or that still failed after its retries |
| `logs`, `traces` | `no_pipeline` | Traces, and logs that are not Diode data unless `send_agent_logs` is on: the bridge does not publish them |

## When they are sent

- Every 60 seconds, whatever the backends send, and once when the agent connects if the last sample is 60 seconds old or more.
- Each series is sent every time, also when its value is 0. The drop counter starts at 0 for every pair in the table above, so the first drop shows as an increase.
- While the agent has no connection it sends none, and does not send the missed ones later.

## Reading them

- **An agent that is down sends nothing.** `orb_agent_up` never goes to 0: look for its absence, for example with `absent_over_time(orb_agent_up[5m])` and a matcher for the agent. An agent that runs but cannot connect looks the same.
- **An upgrade changes `version`**, so for a few minutes after it both the old and the new series can match a query. Count agents by their id, not by series.
- **A backend's state is what the agent's health check last found**, which runs every 10 seconds. A backend that runs but does not answer its API reads as 0. One that has just started has no `orb_agent_backend_up` until its first check.
- **Counters start again from 0 when the agent restarts**, which `rate` and `increase` allow for.

## How they are exported

The metrics are OTLP, under a resource of their own whose `service.name` is `orb-agent`. The agent-wide ones are in the scopes `orb-agent` and `orb-agent/otlpbridge`, which name no policy. The per-policy ones are in one `orb-agent/backends` scope for each policy, which carries the policy in `orb.policy.name`, `orb.policy_id` and `orb.backend`, as the scopes of the policy's own metrics do. The labels in the tables are datapoint attributes.
