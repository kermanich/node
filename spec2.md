# node, build 2: weighted traffic and honest numbers

Status: planned in detail, 2026-12-19. Corrected by `LESSONS1.md` before work starts.

Rollouts in [`core/spec2.md`](https://github.com/kermanich/core/blob/main/spec2.md) need two things from the node: a 5% step that is really 5%, and numbers that show whether the new version works.

## 1. Scope

**In:** Envoy between services for `http` and `grpc`, weights for `tcp` and `udp`, requests and errors per version, CPU and memory per copy, confirmed removal from traffic.
**Out:** long-term storage of metrics (5), tracing, several machines (4).

## 2. Traffic with weights

| Protocol | By | The weight applies to |
|---|---|---|
| `http`, `grpc` | Envoy on the caller's node | each request |
| `tcp`, `udp` | an nftables map with 128 slots per service | each new connection or flow, in steps of 0.8% |

- nftables sends connections for an `http` or `grpc` service address to Envoy. If Envoy is gone for more than 2 s, the rule falls back to the kernel map; connections continue without per-request balance, and the status says so.
- The same Envoy process serves `Route` and internal traffic, with separate listeners and limits, so that a flood from outside cannot take the memory of internal calls.
- Envoy picks the less busy of two random ready copies. If more than half of the copies are not ready, readiness is ignored.
- The copy sees the caller's address, as `service.md` promises. If that cannot be done within the build, it is cut and written down.
- Retries: only when no connection could be made, once, on another copy.
- Envoy only starts on nodes whose programs call such a service.

## 3. Changing weights

1. The core sends weights with a revision. 2. The node applies them to Envoy and the map. 3. The node answers with the revision it really uses, read back from both.

The rollout's hold time starts only after the last answer. A node that does not answer is named in the status.

## 4. Removing a copy

The node takes the copy out of Envoy and the map, waits until both confirm or 10 s pass, and only then sends the stop signal. Requests already running may finish within the grace period.

## 5. Numbers

| Number | Source | Interval |
|---|---|---|
| requests, errors, time by version | Envoy, pushed to the agent | 5 s |
| connections, failed connections by version | conntrack and nftables counters | 5 s |
| CPU, memory, pressure by copy | control groups | 15 s |
| restarts, exit codes, ready or not | holder | at once |

- An error is HTTP 5xx, a gRPC status that means a server fault, a reset, or a timeout. A 4xx counts separately.
- **A missing number is sent as missing, with the reason, and never as 0.** A version that gets no traffic reports "0 requests", which is something else.
- Each report names the agent's start time, so that a counter that begins again is not read as a drop.
- The agent keeps 15 minutes in memory. Nothing goes to the store's log.

## 6. When things fail

| Failure | Result |
|---|---|
| Envoy crashes | restarted within 1 s. After 2 s the kernel takes over |
| Envoy rejects an update | the old one stays, the rollout does not continue |
| Agent restarts | Envoy keeps its configuration. Numbers have a gap, marked as a gap |
| Core gone | weights stay as they are |

## 7. Prior art read

| Source | Take | Do differently |
|---|---|---|
| Kubernetes `1218fe6f`: `pkg/proxy/nftables/proxier.go`, `pkg/proxy/conntrack/cleanup.go` | maps, cleaning of UDP entries | weights per version |
| [Envoy: xDS protocol](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol) | accept and reject with version, order of updates so that nothing is dropped | one agent per node is the only source |

**Read before coding:** Envoy Gateway's and Istio's order of cluster and endpoint updates. Add file and commit.

## 8. Tests

- 100,000 requests with 5% weight: between 4.5% and 5.5% reach the new version. The same for 10,000 new TCP connections, between 4% and 6%.
- gRPC over one long connection: requests still spread.
- Killing Envoy under load: no more than 2 s of errors, then the kernel path works.
- 100 weight changes under 1,000 requests a second: no failed request.
- Every number in section 5 is compared with what the load generator and the test program counted.

## 9. Order of work and cut list

One agent, hours 0–5, then rollouts with the core. **Cut first:** caller's address through Envoy, UDP weights. **Never cut:** missing is not zero, weights read back, removal confirmed.

Size: 3,000–4,000 lines including tests *(estimate)*.
