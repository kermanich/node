# node, build 2: weighted traffic and honest numbers

Status: built, 2026-12-20. Section 10 says what is different and what was measured. [`CUT2.md`](CUT2.md) lists what is missing.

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

| Istio [`67e7fc44`](https://github.com/istio/istio/blob/67e7fc44a74e83b6564cd88be147ae613cd31d29/pilot/pkg/xds/ads.go#L559): `pilot/pkg/xds/ads.go:559` (`PushOrder`) | clusters, endpoints, listeners, then routes | old clusters are removed only after the routes that named them are confirmed |
| Envoy Gateway `01556dfc`: `internal/xds/cache/snapshotcache.go:231` | it leaves the order to go-control-plane's cache for one combined stream | files instead of a stream: Envoy can start again while the agent is down |

## 8. Tests

- 100,000 requests with 5% weight: between 4.5% and 5.5% reach the new version. The same for 10,000 new TCP connections, between 4% and 6%.
- gRPC over one long connection: requests still spread.
- Killing Envoy under load: no more than 2 s of errors, then the kernel path works.
- 100 weight changes under 1,000 requests a second: no failed request.
- Every number in section 5 is compared with what the load generator and the test program counted.

## 9. Order of work and cut list

One agent, hours 0–5, then rollouts with the core. **Cut first:** caller's address through Envoy, UDP weights. **Never cut:** missing is not zero, weights read back, removal confirmed.

Size: 3,000–4,000 lines including tests *(estimate)*.

## 10. As built

| Different from the text above | Why |
|---|---|
| The proxy's readiness rule is all or nothing: not-ready copies get requests only if none is ready. Section 2 said "more than half" | half of the copies being down is when a wrong target costs most |
| A program on the machine itself (not in a copy) appears to the called copy as `100.64.N.0` | Envoy needs an address that is not its own for the way back |
| If Envoy refuses a list, the node goes back to the previous one in the kernel as well, and answers `ServicesRefused` | otherwise both would use different weights |
| After a fault the kernel leads until Envoy has been healthy for 30 s without a break | otherwise it would change back and forth |
| A new version of the proxy's own settings replaces the running Envoy. Calls use the kernel for about 20 s, and connections from outside (`Route`) are interrupted | one Envoy per node, with one address |
| HTTP counts are complete about 5 s after a request ended | that is how often Envoy hands them out |
| UDP numbers count flows: a sender's port that is used again within the kernel's timeout is the same flow | there is nothing else to count |

Measured in a VM with 6 shared CPUs and 3 GB, `node-test-core weights proxy-dies weight-changes`:

| Test | Result |
|---|---|
| 5% of 100,000 HTTP requests | 5.02–5.06% |
| 5% of 10,000 TCP connections | 4.69–5.05% |
| 5% of UDP flows; of gRPC calls on one connection | 4.5–4.8%; 4.9–5.1% |
| Envoy killed, 500 requests a second | 157–169 of 10,000 failed, all within 0.34 s |
| The same, from 50 ports that are used again and again | 150 failed, all within 0.24 s |
| Envoy frozen | 0 failed, the kernel leads after 2.4 s |
| 100 weight changes, 1,000 requests a second | 0 failed; a change takes 0.18 s, the slowest 0.36 s |
| Reported numbers against client and programs | equal |

A connection that the dead Envoy refused stays in the kernel's table for 10 s, with the way to Envoy. A caller that takes the same port again was led there again: once a request failed 3.6 s after the kill. So the agent removes refused and unanswered connections to Envoy from the table, after the kernel's rules lead past it (Linux v6.12, `net/netfilter/nf_conntrack_proto_tcp.c:996-1029`). It does not do this for every copy that stops, because each time costs a walk through the whole table: 20 replacements took 15 s instead of 8. Not tried: the same test with only this rule switched off.

**Open: replacing copies behind the edge.** `rolling` replaces 20 copies under 200 requests a second. Most runs lose nothing, but on 2026-12-20 one or two of about 3,000 requests through the edge got a 503 in 3 of 7 runs on a freshly started VM. Calls to the service address never failed. The reason is not found. A guess: a request that is under way when the copy ends. The edge repeats only requests that were never sent.

Envoy counts as recovered only after 5 healthy seconds, so one that falls over again and again is restarted with growing pauses.
