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

**Replacing copies behind the edge** lost one or two of about 3,000 requests in 3 of 7 runs (`503`). Section 11 has the reason.

Envoy counts as recovered only after 5 healthy seconds, so one that falls over again and again is restarted with growing pauses.

## 11. Later: no request lost in a change

Found on 2026-12-20 with three machines, ten replacements and 190,000 requests ([`core/e2e/change`](../core/e2e/change)), before anything was changed:

| Failed | Where and when | Reason | Now |
|---|---|---|---|
| 15, `503 no healthy upstream` | proxy and edge, always within 0.5 s of the moment when the **last** copy of the old version left the lists | its list was emptied while routes still named the version. This was also the open question of section 10 | the files are written in this order: copies, clusters, routes, listeners. Envoy confirms. Only then are the lists of versions emptied that no route names |
| 1, `No route to host` | plain TCP, 14 s after a copy had gone | the kernel remembers the way of a connection whose last packet is missing (30 s) or that was never answered (120 s). The copy is gone, the caller's port is free again, and whoever takes it is led the old way | 2 s and 5 s. From `TIME_WAIT` the kernel starts anew by itself |
| 67, no answer in 5 s | after a power cut | requests that were already on a connection to the machine | see "Second attempt" |

Besides, a copy now gets its signal 0.5 s after all nodes confirmed that it left the lists. What was sent just before that may still be on its way. A copy that was never ready, and a job, does not wait.

**Second attempt** (ports `http` and `grpc`, and the edge)

- **Any request** goes to another copy when it certainly did not begin: there was no connection, no byte of it was sent, or the program said so itself (HTTP/2 `REFUSED_STREAM` and the last number in `GOAWAY`).
- **`GET`, `HEAD` and `OPTIONS`** also when the connection broke before an answer began ([RFC 9110, 9.2.1](https://www.rfc-editor.org/rfc/rfc9110#section-9.2.1)). A program that changes something on `GET` is not safe behind any proxy or browser.
- **Nothing else is repeated**: no `POST`, `PUT` or `DELETE` and no gRPC call that was sent. An answer is never thrown away, whatever its status.
- **What that means for a caller:** when a machine loses its power, `POST`, `PUT`, `DELETE` and gRPC calls that it had already received fail. Nobody else can know whether the program did the work before the power went. So the caller decides: give each such call a key of its own that the program remembers, and send it again. Without such a key, ask first whether it happened.
- One more attempt, at another copy. So a program that is broken everywhere gets each request twice at most. (With two, all copies broken got 1.9 times the normal number of requests: the budget counts what is open at one moment, and does not hold back copies that fail within a millisecond.) Second attempts are at most a fifth of what is under way, but ten are always allowed. With three, reads failed while one copy of three broke all its connections.
- A connection whose other side acknowledges nothing for 3 s is broken (`TCP_USER_TIMEOUT`). A program that only takes long is not affected: its kernel answers.

**Copies that fail.** After 5 broken connections, 5 answers `502`–`504` (gRPC `UNAVAILABLE`), or 10 of any `5xx`, all in a row, a copy gets nothing for 10 s, then 20 s, up to a minute. Each proxy judges by itself. Failed connections and failed answers are counted together: counted apart, as Envoy can do (`split_external_local_origin_errors`), each new connection that works starts the count again, and a copy that takes requests and breaks was never found (894 of 42,351 requests failed in a minute). Never more than half of the copies of a version, so one that is alone always stays. Limit: of a gRPC answer the proxy judges only the head. An error that follows after a message has been sent does not count.

**Traces.** The header `traceparent` passes unchanged as long as tracing is off. With `Telemetry.alsoSend` the proxy adds its own step and sends spans over OTLP. The edge decides by the trace ID, so a stranger cannot switch it on; between programs the decision of the caller holds.

Plain `tcp` ports have none of this, because nobody can see there where a request ends.

**Measured** (three VMs, 2026-12-20, `core/e2e/change`): 12 replacements, 0 of 236,740 requests failed (before: 20 of 190,121). A machine without power: 51 of 36,581 failed (before 67), POST and gRPC calls that were under way, plain TCP lines, and a few reads when many connections gave up at once. One copy of three broken for a minute: 297 failed when it broke connections, 555 when it answered `503` (before 894 and 4,753); it got 616 requests instead of a third. All copies broken: ×1.52 the normal number of requests. Later build, 2026-12-21: 12 more replacements, 0 of 165,217 failed; a power cut 34 of 36,427, none of them a read.

Each protection taken out once (programs built without it): without the second attempt 364 reads failed while one copy broke its connections; without ejection that copy got 15,819 requests instead of 616 and 6,662 failed instead of 297; without `TCP_USER_TIMEOUT` 16 reads failed after a power cut, with it none. Not shown by any test: the retry budget (one second attempt already bounds an outage at twice) and the pause of 0.5 s before the signal (6 replacements, 0 of 158,426 failed without it). The write order and the shorter conntrack times are shown by the run before them (15 and 1 failures).

| Prior art | Take | Do differently |
|---|---|---|
| Kubernetes `1218fe6f`: `pkg/proxy/topology.go:40-129` (copies that end serve if no other is left), `pkg/kubelet/kuberuntime/kuberuntime_container.go:924` (`preStop` before the signal) | leave the lists first, then the signal | nodes confirm, so a fixed 0.5 s is enough; people write `preStop: sleep 15` there because nobody confirms |
| [AWS Load Balancer Controller, readiness gate](https://github.com/kubernetes-sigs/aws-load-balancer-controller/blob/6915c742d6a619402f0cded5e2942617fa300e1c/docs/deploy/pod_readiness_gate.md) | a new copy counts only when what sends requests knows it | we ask our own proxies |
| Istio `67e7fc44`: `pilot/pkg/networking/core/route/retry/retry.go:36-42` | another attempt goes to another host | one more attempt, Istio makes two. Istio also repeats on `unavailable` and `cancelled`, which a program may send after it changed something. We do not |
| Envoy v1.40.2: `source/common/router/router.cc`, `source/common/upstream/outlier_detection_impl.cc` | `reset-before-request`, retry budget, ejection with a share | |

## 12. A machine that loses its power

Found on 2026-12-22 with a router that speaks BGP ([`core/e2e/metal/bgp.sh`](../core/e2e/metal/bgp.sh), ten power cuts, 20 calls a second, callers that wait for 1 s). The router stopped sending callers to the dead machine after 0.90 to 0.99 s. But in 9 of 10 cuts, 1 to 4 calls that came later, to living machines, failed as well, the last one 2.4 s after the cut. The proxies there still sent to copies on the dead machine, for three reasons together:

| Reason | Before | Now |
|---|---|---|
| Our agents noticed late that the machine is silent | asked once a second, three misses: 2 to 3 s | the kernel of each other machine is asked five times a second, three misses: 0.6 to 0.8 s |
| The second attempt came too late for the caller | a new connection had 1 s | 0.3 s, then another copy gets the request |
| A request on a connection that was already open waits for the 3 s of `TCP_USER_TIMEOUT` | the same | the same for what was under way. Nothing new goes there once the machine is noticed |

**Who is asked, and what follows** (`pulse.rs`)

- **ICMP echo inside the tunnel.** The kernel answers it, not the agent, so a machine with too much to do is not taken for a dead one just when its copies are needed. Our own agent may also come late: what it did not ask, it does not count as missed, and answers wait in its socket.
- **What follows is small and is taken back at once.** New calls go to other copies as long as there are any. Nothing is stopped, moved or cut off, connections that are open stay, and the first answer brings the copies back. So a pause of the network of a second costs only that new calls take other ways.
- **Everything else keeps its 3 s**: what the core hears about who still sees a machine, and how long a copy that ends waits for others.
- **An agent from before**, or a firewall that lets no question in: a machine that never answered is not judged by this. If its agent goes on speaking while its kernel does not answer, it is not either.
- **Never most at once.** If more than half of the machines that answer fall quiet, and more than one, the fault is rather here: then nobody is taken out by this, and the 3 s rule goes on. And if no copy of a service is left, calls go to all of them, as before. Envoy does the same below a half (`healthy_panic_threshold`).

**What it costs.** Each machine asks each other one, so the questions of all together grow with the square of their number. What counts is one machine, and there it has a limit: beyond 300 others it asks less often, never more than 1,500 times a second. Measured on 2 virtual processors (amd64) with a tunnel in between, asking and answering together, as one machine has it:

| Other machines | Asked every | Noticed after | Questions a second | Of one processor | On the wire, each way |
|---|---|---|---|---|---|
| 100 | 0.2 s | 0.6–0.8 s | 500 | 3.8 % | 0.8 Mbit/s |
| 300 | 0.2 s | 0.6–0.8 s | 1,500 | 6.4 % | 2.5 Mbit/s |
| 500 | 0.4 s | 1.2–1.6 s | 1,250 | 3.3 % | 2.1 Mbit/s |
| 1,000 | 0.8 s | 2.4–3.2 s | 1,250 | 2.0 % | 2.1 Mbit/s |

The wire is calculated (106 bytes for each packet). All questions went to one machine there, and with many the kernel has more to do for each, so the share of the processor is a lower bound. From about 1,000 machines on this is no faster than the 3 s rule. A ring or a sample, as SWIM and Consul have it, costs the same for any number of machines, but then a word has to go round before the others know, and it is the word of somebody else. Here each machine judges only its own way, which is what its own calls take. That is worth it up to some hundred machines. Beyond that a sample would be the next step (planned).

**A machine with too much to do** (`pulse_real_load`, 60 s each, both ends on 2 processors): with 20 programs that only count, and with 4 more that fill the tunnel with packets, no single round was without an answer, and nobody was taken out. Our own round came up to 27 ms late. It is one virtual machine, so a host that stops a whole virtual machine for a second is not in it: then others go to other copies until it answers again.

**Why 0.3 s for a connection.** The kernel over there answers and not the program, so this is about the way. It is enough for machines on two continents. A first packet that gets lost is sent again by the kernel only after 1 s, so a second attempt at another copy is faster. A service with one copy gets two attempts of 0.3 s. A copy whose queue of new connections is full does not answer either, and then callers hear of it sooner than before.

**Measured** on 2026-12-22, ten power cuts on five virtual machines on one host, 20 short `GET` calls a second through a GoBGP router: no call failed that began after the router had the new way, with and without a core on the lost machine. Before this section it was 4, 2 and 3 calls in three cuts. In the 0.91 to 1.01 s until the router had it, 3 to 8 calls failed in each cut.

**What does not become better:** requests that were under way to the dead machine. `GET`, `HEAD` and `OPTIONS` are sent again after 3 s, others fail.

| Prior art | There | Here |
|---|---|---|
| Envoy `41dddb2e5244`, `api/envoy/config/cluster/v3/cluster.proto` | 5 s for a connection; nothing is repeated unless a route says so | 0.3 s, one second attempt |
| Envoy Gateway `37da7139567f`, `internal/xds/translator/{cluster,route}.go` | 10 s for a connection. Repeats only if somebody asks for it, then twice, at another host, on `connect-failure`, `refused-stream`, `unavailable`, `cancelled` and 503 | always once, and only what certainly did not begin or only reads |
| Contour `bca224743583`, `internal/envoy/v3/cluster.go` | 2 s | |
| Cilium `1741f0c35dde`, `operator/pkg/model/translation/envoy_cluster.go` | 5 s | |
| Istio `05a6394f4cd8`, `pilot/pkg/networking/core/route/retry/retry.go` | two more attempts | one, see section 11 |
| Linkerd `31388d49359e`, `charts/linkerd-control-plane/values.yaml` | 1 s to another machine, 0.1 s to the program beside it | 0.3 s for both |
| ingress-nginx `dbb11b92ddb7`, `internal/ingress/controller/config/config.go` | 5 s, three attempts, also when an answer does not come | |

| Cilium `1741f0c35dde`, `pkg/health/server/prober.go`, `pkg/backoff/backoff.go` | asks every machine, too, but every 10 s and more, growing with the logarithm of their number (`ClusterSizeDependantInterval`). For people, not for the way of calls | grows with their number beyond 300, because it steers calls |

In Kubernetes the copies of a dead machine leave the lists when the machine is `NotReady`, by default after 50 s (`394faac8532e`, `pkg/controller/nodelifecycle/config/v1alpha1/defaults.go`). Until then every proxy finds out by itself, with the limits above.
