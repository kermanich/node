# node, build 4: from one machine to many

Status: both stages built, 2026-12-20. Section 10 says what is different and what was measured. [`CUT4.md`](CUT4.md) lists what is missing.

**Follows:** [`node.md`](https://github.com/kermanich/design/blob/main/base-resources/node.md) and [`node-network.md`](https://github.com/kermanich/design/blob/main/base-resources/node-network.md). Those designs describe about 40,000 lines of code *(their estimate)*. This build takes the part without which three machines do not work together, and leaves the rest out by name.

## 1. Scope

| In | Out, for later |
|---|---|
| joining with a token and a person's yes; node key in the TPM where there is one | joining with a cloud's statement. Changing a node key: [`spec7.md`](spec7.md), section 6 |
| WireGuard between all nodes, one packet size per cell, tested at joining | exits with fixed addresses, links between cells, hourly tests per pair |
| network closed by default, rules on both ends | policies for outside names, comparison mode, eBPF |
| readiness from node to node, confirmed stop | subsets above 200 copies |
| lasting addresses for `StatefulService` | – |
| the host's firewall, with undo after 60 s | finding every foreign rule |
| `NodeService` with host access under a signed grant | trial nodes and waves for system images, our own system image |
| drain, return after a loss, proof that a copy is stopped | `stopSelf` with a watchdog, Redfish (the test uses the VM host's power switch behind the same interface) |

## 2. Two stages

**A. Three machines talk** (hours 2–5): joining, protocol version 2, tunnel, addresses, resolver, service addresses across nodes.
**B. They may not all talk** (hours 5–7): rules from `NetworkPolicy` and `uses`, host firewall, `NodeService`.

If A is not stable by hour 5, B is moved to the next build and the final test loses step 6. A half-closed network is worse than an honest open one, and `status` says which it is.

## 3. Addresses and ports

| | |
|---|---|
| Copies | `100.64.0.0/11`, a /24 per node |
| Lasting addresses | `100.104.0.0/13` |
| Service addresses | `100.112.0.0/14` |
| IPv6 | a private /48 per installation, from a hash of its name; each IPv6 address is the image of an IPv4 one ([`spec7.md`](spec7.md) section 5) |
| Resolver | `169.254.53.1` and `.2` on every node |
| WireGuard | 14600/udp |
| Core | 14610/tcp; between members 14611/tcp |
| Node to node, inside the tunnel | 14620/tcp |

Build 1 already uses these ranges, so nothing has to be renumbered. Joining is refused if one overlaps with a route of the machine, and the message names that route.

**Packet size:** the smallest node interface minus 80, at least 1280, stored once per cell. Never computed from an interface that we made ourselves.

## 4. Rules in the kernel

- The whole state is written to disk, checked, and loaded in one transaction. If that fails the old rules stay, and the node takes no new copies.
- Our nftables tables carry the flags `owner` and `persist`, so other programs cannot change or flush them.
- A copy starts only when its rules are loaded.
- Permission is checked twice: where a connection starts and where it arrives. A sender's address counts only if it came through the tunnel of the node it belongs to.
- A refused connection is answered at once. `kermanich why` names the missing `uses`.

**Risk, to be tried in the first hour:** Envoy that keeps the caller's address, together with these rules. If it does not work, HTTP calls carry the workload number in the node-to-node connection instead, and the program sees the node's address for now.

## 5. Loss and return

- A node is `silent` after 15 s and `lost` after 30 s, and only if none of three neighbours sees it. The core decides, not the node.
- **A node alone never stops its copies.** It keeps running what it has.
- On return it first takes its stop orders, removes copies that were replaced, and only then gets new ones.
- A copy with a lasting address starts elsewhere only with a proof from `node.md`. The address moves in the same step.
- The agent reports "stopped" only after reading from the kernel that the control group is empty and the devices are closed.

### What a node may say

Somebody may have taken over a node, so the core believes it only about itself.

| Statement | Counts only if |
|---|---|
| State, readiness, use of a copy | the copy belongs to this node |
| Address of a copy | it is in the node's own 256 addresses, or it is the lasting address of this copy |
| "I see that node" | this node was asked; one answer for each question |
| Tunnel key | it is a key, and no other node has it. The agent checks the first again |
| Numbers of requests | **not checked**: the caller's node counts, also for copies elsewhere. It can make a version look bad or good |

Before its key is known, a caller on 14610 has 5 s for TLS, 10 s for its first message, 64 KiB for each message, and 32 places for each address, 256 in all.

## 6. Certificates and tokens

The agent makes the key on the node, asks for a certificate for each copy, and renews at two thirds of its life, spread at random. Files are replaced in place. Tokens (`identity.tokens`) lie in the same folder, one file for each audience, and are replaced one by one (`core/spec4.md`, section 19). If renewal fails the old files stay and an alert goes out. The program is never stopped for it.

## 7. Tests

- Three VMs with a virtual TPM: join, wrong fingerprint, token used twice, token stolen and used first.
- Every pair of copies: allowed ones connect, all others are refused, over IPv4, IPv6, TCP, UDP and HTTP. The list of pairs is generated from the policy and tried for real.
- Packets with a false sender address, from a copy and from a node.
- Underlay with a packet size of 1,400: large requests work.
- A firewall program on the host flushes its rules: ours stay.
- Network cut in one direction only. Nobody is declared lost who is still seen.
- 200 replacements of copies on three nodes under 1,000 requests a second: no failed request.

## 8. Prior art

Read for the two designs, with file and commit in their section 11: Kubernetes' node lifecycle controller and nftables proxy, Cilium's WireGuard agent, the Linux sources of WireGuard and nftables at v6.12, youki's `container_kill.rs`. Used in this build:

| Source | Take | Do differently |
|---|---|---|
| cilium `c654121f`: `pkg/wireguard/agent/agent.go:415-515` | a peer is removed only after the whole list was read | `wg syncconf` with the whole list, then read back from the kernel |
| cilium `c654121f`: `pkg/mtu/mtu.go` | never below 1280 | one size for the cell, from the core; never from an interface of our own |
| Linux v6.12 `drivers/net/wireguard/allowedips.c:199` | an address belongs to one peer, so moving it is one step | – |
| Kubernetes `1218fe6f`: `pkg/proxy/nftables/proxier.go` | one transaction, maps instead of rule lists | the table has an owner, and one left without is replaced |
| Kubernetes v1.35.0 `66452049f3d6`: `cmd/kube-proxy/app/conntrack.go`, `pkg/proxy/apis/config/v1alpha1/defaults.go:81-86` | room for 32,768 connections per CPU and at least 131,072, with buckets for a quarter | a higher limit of somebody else stays; looked at every 10 s; an alert at 90 % |
| Kubernetes `1218fe6f`: `pkg/volume/util/atomic_writer.go` | files of a certificate change through one link | – |
| Kubernetes `1218fe6f`: `pkg/kubelet/token/token_manager.go:174` | renew early, with some chance in the time | at half of the life, as `identity.md` says |

## 9. Order of work and cut list

Two agents: one for joining, protocol and loss, one for the network. The simulated agent of `sdk/spec4.md` comes before any code on real machines.

**Cut first:** TPM (a key file, shown by `doctor`), IPv6 between nodes, `NodeService` host grants.
**Never cut:** one transaction for rules, the proof of a stop, the test of every pair.

Size: 10,000–12,000 lines including tests *(estimate)*. With the core's part, this is the build with the most unknowns.

## 10. As built

| Different from the text above | Why |
|---|---|
| Certificates are renewed at 40–50% of their life, not at two thirds | `identity.md` promises programs at least half |
| Neighbours ask each other every second on 14620 without TLS | the tunnel has already proven which node a packet comes from |
| A node is taken out of traffic by its neighbours after 3 s. The core's 15 and 30 s decide about its copies | calls should not wait for a decision about copies |
| Only answers rest on the connection. Packets of a permitted direction are looked up one by one | a permission that is taken back ends open connections at once |
| Lists travel as changes with a checksum on each one. If it does not fit, the node asks for the whole list | – |
| In a closed network, programs on a machine itself always reach the copies of that machine. Copies on other machines only with a rule for nodes | the agent's own checks come from there, and root on a machine can enter its copies anyway. Kubernetes leaves the same gap. An ordinary user of the machine gets through as well |
| Copies with host access get their own root file system, no user namespace, and exactly the folders, devices and capabilities of the grant | folders with the agent's own files are refused even under a grant |
| The host's firewall goes back to the last one that worked if the node loses the core within 60 s of a change | as planned, with the core as the witness |

Measured on three VMs with 3 GB each, on a computer that was busy with other builds:

| Test | Result |
|---|---|
| Joining: wrong core key, a route in the way, waiting for a person, the same key again | refused, refused with the route's name, waits, accepted |
| Every copy to every copy and service, TCP, UDP and HTTP, three random policies | 3,600 ways, none wrong, each refused at once |
| False sender addresses from a copy and from a node | none arrived; the same packets with a true address did |
| Another program runs `nft flush ruleset`; our routes are deleted | rules stay; routes are back within 4–10 s |
| A cable cut in one direction | the third node still sees it; calls go elsewhere |
| A node disappears, 1,000 requests a second | 10 of 20,000 failed, within 0.3 s |
| Underlay of 1,400 bytes on one node | 5 MB answers arrive; 1,320 bytes pass, 1,321 do not |
| 200 replacements on three nodes, 1,000 requests a second | 143,000 good, 0 failed |
| A copy with a lasting address on another node | serves again 0.25 s after the order |
| A firewall of the host after which no core can be reached | the old one is back after 61 s |
| `NodeService`: 4 kinds of access that work only with a grant, 8 things that stay closed, 9 orders that are refused | all as written |
| Certificates of 30 s: renewed after 15 s, also over a restart of the agent; courier away | certificate and key always fit; the old one stays, one alert, no restart |

Each rule was switched off once to see a test fail: asking the neighbours before a stop (208 of 6,000 connections failed), the check of both ends, unknown senders, a copy's own address, the owner of the table, old leaders, the packet size, the agent's own folders. A finding: on our links the kernel's own reverse path check drops false senders as well, so the test turns that check off first.

Later changes: a copy of another node gets calls only once the closed network's list knows its address (otherwise it would be called before the rules let the answer through). Changes that arrive together go into one kernel transaction (`changes.rs`): 95 of 100 copies stopped at once are gone after 8.7 s without a failed request.

When a node falls silent or loses its agent, the others keep in mind which of its copies were leaving or had gone, until its next list. A copy that came later is not taken for gone.

The kernel's table of connections was too small: 65,536 places on a machine with 3 GiB. An ended connection stays in it for two minutes, and one through Envoy takes two places, so 20,000 new connections a few times in a row filled it, and the kernel dropped packets of all new ones. The agent now makes room for 32,768 per CPU and at least 131,072, and says ALERT at 90 %. "A machine disappears" then passed 5 of 5 on a quiet Mac (6 to 10 of 20,000 failed, within 316 ms) with up to 79,728 places in use.

systemd's network service removes the route that refuses our addresses nobody has, when it starts again. The agent looks at this route every 10 s, as at the two into the tunnel. Tried with a restart of that service: the route had gone, and was back after 6 s.

Open: at a load of 50 on the Mac the same test failed three times (34 to 61 of 20,000, over 14 to 46 s) without a full table. Not explained. VMs that get no CPU are a guess.
