# What build 4 of the node leaves out

Compared with [`spec4.md`](spec4.md). Section 10 there lists what was built differently.

| Left out | What happens instead |
|---|---|
| Node key in a TPM | built since, see [`spec7.md`](spec7.md), section 6. The key is sealed by the TPM and used outside of it |
| IPv6 to the outside, AAAA answers, ports that Envoy serves over IPv6 | copies, services and tunnels have IPv6 inside the installation ([`spec7.md`](spec7.md) section 5). Copies reach the outside over IPv4 only |
| Trying the packet size from node to node at joining | the size comes from the interface. A smaller one somewhere on the way is not noticed |
| A saved time, so that a machine without a clock battery can open the tunnel | `systemd-timesyncd` does this on Debian and Ubuntu. Elsewhere WireGuard refuses the machine until its clock is right |
| A reserve of tokens for a day without signing | a token lives an hour, and the old file stays |
| A program that does not read its renewed certificate | is not reported |
| `sidecar`, processes of the host, the runtime's socket for `NodeService` | only network, folders, devices and capabilities |
| Finding foreign rules on the host | a firewall that drops our packets shows only as "does not answer" |
| Subsets of targets above 200 copies | every node has every copy in its rules |
| A limit for connections that fits each machine | 32,768 per CPU, at least 131,072; a higher one set by hand stays. At 90 % the agent writes ALERT, nobody is told otherwise |

Open: at a load of 50 on the Mac the test "a machine disappears" failed for a reason that is not found. See the end of `spec4.md`.

Open: `many-closed` once had 1 failure in 900 allowed ways (an HTTP call to a service from node 3 timed out) while other tests ran on the same Mac. Repeated afterwards without a failure. Not explained.

Not tried: a hijacked node that lies about numbers of requests. The core cannot check them (see "What a node may say" in `spec4.md`).
