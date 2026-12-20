# What build 4 of the node leaves out

Compared with [`spec4.md`](spec4.md). Section 10 there lists what was built differently.

| Left out | What happens instead |
|---|---|
| Node key in a TPM | a file that only root can read, `/var/lib/kermanich-node/tls.key` |
| IPv6, between nodes and in copies | switched off inside copies |
| Trying the packet size from node to node at joining | the size comes from the interface. A smaller one somewhere on the way is not noticed |
| A saved time, so that a machine without a clock battery can open the tunnel | `systemd-timesyncd` does this on Debian and Ubuntu. Elsewhere WireGuard refuses the machine until its clock is right |
| Tokens (`Identity.Token`) | only certificates |
| A program that does not read its renewed certificate | is not reported |
| `sidecar`, processes of the host, the runtime's socket for `NodeService` | only network, folders, devices and capabilities |
| Finding foreign rules on the host | a firewall that drops our packets shows only as "does not answer" |
| Subsets of targets above 200 copies | every node has every copy in its rules |
