# What build 2 of the node leaves out

Compared with [`spec2.md`](spec2.md). Section 10 there lists what was built differently.

| Left out | What happens instead |
|---|---|
| Failed `udp` flows | not reported (absent, not 0): a datagram without an answer is not an error. Refused `tcp` connections are counted |
| Separate memory limits for calls from outside and inside | separate listeners and connection limits in one Envoy with one memory limit |
| Envoy only where a program calls such a service | it runs as soon as the node has any `http` or `grpc` service in its list |
| Keeping numbers over a restart of the agent | 15 minutes in memory. A restart is a gap, and reported as one |

## Open: memory of the agent

The limit is 40 MiB with 30 copies at rest. After a start the agent takes 28 to 32 MiB. After 100 copies came and went it keeps 54 MiB, and the test `thirty` fails if it runs after `crowd`.

The reason is glibc: it gives many threads a pool of their own and rarely returns them. Measured on one VM, the same agent:

| | usual | `MALLOC_ARENA_MAX=2` |
|---|---|---|
| with 100 copies, twice | 55.4 and 59.0 MiB | 41.3 and 41.8 MiB |
| with 30 copies afterwards | 52.5 MiB, test fails | 33.3 MiB, test passes |
| after 100 kills | not reached | 23.6 MiB |
| 95 copies stopped, seconds | 8.8 and 5.8 | 10.4 and 6.0 |

Proposal: `Environment=MALLOC_ARENA_MAX=2` in `dist/kermanich-node.service`. Not done, because it came after the last time for changes.
