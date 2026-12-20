# What build 2 of the node leaves out

Compared with [`spec2.md`](spec2.md). Section 10 there lists what was built differently.

| Left out | What happens instead |
|---|---|
| Failed `udp` flows | not reported (absent, not 0): a datagram without an answer is not an error. Refused `tcp` connections are counted |
| Separate memory limits for calls from outside and inside | separate listeners and connection limits in one Envoy with one memory limit |
| Envoy only where a program calls such a service | it runs as soon as the node has any `http` or `grpc` service in its list |
| Keeping numbers over a restart of the agent | 15 minutes in memory. A restart is a gap, and reported as one |
