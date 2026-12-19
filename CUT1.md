# What build 1 of the node leaves out

Compared with [`spec1.md`](spec1.md).

| Left out | What happens instead |
|---|---|
| `grpc` checks | the node protocol has no such check. `tcp` or `exec` work |
| IPv6 | switched off inside copies |
| LUKS for volumes | volumes are not encrypted |
| `port-forward` | – |
| Registry credentials | only public images, or a registry without login |
| Closed by default | every copy can reach every other one, and the ports that the machine itself opens. Policy comes in build 4 |
| Limit on scratch space on disk | `bytes` counts only for scratch space in memory. A copy can fill the disk |
| Removing `low` copies, then large ones, when the disk is full | only unused images are removed. Running copies go on, new ones wait |
| Size of a terminal in `exec` | fixed at 24 × 80 |
| zstd layers made of several data frames | refused with a clear message. gzip and normal zstd work |
| Random spread of restart times | 1, 2, 4 … 60 s exactly |

Different from the spec: an address rests 10 minutes before it is used again, unless every other one is in use or resting. Then the one that rested longest is taken.
