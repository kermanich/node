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
| A limit on what a program logs | four files of 16 MiB for each container, on the disk of the machine and outside of the scratch space |
| Removing `low` copies, then large ones, when the disk is full | only unused images are removed. Running copies go on, new ones wait |
| What an `exec` leaves in the background | if its shell ends first, it falls to process 1 of the container and is killed there. Postgres restarts its database after that. Everything that still has its shell is ended from the children up, so that process 1 sees nothing |
| zstd layers made of several data frames | refused with a clear message. gzip and normal zstd work |
| Random spread of restart times | 1, 2, 4 … 60 s exactly |

Different from the spec: an address rests 10 minutes before it is used again, unless every other one is in use or resting. Then the one that rested longest is taken.
