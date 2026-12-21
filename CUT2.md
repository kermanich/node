# What build 2 of the node leaves out

Compared with [`spec2.md`](spec2.md). Section 10 there lists what was built differently.

| Left out | What happens instead |
|---|---|
| Failed `udp` flows | not reported (absent, not 0): a datagram without an answer is not an error. Refused `tcp` connections are counted |
| Separate memory limits for calls from outside and inside | separate listeners and connection limits in one Envoy with one memory limit |
| Envoy only where a program calls such a service | it runs as soon as the node has any `http` or `grpc` service in its list |
| Keeping numbers over a restart of the agent | 15 minutes in memory. A restart is a gap, and reported as one |

## Open: memory of the agent

The limit is 40 MiB with 30 copies at rest. On a machine that has just loaded its images the agent is above it, and the test `thirty` fails there.

Measured on one fresh VM, `crowd` (100 copies) and then `thirty`. The agent starts anew before each pair:

| | `MALLOC_ARENA_MAX=2` | without it |
|---|---|---|
| first run, the images are loaded | 61.6 MiB, then **53.2 MiB: fails** | not measured |
| later, with 100 copies | 34.0 and 37.0 MiB | 44.2 and 44.8 MiB |
| later, with 30 copies at rest | 30.3 and 31.0 MiB | 38.4 and 39.2 MiB |
| later, after 100 kills | 22.4 and 22.9 MiB | 23.3 and 24.1 MiB |

- The setting is in `dist/kermanich-node.service` and in the unit that `core` installs. It saves about 8 MiB: glibc otherwise gives many threads a pool of their own.
- About 20 MiB more stay after the first run. Loading and unpacking images is the likely reason, because nothing else differs, but nobody has looked inside. They are gone when the agent starts again.
- About 18 MiB of each number is the program file itself, in a debug build.
- On another VM the agent without the setting had 52.5 MiB although its images were there. Not explained.

### Found later: names of images parsed for every copy

At b6a80c6 `thirty` rose to 76–78 MiB at rest. The cause: since private registries, the agent parses the name of
each image of each copy with `oci-client`, which uses a regular expression. Every thread that parses while another
one does gets a cache of its own for that expression, and keeps it. glibc counted 63 MB of it in use, most of it
zeros. Now the name is parsed only for a copy that has logins.

`thirty`, at rest, one fresh VM each (`MALLOC_ARENA_MAX=2`, release build):

| Build | Agent at rest |
|---|---|
| 83259dd | 36.6 MiB |
| 7fb069b | 29.2 MiB |
| b6a80c6 | 76.6, 77.0, 63.5 MiB: **fails** |
| b6a80c6 with the images code of 7fb069b | 35.4 MiB |
| the current tree with this change | 37.4 MiB, passes |

Copies with logins still parse. Thirty such copies at once could add up to 2 MiB per thread again.
