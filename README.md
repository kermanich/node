# kermanich node

The agent that runs containers, networks and disks on each Linux machine. Part of [kermanich](https://github.com/kermanich/design/blob/main/IDEA.md), a planned replacement for Kubernetes and Terraform Enterprise.

Build 1 works on one Linux machine: see [Install](#install). What it leaves out is in [`CUT1.md`](CUT1.md). The specs say what each 8-hour build will produce. Numbers count builds of the whole system, so some are missing here.

- [`spec1.md`](spec1.md): build 1
- [`spec2.md`](spec2.md): build 2
- [`spec4.md`](spec4.md): build 4
- [`spec5.md`](spec5.md): build 5

## Install

Linux 6.12 or newer, x86-64 or ARM64, tested on Debian 13.

```sh
apt install crun nftables conntrack iproute2 lvm2 thin-provisioning-tools e2fsprogs
cargo build --release
tests/install.sh target/release     # as root: programs, systemd unit, example settings
```

| File | What |
|---|---|
| `/usr/local/bin/kermanich-node`, `kermanich-hold` | both must be in the same folder |
| `/etc/systemd/system/kermanich-node.service` | the agent, from [`dist/`](dist/kermanich-node.service) |
| `/etc/systemd/system/kermanich-copies.service` | stops all copies in order when the machine goes down, from [`dist/`](dist/kermanich-copies.service). Enable both |
| `/etc/kermanich/installation.yaml` | names the installation and this node. Must exist |
| `/etc/kermanich/node.yaml` | optional: `volumeGroup`, `plainHttpRegistries`, `envoyImage` |
| `/run/kermanich/node.sock`, `courier.sock` | made by the core and the courier. The agent connects to them |
| `/var/lib/kermanich-node/edge-ca.pem` | certificate of the local CA, for browsers and `curl` |

`plainHttpRegistries: ["host.lima.internal:5555"]` allows pulling without TLS from these hosts only. Everything else stays HTTPS. Digests are always checked.

## Tests

`cargo test` runs anywhere. `tests/vm.sh <folder with the built programs>` runs the rest as root in a VM that may break, and reboots it at the end.

Licence: Apache-2.0.
