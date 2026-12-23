# kermanich node

The agent on each Linux machine. It runs containers, connects them over an encrypted network with rules per program, shifts traffic between versions, and looks after disks.

Part of [kermanich](https://github.com/kermanich), one control plane for a cluster and the cloud around it. **Early work: not ready for production.**

Programs keep running when the agent or the control plane is away. What each step leaves out is in [`CUT1.md`](CUT1.md), [`CUT2.md`](CUT2.md) and [`CUT4.md`](CUT4.md).

## Install

The [`sdk`](https://github.com/kermanich/sdk) repository has to be checked out next to this one.

Linux 6.12 or newer, x86-64 or ARM64, tested on Debian 13.

```sh
apt install crun cryptsetup-bin nftables conntrack iproute2 lvm2 thin-provisioning-tools e2fsprogs wireguard-tools
apt install tpm2-tools                         # only where the machine has a TPM (/dev/tpmrm0)
cargo build --release
tests/install.sh target/release     # as root: programs, systemd unit, example settings
```

| File | What |
|---|---|
| `/usr/local/bin/kermanich-node`, `kermanich-hold` | both must be in the same folder |
| `/etc/systemd/system/kermanich-node.service` | the agent, from [`dist/`](dist/kermanich-node.service) |
| `/etc/systemd/system/kermanich-copies.service` | stops all copies in order when the machine goes down, from [`dist/`](dist/kermanich-copies.service). Enable both |
| `/etc/kermanich/installation.yaml` | names the installation and this node. Must exist |
| `/etc/systemd/system/kermanich.slice` | the group of our own programs, which the kernel serves before any copy, from [`dist/`](dist/kermanich.slice) |
| `/etc/kermanich/node.yaml` | optional: [all settings](https://kermanich.github.io/docs/next/reference/settings#etc-kermanich-node-yaml) |
| `/run/kermanich/node.sock`, `courier.sock` | made by the core and the courier. The agent connects to them |
| `/var/lib/kermanich-node/scratch.img` | a file system for the scratch space of all copies. Its blocks are taken at once, by default a quarter of the free disk |
| `/var/lib/kermanich-node/edge-ca.pem` | certificate of the local CA, for browsers and `curl` |

`plainHttpRegistries: ["host.lima.internal:5555"]` allows pulling without TLS from these hosts only. Everything else stays HTTPS. Digests are always checked.

Private registries need a `Secret` with `registry`, see [`spec7.md`](spec7.md).

In the docs: [a further machine](https://kermanich.github.io/docs/next/operate/add-machine), [a lost TPM or mainboard](https://kermanich.github.io/docs/next/operate/lost-keys), [storage](https://kermanich.github.io/docs/next/operate/storage). What the machine was told when it joined is in `/var/lib/kermanich-node/joined`; the keys beside it never leave it.

## Tests

`cargo test` runs anywhere. `tests/vm.sh <folder with the built programs>` runs the rest as root in a VM that may break, and reboots it at the end.

`tests/real-disks.sh <program with the tests>` runs those that need a real LVM, as root in a fresh VM: power cuts while a program writes and snapshots come and go, killed commands, a damaged pool. Its first lines say how to get that program.

Several machines: `tests/many.sh` prepares each of them, then `OTHERS=<addresses> node-test-core many-talk` (or `many-closed`, `many-moves`) runs on the first. The random choices come from `SEED`, which is printed.


## Specs

[`spec1.md`](spec1.md) the thin whole · [`spec2.md`](spec2.md) traffic · [`spec4.md`](spec4.md) many machines · [`spec5.md`](spec5.md) services without a cloud · [`spec7.md`](spec7.md) registries, disks, NFS, IPv6, TPM · [`spec8.md`](spec8.md) microVMs (design only) · [`spec9-care.md`](spec9-care.md) hardware, updates, UPS

## Licence

Apache-2.0, see [`LICENSE`](LICENSE).
