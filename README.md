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
| `/etc/kermanich/node.yaml` | optional: `volumeGroup`, `plainHttpRegistries`, `envoyImage`, `address` (how other nodes reach this one; the default is the address of the default route). `reserve: {cpu: 500m, memory: 2Gi}`: what the machine keeps for itself instead of our guess. `scratch: 40Gi`: the part of the disk for scratch space of copies, 0 for no limit. `programs: false`: this machine joins without taking copies. `volumesPromise: 1.5`: how much more may be promised to volumes than the disk has, 1 without it. `edgeConnections: 4000`: connections from outside at once, for each port |
| `/run/kermanich/node.sock`, `courier.sock` | made by the core and the courier. The agent connects to them |
| `/var/lib/kermanich-node/scratch.img` | a file system for the scratch space of all copies. Its blocks are taken at once, by default a quarter of the free disk |
| `/var/lib/kermanich-node/edge-ca.pem` | certificate of the local CA, for browsers and `curl` |

`plainHttpRegistries: ["host.lima.internal:5555"]` allows pulling without TLS from these hosts only. Everything else stays HTTPS. Digests are always checked.

Private registries need a `Secret` with `registry`, see [`spec7.md`](spec7.md).

### A further machine

```sh
kermanich node add n2                  # on a machine of the core: prints a token
kermanich-node join kj1.…              # on the new one, as root, without /etc/kermanich/installation.yaml
kermanich node accept n2 <fingerprint> # the two fingerprints have to be the same
systemctl enable --now kermanich-node kermanich-copies
```

The new machine has to reach 14610/tcp of the core and 14600/udp of every other node. Joining is refused if one of its routes overlaps with `100.64.0.0/11`, `100.104.0.0/13` or `100.112.0.0/14`, or if its packets are too small. What it was told is in `/var/lib/kermanich-node/joined`; the keys beside it never leave the machine.

With a TPM the keys of the node lie on its disk only in sealed form (`tpm: off` in `node.yaml` ends that). **After a new mainboard or a cleared TPM** the programs run on, and closed disks and secrets wait for new keys: `kermanich node replace-key <name>` where the core is, and `kermanich-node new-keys <token>` on the machine. What this protects and what not: [`spec7.md`](spec7.md), section 6.

## Tests

`cargo test` runs anywhere. `tests/vm.sh <folder with the built programs>` runs the rest as root in a VM that may break, and reboots it at the end.

Several machines: `tests/many.sh` prepares each of them, then `OTHERS=<addresses> node-test-core many-talk` (or `many-closed`, `many-moves`) runs on the first. The random choices come from `SEED`, which is printed.


## Specs

[`spec1.md`](spec1.md) the thin whole · [`spec2.md`](spec2.md) traffic · [`spec4.md`](spec4.md) many machines · [`spec5.md`](spec5.md) services without a cloud · [`spec7.md`](spec7.md) registries, disks, NFS, IPv6, TPM · [`spec8.md`](spec8.md) microVMs (design only) · [`spec9-care.md`](spec9-care.md) hardware, updates, UPS

## Licence

Apache-2.0, see [`LICENSE`](LICENSE).
