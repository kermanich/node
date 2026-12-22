# `isolation: strong`: copies in microVMs

Status: **design, 2026-12-22. Nothing of this is built or tried.** Firecracker needs KVM, and no machine with KVM was there. Section 11 says what has to be tried first, because it can still change this text. Numbers marked *(estimate)* are not measured.

What was agreed before is in [`pod.md`](https://github.com/kermanich/design/blob/main/base-resources/pod.md), section 6: `strong` gives a copy its own kernel in a Firecracker microVM, and a plan fails if no node can do it. It is never weakened without a word.

## 1. In short

```yaml
kind: Service
name: runs-code-of-customers
spec:
  pod:
    isolation: strong          # the only new line
    containers: {main: {image: "…", resources: {memory: 256Mi}}}
```

- **One microVM per copy.** All its containers are in it. Nothing is shared between copies.
- **The machine sees the same things as before:** one control group, one network link with the same address, one holder. So network rules, load balancing, the edge, HTTP checks, metrics per copy and the proof that a copy is gone stay as they are.
- **What changes is below the holder:** it starts Firecracker instead of `crun`, and a small program inside starts the containers.
- **What it protects against:** a bug in the Linux kernel that a program uses to leave its container. It does not protect against bugs in the processor without further settings (section 8), and it changes nothing about what a copy may reach over the network.

## 2. Which program runs the VM

| | Firecracker 1.19 | Cloud Hypervisor 55 | libkrun through `crun` |
|---|---|---|---|
| Devices that the guest can attack | few: disk, network, vsock, random numbers, memory | more: also shared folders, hotplug of all kinds, passthrough | shared folders and sockets of the host pass through the VMM |
| Comes with its own jail | `jailer`: own user, `chroot`, namespaces; `seccomp` by default | `seccomp` | none. Its documents say that the guest can reach whatever the VMM process can, and leave the jail to the user |
| Shared folders with the host | no | `virtio-fs` | `virtio-fs` |
| Licence | Apache-2.0 | Apache-2.0 and BSD-3 | Apache-2.0 |
| Work for us | most: disks instead of folders, and a program inside | less | least: `crun` already has it as an option |

**Decision: Firecracker,** as agreed. The reason to have `strong` at all is a small surface, and there it is ahead. libkrun would fit behind our trait `Runtime` almost without work, but `virtio-fs` gives the guest a file server in the host to attack. If Firecracker turns out not to work on Debian's kernel (section 11), Cloud Hypervisor is the next to look at: most of this design would stay.

Kata Containers is a complete solution of the same kind, but it brings its own agent, runtime and configuration for five hypervisors, and expects containerd. We read it and do not run it.

## 3. The parts

```
machine                                        microVM
kermanich-node ── hold.sock ── kermanich-hold ─ vsock ─ kermanich-guest (process 1)
                                 │                        └─ crun ─ containers
                                 └─ jailer → firecracker
```

- **The holder keeps its job.** `Supervisor` in `hold/src/supervise.rs` decides about start, restart, stop order, time limits and the end of a job. It stays on the machine, with its tests. What is inside the VM is under the control of whoever broke the program, so it must not hold the facts that the core trusts.
- **`kermanich-guest`** is new: one static Rust program that carries out orders and reports what happened. It decides nothing. It mounts the disks, writes files, sets the address, runs `crun`, passes on output, and reports exit codes.
- **`crun` inside, with the same bundle as today:** read-only root, no capabilities, `seccomp`, user namespace. A copy with `strong` must not be weaker inside than one with `standard`, and `bundle.rs` stays the only place that decides this.
- **The trait changes.** `Runtime::run` gives a process ID of the machine today, and the holder waits for it with `waitpid`. That does not fit. It becomes: `launch(i)`, `signal(i, n)`, `kill(i)`, and events `ended(i, code, out_of_memory)` that arrive on a file descriptor. `Crun` gets the same form, so the holder has one loop and not two.

**What the two say to each other:** JSON lines over vsock, like `Plan` and `Order` today, with a version in the first message. Output of programs and sessions go over connections of their own. From the guest, everything is untrusted input: a line has a maximum length, unknown words end the connection, and names are taken from the plan and never from the guest.

## 4. The disks

Firecracker has no shared folders, only disks. Each disk is a file or a block device of the machine.

| In the copy | Disk | Notes |
|---|---|---|
| Image | one read-only EROFS file per image, shared by all copies | [`node.md`](https://github.com/kermanich/design/blob/main/base-resources/node.md) wants this for all copies anyway. Made from the unpacked layers when the first `strong` copy needs it, with `mkfs.erofs` (Debian, 1.8.6). Until `standard` uses it too, such an image takes its room twice |
| Upper layer, scratch, `/tmp` | one sparse file, `ext4`, made new at each start | its size is the copy's `disk` limit, so the limit is exact |
| `Volume` | the opened LUKS device | see below |
| Secrets, identity, config files | **none.** They go over vsock into a `tmpfs` of the guest | never on a disk, as today |

**Volumes need a rule that does not exist yet.** Today the machine mounts the `ext4` of a volume, and programs only see files. With `strong` the guest gets the raw device, and can write whatever it wants where the file system's own structures are. The kernel does not promise to survive a file system that somebody made on purpose. So:

> A volume that a `strong` copy has used is never mounted by the kernel of a machine again.

- The volume keeps this as a mark, set before the first such start and never removed by itself: `spec.isolation: strong` on the `Volume`, set by the plan.
- **Going back to `standard` is refused** while the workload uses such a volume. The way is a new volume and a copy of the files, made by a `strong` copy.
- A volume from before can move to `strong`: until then the machine has written its file system.
- Growing: LVM and LUKS on the machine, `resize2fs` in the guest. Checking a file system also happens in the guest.
- Snapshots stay on the machine, because LVM does not look into it. To have the file system quiet, the guest freezes it (`FIFREEZE`) on an order with a time limit, instead of the machine. A new volume from a snapshot has the same mark.
- How full a volume is, the guest reports. A false number harms only its own workload. The size of the pool is measured on the machine as before.

**`cache_type: Writeback` on every volume.** Firecracker's default is `Unsafe`: the guest is not told that it can flush, and `fsync` of a database promises something that is not true. A power cut would then lose confirmed writes. It is set for volumes, checked by reading the configuration back from Firecracker before the start, and tested with a power cut. Scratch may stay `Unsafe`, because it is new at each start.

Volumes with `mode: shared` (NFS) are refused with `strong`. `pod.md` had the idea that the guest mounts them. Then the copy needs a way to the server over the network, and with `sec=sys` root in the guest can be any user there. That is weaker than today, so it needs its own design.

## 5. The network

The link of a copy stays: `veth` with the end `kc<slot>` on the machine and `eth0` in the copy's namespace, with the same addresses, routes and rules. In the namespace there is a second device, a TAP for Firecracker. Two `tc` rules pass every packet from `eth0` to the TAP and back. Kata does the same and calls it TC filter.

- `connect()` in `net.rs` and all `nftables` rules stay. The guest gets the hardware address and the IP addresses that `eth0` has today, set by `kermanich-guest` and not by DHCP.
- Firecracker filters nothing, and says so. Our rules are on the machine's end of the link, where the guest cannot reach them. The sender address is checked there already.
- The TAP could also take the place of the `veth`. That saves one step per packet. The simple way comes first and is measured.
- Firecracker's own metadata service (MMDS) is not configured.
- The machine and the guest talk only over vsock, never over the network.

## 6. Memory and CPU

- **Memory of the VM** = the limits of all containers, and a fixed amount for the guest's kernel and program. **On top of that** comes Firecracker itself: up to 5 MiB by its own specification, for one CPU and 128 MiB. `pod.md` estimates 40–70 MiB for everything. The scheduler counts it, and the plan shows it. The number is measured first (section 11).
- Each container has its limit in the guest, by the same control group settings as today. So "out of memory" hits that container only, and the status names it. The control group on the machine is the outer wall for the whole VM, with `memory.swap.max = 0`: the memory of the guest holds secrets.
- **Memory that a guest gives back** returns to the machine through the balloon device with free page reporting. Without it a VM only grows.
- **CPU:** the number of virtual CPUs is fixed at the start: `cpuMax` rounded up, or without it the CPUs of the machine up to a limit. The share is set on the machine by `cpu.weight` and `cpu.max`, as today. So CPU can be changed in place, up to that number.
- **Memory in place:** more memory would need `virtio-mem`, prepared at the start. In the first version a change of memory makes a new copy, and the plan says so.

## 7. Life of a copy

**Start:** as in [`spec1.md`](spec1.md), section 5. Instead of mounting an overlay, the disks are prepared. The holder starts `jailer`, which gives Firecracker its own user (the first ID of the copy's range), a `chroot` with only its disks in it, the copy's control group and its network namespace. Then the holder hands over files and orders over vsock.

**Stop:** the same order as today, by signals through the guest. At the end the guest unmounts the volumes and says so. Then the holder kills Firecracker. It does not wait for a clean shutdown of the guest, because nothing is left there.

**Gone** means what it means now: the copy's control group on the machine is empty. With the VMM dead nothing can write to a volume any more. `StatefulService` can rely on it as before, and without trusting the guest.

| What happens | Result |
|---|---|
| A program crashes | the guest reports it, and the holder starts it again after its pause |
| The guest's kernel crashes, or Firecracker ends | counts as a crash of the whole copy: new VM, empty scratch |
| The guest does not answer for 30 s | the same, with the reason in the status. Firecracker's own documents advise such a watchdog |
| The holder dies | the VM is killed and started again, as with containers today |
| The agent is stopped or upgraded | VMs go on. The agent finds the holders again |
| `/dev/kvm` is gone after a reboot | the copy does not start and says why. It is never started as `standard` |
| The guest sends nonsense | the connection ends and the VM counts as crashed |

**`exec`, exec checks and terminals** go over vsock and `crun exec` in the guest. **HTTP, TCP and gRPC checks** go over the network as before. **Identity files** are renewed over vsock, with the same change in one step.

## 8. The machine

A node says in its hello that it can do this (`microvm` in `features`, like `encrypted-volumes`). It says so only if all of this is true:

- `/dev/kvm` opens, and a small test VM starts and answers. A device that exists proves little inside a rented VM.
- Firecracker, `jailer` and the guest's kernel are there, with the digests of our release.
- No swap on disk, no kernel samepage merging (KSM), and nested virtualisation off (`kvm_intel.nested=0`, `kvm_amd.nested=0`).

**Hyper-threading is a decision for a person.** Firecracker advises switching it off where tenants must not learn from each other, because two threads of one core share caches. That can cost a good part of the machine's speed. The node reports the state, `doctor` names it, and `strong` works either way. The documents must not promise protection from such attacks while it is on.

**Kernel of the machine:** Firecracker is tested with 5.10, 6.1 and 6.18. Debian 13 has 6.12, which nobody tests for us. Our own tests on that kernel have to take this place.

**Where it can run:** bare metal, and rented VMs with nested virtualisation. Firecracker calls the second "not well tested" and advises bare metal for production. We allow it and `doctor` says so.

## 9. What we ship, and how it gets updates

| Part | From | Updates |
|---|---|---|
| `firecracker`, `jailer` | the project's own release, by digest, Apache-2.0 | with our releases. The project repairs at least the last two minor versions |
| `kermanich-guest` | ours, Apache-2.0 | with our releases |
| Guest kernel | **Debian's `linux-image-cloud-*`**, already packaged and repaired by Debian | with the machine |
| `crun` and its libraries for the guest | the machine's own Debian packages | with the machine |

- **The initial file system of the guest is put together on the node,** from the node's own packages, the modules of that kernel and `kermanich-guest`. So we distribute no kernel and no GPL program ourselves.
- **Why Debian's kernel can work:** Firecracker boots `bzImage` since it added that for compatibility, and Debian builds the needed drivers as modules (`virtio_mmio`, `virtio_blk`, `virtio_net`, `vsock`, `erofs`, `overlay`). `ext4` is built in. Firecracker tests only guests with 5.10, 6.1 and 6.18, so this is the first thing to try. If it fails or starts too slowly, we build a 6.18 kernel with Firecracker's configuration, and then have to follow its security updates ourselves.
- **A running VM keeps its old Firecracker and its old kernel.** `jailer` copies the program for each VM. `doctor` counts copies on old versions. Replacing them is an ordinary rollout, started by a person.

## 10. What is refused in the first version

The plan refuses these together with `strong`, each with its reason: access to the machine (its network, folders, devices and capabilities, as `NodeService` can have), GPUs (passthrough exists since Firecracker 1.19 and is new), `mode: shared` volumes, `debug` containers (they need a second image in a running VM; hotplug of disks is a preview in Firecracker). `portable` shows where the managed classes differ.

**Snapshots of running VMs are not used,** also not for fast starts. Two copies from one snapshot would begin with the same random numbers and the same keys in memory.

A node with an older agent does not list `microvm`, so it gets no such copies. The core refuses `strong` until `kermanich upgrade finish`, like other new words.

## 11. Order of work

Each step ends with something that can be shown. The first two can stop the plan.

1. **By hand, on the real machine, no code of ours:** Firecracker with Debian's cloud kernel on Debian's 6.12. Does it boot? How long until process 1? How much memory does an empty VM take, measured on the machine?
2. **One disk and a power cut:** a database on a volume with `Writeback`, the plug pulled during writes. Every confirmed write must be there. The same with `Unsafe` as the control: it has to lose some, otherwise the test proves nothing.
3. `kermanich-guest` and its protocol. It can be written and tested without KVM: process 1 in an ordinary test VM, with a Unix socket in the place of vsock.
4. The new form of `Runtime` for `crun`, with no change in behaviour. All tests of today pass. This also needs no KVM.
5. Holder, `jailer`, network and disks: a `Service` with `strong` answers.
6. Volumes, their mark, growing, snapshots.
7. Core: `isolation` in plan and placement, the overhead, the minimum of a namespace, `doctor`.

**Tests that have to be there at the end:** all scenarios of `node-test-core` with `strong` as with `standard`, except those of section 10; a guest that sends endless lines, wrong names and broken JSON; a crafted `ext4` on a volume that must never reach the machine's `mount`; `/dev/kvm` taken away; the holder and Firecracker killed; `many-closed` with half of the copies in VMs.

**To measure, beside `standard` on the same machine:** time until ready, memory of the machine per idle copy, network speed and delay, writes with `fsync`, and how many idle copies fit.

**Cut first:** free page reporting, `exec` with a terminal, snapshots of `strong` volumes.

## 12. Questions for the owner

1. **Hyper-threading on by default?** *Recommended: yes, with a clear sentence in `doctor` and the documents. Off is right for a machine that runs programs of strangers.*
2. **Is a mark on the `Volume` that forbids the way back acceptable?** *Recommended: yes. The other way is to trust the kernel with file systems that a stranger wrote, and then `strong` protects less than it says.*
3. **Debian's kernel or our own in the guest?** *Recommended: Debian's, if step 1 works.*

## 13. Prior art read

| Source | Take | Do differently |
|---|---|---|
| Firecracker `102366d2`: `docs/prod-host-setup.md`, `docs/jailer.md`, `docs/design.md` | `jailer` with an own user and network namespace per VM; no swap, no KSM, no nested virtualisation; the serial port off; a watchdog; filters on the machine and not in the VMM | control groups are ours and made beforehand (`--parent-cgroup` without `--cgroup`), because our proof that a copy is gone reads them |
| same, `docs/block.md`, `docs/api_requests/block-caching.md` | `Writeback` for volumes | set and read back at every start, because the default loses confirmed writes |
| same, `docs/kernel-policy.md`, `docs/rootfs-and-kernel-setup.md`, `docs/pvh.md` | `bzImage` and an initial file system | a kernel that they do not test. So it is step 1 |
| same, `docs/vsock.md` | the socket on the machine and `CONNECT <port>` | |
| same, `docs/ballooning.md`, `docs/memory-hotplug.md`, `docs/device-hotplug.md` | free page reporting | no hotplug in the first version. For devices it is a developer preview |
| Kata `ec00c4dc`: `docs/design/architecture/networking.md` | `veth`, TAP and two `tc` rules between them | |
| same, `docs/design/architecture/storage.md` | disks from the device mapper instead of `virtio-fs`, for speed | for the smaller surface as well. No `virtio-fs` at all |
| same, `src/libs/protocols/protos/agent.proto` | the list of what an agent in the guest has to do | 42 calls there. Ours has about ten: no hotplug, no changes of routes or firewall rules, and no copying out of the guest |
| firecracker-containerd `6052d721`: `docs/architecture.md`, `docs/shim-design.md` | one process on the machine per VM, one agent in the guest, `runc` inside | restarts and stop order are decided on the machine |
| containerd `8f7d548c`: `api/runtime/sandbox/v1/sandbox.proto` | the VM has a life of its own beside its containers | the copy already is that unit here. No new kind of object |
| libkrun `04d1f052`: `docs/security-model.md` | a good list of what a VMM can leak | not used, see section 2 |
| Cloud Hypervisor `64e7611b`: `README.md` | second choice | |
| Debian's kernel 6.12, `debian/config` (tag `debian/6.12/trixie`) | which drivers are modules | |

Licences: Firecracker, Kata, firecracker-containerd, containerd and Cloud Hypervisor are free to read and port from. No code was taken.
