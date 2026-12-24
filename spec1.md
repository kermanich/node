# node, build 1: run real containers on one Linux machine

Status: built, 2026-12-19. What was left out is in [`CUT1.md`](CUT1.md). Numbers marked *(estimate)* are ours.

`kermanich-node` is the agent on every machine. It makes copies of workloads run, keeps them running without the core, and gives them an address, files, disks and names. Linux 6.12 or newer, x86-64 and ARM64.

**Needs:** the node protocol in [`sdk/spec1.md`](https://github.com/kermanich/sdk/blob/main/spec1.md) section 8. **Follows:** [`pod.md`](https://github.com/kermanich/design/blob/main/base-resources/pod.md), [`node.md`](https://github.com/kermanich/design/blob/main/base-resources/node.md) and [`node-network.md`](https://github.com/kermanich/design/blob/main/base-resources/node-network.md).

## 1. Scope

**In:** images, containers, health checks, restarts, stop order, local store, start after a reboot without the core, one network per copy, service addresses with nftables, internal names, one Envoy as the edge for `Route`, local volumes, secret files, logs, `exec`.

**Out, with the build that adds it:** Envoy between services, metrics (2); several machines, encryption between nodes, network policy, joining, `NodeService`, `StatefulService` (4); `strong` isolation in microVMs, GPUs, in-place resizing, our own eBPF (later).

In build 1 every copy on the machine can reach every other one. `kermanich status` says so. "Closed by default" comes in build 4.

## 2. Processes

| Process | One per | Job |
|---|---|---|
| `kermanich-node` | machine | decides and arranges. May be killed or upgraded at any time |
| `kermanich-hold` | copy | parent of the containers: keeps logs, exit codes, process handles, and restarts. About 1 MiB *(estimate)* |
| Envoy | machine, when it has a `Route` | edge proxy, configured through files that are replaced by rename, and asked over a Unix socket whether it took them |

The holder is a small program without async runtime or network, because it has to live for months. It follows conmon-rs in purpose, not in code.

## 3. The local store

`/var/lib/kermanich-node/`, written before anything is done:

```
copies/<id>/assignment      full, as received, with its revision
copies/<id>/secrets         encrypted for this node's key
copies/<id>/state           what was done so far: step by step
services                    last known addresses and ready copies
images/                     content by digest
```

- A file is written under a temporary name, flushed, then renamed. A folder that cannot be read marks that copy as damaged and touches no other.
- **Start-up:** find running holders and take them over; compare with the assignments on disk; start what is missing; only then dial the core. The core is never needed for this.
- The state of a copy only moves forward: `prepare → running → stopping → gone`. A new version is a new copy with a new ID.

## 4. Images

- Pull by digest only, with the `oci-client` crate (Apache-2.0, 0.20.0). Every layer is checked against its digest while it is unpacked.
- Layers are unpacked once and shared, read-only, through `overlayfs`. ID-mapped mounts give each copy its own user range without copying files. `node.md` wants one EROFS file per image instead. That is a later improvement behind the same interface, and not needed to run.
- Unpacking treats the archive as hostile: no path leaves the target folder, no device files, size and file count limits, and it runs in a process of its own without network.
- Clean-up starts at 80% disk use and ends at 70%. **Images of copies on this node, running or not, are never removed.**
- A login for a private registry is a `Secret` and comes in the envelope of the copy, see [`spec7.md`](spec7.md).

## 5. Starting a copy

1. Write the assignment. 2. Image. 3. User range, control group, network namespace, address. 4. Volumes. 5. Fetch the envelope from the courier, store it, decrypt it into a `tmpfs` with `noswap`. 6. Start the holder. 7. Start containers in their `after` order.

- **Low-level start:** the program `crun` (1.21, Debian package), behind our trait `Runtime` in `crates/hold/src/runtime.rs`. No other file knows it, so it can be replaced. The crate `libcontainer` 0.8.0 from youki was planned and did not work out: it links `pathrs` (MPL-2.0 or LGPL-3.0), and with a user namespace it always takes the systemd control group manager, while ours are plain folders. `crun` is GPL-2.0 and only run as a program, never linked.
- **Always on:** user namespace, read-only root, no capabilities, `no_new_privs`, seccomp filter, masked `/proc` and `/sys`, process limit, control group v2. The `relax` entries of `pod.md` are the only way out. `root-user` and `writable-root` are supported in build 1, the others are refused.
- **No 32-bit programs on amd64** (since 2026-12-22). moby's profile, from which our filter comes, lets them run, and their `socketcall` hides the address family behind a pointer. A container could open the sockets of the kernel's crypto code that the filter refuses. An image with 32-bit programs does not start here.
- `memory` becomes `memory.max` with `memory.oom.group = 1`. `cpu` becomes `cpu.weight`, and `cpu.max` only with `cpuMax`.
- The agent and system services have their own control group with guaranteed memory, so that programs cannot starve them.
- **Restart:** by the holder after 1, 2, 4 … 60 s, reset after 10 quiet minutes. After five crashes the copy is rebuilt with empty scratch, and the core is told.
- **Checks** run in the agent: `http`, `tcp`, `grpc`, `exec`. `exec` has its own control group that is emptied at the time limit. While the agent is down the last result stays.

**The machine goes down:** a second systemd unit, `kermanich-copies`, ends after the agent and has every holder stop its copy in the same order, within 60 s. Nothing is written down as stopped, so everything starts again with the machine. Without it, systemd waits 90 s for programs that ignore its signal, and databases end without warning.

**Stopping:** report "leaving", remove the copy from the service rules, wait until that is done, then `stop.before`, stop signal, grace, sidecars in reverse order, kill. "Gone" is reported only when the control group is empty.

## 6. Network

- One network namespace per copy, a `veth` pair, and a routed address from the node's range. No bridge, so there is no shared layer 2 to spoof on. IPv4 and IPv6. The ranges are those of `node-network.md`, so that build 4 has nothing to renumber: copies `100.64.0.0/11` with a /24 per node, service addresses `100.112.0.0/14`, resolver on `169.254.53.1`.
- **Service address:** each `Service` with ports has a fixed virtual address. An nftables map sends new connections to a ready copy chosen at random.
- All rules live in our own table, with the flags `owner` and `persist`, and are replaced in one transaction. Other tables are never touched. Our rules stay when the agent stops.
- A service without ready copies answers "refused" at once instead of timing out.
- Links get their hardware addresses when they are created. Set later, udev may replace them.
- The rules are owned by one long-lived `nft` process. A table made by a process that ends at once loses its owner, and then `nft flush ruleset` deletes it.
- **An update with no copies is accepted only** if it says "scaled to zero" or "deleted". Otherwise the last list stays.
- When a copy leaves, its UDP entries in connection tracking are deleted. Its address is not reused for 10 minutes.
- Traffic to the outside uses the node's address.
- **Names:** a small resolver in the agent, built on `hickory` (MIT or Apache-2.0), answers `<name>.<namespace>.<installation>.internal` from local data and forwards the rest. `ndots:1`. It answers from disk when the core is down.

## 7. Edge for `Route`

Envoy, pinned by digest and started as a copy of ours, listens on ports 80 and 443 of the machine. The agent writes its listeners, clusters and endpoints as files from `Services` and `Route` data, so Envoy also starts without the agent. It survives restarts of the agent. Certificates come from the installation's local CA in build 1.

A configuration that Envoy rejects keeps the previous one and is reported on the `Route`.

## 8. Volumes

- LVM thin volumes in a volume group that the administrator names at `setup`. Without one, a warning and a 50 GiB loop file, only for `dev`.
- `ext4`, encrypted with LUKS2. The key comes from the secret service, see [`spec7.md`](spec7.md).
- One writer: the agent keeps a lock on disk and refuses a second mount until the first copy's control group is empty.
- Snapshots are thin, taken by the node, and go first when the disk fills up, see [`spec7.md`](spec7.md).
- Delete means: unmount, rename to `trash-<id>-<date>`, keep for `keepAfterDelete`. Really removing it is a separate order that passed the gate.
- **A missing volume never becomes a new empty one by itself.** The copy waits, and the core asks a person.
- **The answer `create-empty` travels in the order** as `anew`, with an ID that each answer gets anew. The agent accepts it only if all of this is true:
  - the core has not seen the new volume yet (`first`), and this ID was never used for this volume here;
  - no copy still uses the old one;
  - nothing of the old one is found: not the volume, not one in the trash, no snapshot, and none with its name in another volume group of the machine.
- The ID is written down as used before anything is made. After a crash the agent goes on with the same decision and does not ask again. An order that comes twice, late, from an old leader or from a restored core makes no second empty volume.
- `first` alone is never enough: if the report "ready" was lost and the disk dies, a larger `size` would make an empty volume that nobody asked for.
- If the old volume is found before the new one is made, it is used. If its disk comes back later, it is not used and not deleted, and the volume says where it is. Two groups with the same name stop everything new in that group until a person renames one. What runs goes on.
- An agent from before this rule answers `Missing` again. The core sees that it is too old, says so, and leaves the question open.
- **Images of Ceph and disks of EBS** (`ebs.rs`) follow the same rule, with the same ID. "Nothing is found" means there: the image is not in its pool, or the disk is attached, can be read and is blank. An agent from before this rule makes the empty one as it always did.
- **One table for the agent and its stand-ins.** `kermanich_proto::cases` says what an agent answers about local disks, images and disks of EBS. `volumes.rs` and `ebs.rs` run it, and so do the simulated agents in the tests of the core. So the stand-in cannot be kinder than the real one, as it was when it hid that `create-empty` did nothing.

## 9. Logs and sessions

- The holder writes standard output and error to files of 16 MiB, four per container, counted against `disk`. When it cannot write it drops and counts lines. It never blocks the program.
- `logs` and `exec` run over the stream to the core. Each session has a number, a time limit of 1 hour, and an audit entry. Killing the session kills everything it started.

## 10. When things fail

| Failure | Result |
|---|---|
| Agent killed | programs, addresses and names that are cached keep working. Checks pause |
| A holder dies | its copy is stopped completely and started again |
| Core gone, for any time | everything continues, also after a reboot. New assignments wait. After a reboot, numbered copies and jobs that had not begun wait up to two minutes for the core, because others may have their place ([`spec8-metal.md`](https://github.com/kermanich/core/blob/main/spec8-metal.md)) |
| Reconnect after a long time | the node sends `Holding`. Copies the core does not know keep running until it answers |
| Disk full | images first, then `low` copies, then copies above their own `disk` |
| Clock wrong | reported. Nothing local depends on the time of day |

## 11. Prior art read

| Source | Take | Do differently |
|---|---|---|
| Kubernetes `1218fe6f`: `pkg/kubelet/pod_workers.go` | lines 60–130: a copy's life only goes forward; one worker per copy | the assignment comes from disk first |
| same: `pkg/kubelet/images/image_gc_manager.go:96-103` | high and low mark, minimum age | images in use by stopped copies are protected too |
| same: `pkg/proxy/nftables/proxier.go` | searched for masquerading, hairpin and services without endpoints: maps per service, one transaction | one table with an owner; a program that calls itself through its service is found by a set of address pairs |
| youki `76d2687`: `crates/libcontainer/src/container/init_builder.rs`, `tenant_builder.rs`, `builder.rs`, `workload/mod.rs` | how namespaces are joined and a command enters a container; which control group manager is taken | not used, see section 5 |
| conmon-rs `1605b2c` | `conmon-rs/server/src/child_reaper.rs`, first part: collect every child, also unknown ones; one monitor per Pod | no async runtime, no RPC framework |
| `oci-client` 0.20.0, source of the crate | used as a library for pulls by digest | unpacking is ours, in a process without network |
| Envoy 1.40, observed behaviour | a refused listener keeps the old one. For files Envoy does not name the refused version, only the time, and it may read listeners before clusters | listeners are written after Envoy has confirmed the clusters |
| Ceph `c92aebb` (19.2.3): `doc/rados/operations/add-or-rm-osds.rst` lines 165–215, `src/mon/OSDMonitor.cc` lines 9627–9800 | a dead disk is replaced under its old number only after a person said `osd destroy`; `osd new` names the new disk by a UUID, so the same call twice makes one | the decision has the ID, and the machine with the disk remembers it, not only the core: it is the one that can still find the old data |
| `sig-storage-local-static-provisioner` `4f81db7` (2.7.0): `docs/operations.md` lines 215–240, `docs/faqs.md` | a volume that is missing stays until a person deletes it, so that nobody else uses it if it comes back; a new disk at the path of the old one gave programs an empty volume | the volume keeps its name and its place. Kubernetes makes a new one, and the person deletes the claim and the old volume by hand |

The idea to compare with reality every 10 s comes from `pkg/kubelet/pleg/generic.go`, which was not read for this build.

## 12. Tests

`cargo test` runs the first kind anywhere. `tests/vm.sh` runs the others inside a VM that may break.

- **Unit and simulated:** start and stop order, restarts, recovery from every state on disk. The agent logic runs against a simulated machine (trait `Host`) with simulated time, and the real rules of the holder.
- **In a VM, as root:** 30 copies; `kill -9` of the agent 100 times during changes; `kill -9` of holders; reboot with the core switched off; a full disk; an image with hostile paths.
- **Containment:** from inside a copy, try to write to the host, see other processes, gain capabilities, open raw sockets, and reach the sockets of the agent. All must fail.
- **No connection lost** during 20 replacements of a service under 200 requests a second.
- **Stays small:** agent under 40 MiB with 30 copies, holder under 2 MiB *(estimate)*.

## 13. Order of work and cut list

One agent, hours 2–7. Development on the ARM Mac happens in a Debian 13 VM; the same tests run on the AMD machine when it is ready.

| Hour | Done |
|---|---|
| 3 | an image is pulled and a container started and stopped |
| 4 | holder, local store, recovery after a kill |
| 5 | network, service address, names. **First request from a commit** |
| 6 | volumes, secrets, Envoy edge |
| 7 | reboot without the core, containment tests |

**Cut first when late:** `grpc` checks, IPv6, LUKS for `dev` volumes, `port-forward`.
**Never cut:** the local store, start after a reboot without the core, the containment tests, stop order.

Size: 8,000–10,000 lines including tests *(estimate)*. This is the part most likely to run late, because it can only be tested on a real kernel.
