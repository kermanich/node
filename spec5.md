# node, build 5: disks, held images, logs

Status: scope, interfaces and final test are fixed, 2026-12-19. Details follow from `LESSONS4.md`.

## 1. Scope

**In:** raw volumes for storage engines, network block devices with proof of cut-off, image holders, the telemetry worker, installation from the bundle, agent upgrades in waves.
**Out:** microVMs, GPUs, our own eBPF datapath.

## 2. Raw volumes

`filesystem: none` gives a copy one whole device and nothing else from the host. Only a named disk or a logical volume can be given. The agent refuses a disk with any known signature (partition table, file system, LUKS, LVM, Ceph) unless the operation says `wipe` and is signed. Device names come from serial numbers, never from `/dev/sdX`.

## 3. Network block devices

- Mapped through the kernel's `rbd` client with an exclusive lock, for `Volume` class `replicated`.
- Before mounting, the node reads the proof of cut-off in the assignment and checks itself that the old client is on the blocklist. Without proof the copy waits.
- After a reboot nothing is mounted until Ceph confirms that this node may.

## 4. Image holders

- The assignment says which images this node holds. Holding means: the original compressed blobs, checked again every week, outside of clean-up.
- A holder gives a blob only to a node of this installation that shows an assignment for it.
- Limits: 200 MB/s per node by default, programs come first.

## 5. Telemetry worker

A process of its own with a hard limit of 64 MiB, so that a flood of logs cannot hurt the agent.

- Sends log segments and numbers to every destination separately, with 2 GiB of queue on disk each. Oldest data goes first and is counted.
- Over 1 MiB/s per copy, lines are dropped, counted, and the gap is written into the log. The program is never blocked.
- Values of secrets that this copy received are blanked before anything reaches the disk.

## 6. Installing and upgrading

- `setup` works from the bundle file alone.
- The core upgrades agents in waves: one node, then 10%, then the rest, each with a watch period. An agent that does not report healthy within 5 minutes puts the previous version back by itself, without the core.
- Programs keep running during all of it, because the holders outlive the agent. A new holder version is used for new copies only.

## 7. Tests

- A disk with data on it is refused, in 20 variants.
- A node that comes back after its volume was moved: every write it tries fails.
- An agent version that crashes at start: the node returns to the old one within 5 minutes, and no program restarts.
- 100 MB/s of logs from one copy: its neighbours and the agent stay within their limits, and the number of dropped lines is exact.
- Installation without a network.

## 8. Prior art to read before coding

Kubernetes `1218fe6f`: `pkg/volume/csi` for staging and publishing; the Linux `rbd` documentation on exclusive locks; Talos' image cache. Record file and commit here.

**Cut first:** speed limits of holders, blanking in base64 form. **Never cut:** refusing disks with data, proof before mounting, the agent's way back.

Size: 4,000–5,000 lines including tests *(estimate)*.
