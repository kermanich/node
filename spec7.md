# Private images, encrypted disks, snapshots, files on NFS, IPv6, keys in the TPM, ways out by name

Status: built, 2026-12-21. The design is in [`registry.md`](https://github.com/kermanich/design/blob/main/base-resources/registry.md), [`secret.md`](https://github.com/kermanich/design/blob/main/base-resources/secret.md) and [`volume.md`](https://github.com/kermanich/design/blob/main/base-resources/volume.md). Parts of it are in the core and the sdk.

## 1. Logins for private registries

```yaml
kind: Secret
name: ghcr
spec:
  registry: ghcr.io/acme                          # sent nowhere else
  source: {import: {keys: [username, password]}}  # a person gives them with `kermanich secret set`
  access: [{to: Service/shop, role: pull}]
---
kind: Service
name: shop
spec:
  pod:
    logins: [Secret/ghcr]
    containers: {main: {image: "ghcr.io/acme/shop@sha256:…"}}
```

- **The secret names its registry**, not the workload. A changed image cannot make a node send the password to another place. `registry` cannot be changed later, because the old password would go to the new place. A path in it, such as `ghcr.io/acme`, ends at a slash: it does not fit `ghcr.io/acme2`. Of several logins the longest that fits is taken.
- **The plan refuses** a login that fits no image of the workload, two for the same place, one without `registry`, and one whose `access` does not list the workload.
- **`role: pull`** lets the node log in and nothing else. Who has only this role cannot mount the password or put it into a variable. `read` includes `pull`.
- **The value** goes like every other secret: from the person to the courier, and in the envelope of the copy to its node. The agent asks for it only when it has to pull, uses it in memory, and does not write it down for that. When the copy has other secrets too, the envelope on its disk holds all of them, sealed for the key of the node. No value is in Git, a plan, a log, the audit or the store.
- **A new password starts nothing again.** An assignment names the secret and no version. The next pull takes the newest one, and a copy that waits for its image tries it within a minute.
- **A private image stays private on the node.** The agent notes which secret opened the registry for an image. A copy without that secret gets the image only if the registry says yes to its own login, or to none. One that has the secret starts again without registry, courier or core.
- **`loginAt: gitlab.com`** names a second host that may get the login, for registries whose tokens come from elsewhere. Without it a registry that sends the agent to another host for a token is refused; Docker Hub works as it is.
- A registry without TLS gets a login only if the administrator of the machine listed it in `plainHttpRegistries`.
- A node that does not know logins refuses the copy with `NotSupported`. Until `kermanich upgrade finish`, the plan refuses `logins`: cores of the release before do not know the word.

**What you see:** `ImageRefused` when the registry says no to who we are, `ImageNotFound` when it knows no such image (many registries say this instead of no), `ImageForOtherProcessor` when the image has a list of processors and that of the machine is not in it, `SecretsUnavailable` when the courier cannot be asked.

**Not built:** tokens that end after some hours (ECR, Google, Azure), because they need the credential broker; one login for a whole namespace; the login for the image of the agent's own proxy.

| Source | Take | Do differently |
|---|---|---|
| Kubernetes `2ab9ae2a`: `pkg/credentialprovider/keyring.go`, lines 119–230 | the most specific path wins; short names mean Docker Hub | no wildcards in host names; a path ends at a slash; the place is part of the secret, and one that fits nothing is a mistake in the plan instead of silence |
| same: `pkg/kubelet/images/pullmanager/image_pull_manager.go`, lines 184–320, and KEP-2535 `c8f520d6` | remember which secret opened an image, by its ID, and ask the registry for everybody else | the note is part of the file that says the image is complete, so there is no time in between without one |
| `oci-client` 0.20.0: `src/client/{auth,config,request}.rs` | sends a login only to the registry, Docker's token service, or hosts that we name (CVE-2020-15157) | it remembers tokens by registry and not by login, so each login gets a client of its own |

## 2. Encrypted volumes

Every new volume is encrypted: LVM below, LUKS2 on the logical volume, `ext4` inside. There is nothing to switch on. `kermanich get Volume/x` shows `encrypted: true`.

**Encryption does not protect a machine that is stolen whole.** It protects disks that leave the machine without it. With a TPM that is also true for a system disk (section 6), except on the machines of the core.

- **Volumes from before stay as they are** and say `encrypted: false`. To encrypt one, make a new volume and copy the content.
- **Every volume has a key of its own**, 512 random bits, made by the courier and kept in OpenBao, as other secrets are. It is no `Secret` object, so no `access` can give it to a program. The core knows only its name. The key exists before anything names it.
- **The node gets it in an envelope** that only the key of this node opens, and keeps the envelope in `/var/lib/kermanich-node/volume-keys/`. So the volume opens after a restart of the machine also when core and courier are away. `cryptsetup` reads the key from memory (`memfd`). It is never in a command line, a log, or a file that is not sealed.
- **Without the key nothing is written to the disk.** The volume says that it waits for its key, its programs do not start, and the node asks for the key again every 10 s. If the secret store itself says that it has no such key, the core asks a person (`KeyMissing`), and the only answer is to look again after the secret store was restored.
- **What is on a disk decides.** If there should be LUKS and there is something else, or the other way round, nothing is changed and the volume says so.
- **Growing** works while the volume is used and while it is closed.
- **A volume takes 16 MiB more** than it offers, for what LUKS notes.
- **A volume that is destroyed loses its key too**, in OpenBao and on the node. After that no old copy of the disk can be read, except with a backup of OpenBao from before. In the trash it keeps its key.
- A node needs the program `cryptsetup` (`cryptsetup-bin` on Debian). `kermanich setup` installs it. `kermanich upgrade` does not, so before new volumes can be made: `apt install cryptsetup-bin`, then `systemctl restart kermanich-node`. Until then new volumes wait with this text. Until `kermanich upgrade finish`, new volumes are made without encryption, because an agent of the release before would not know the order.

| What happens | What you have |
|---|---|
| A disk is taken out, sold or returned | nobody reads the volumes on it |
| **A whole machine is stolen, with all its disks** | **no protection, with or without a TPM:** the machine starts and opens everything, as after a power cut. That needs a yes from outside the machine at each start, and is not built. On the machines of the core, the key that unlocks OpenBao is a file as well |
| The system disk and the volumes leave a machine with a TPM, without the machine | nobody reads the volumes, unless it was a machine of the core (section 6) |
| The core is lost and restored from a backup, the node is still there | the volume opens. The node has its envelope, and the restored OpenBao has the key |
| The envelope on the node is lost | the node gets a new one from the core |
| The system disk of a node is lost, and the disk with the volumes is left | the machine comes back as a new node and does not take the old volumes by itself, encrypted or not. A person can open them, see below |
| OpenBao and all its backups are lost | nodes that still have their envelope go on. When that goes too, the content is lost for good |

**Opening a disk by hand.** On a member of the core, make a root token from three shares of the recovery file, as [described by OpenBao](https://openbao.org/docs/api/system/generate-root/). The key is at `secrets/data/<ID of the namespace>/<ID of the volume>/1`, field `key`, in base64. On the machine with the disk, with `umask 077` and in a folder in memory such as `/dev/shm`: put the decoded key into a file, `cryptsetup open --type luks2 --key-file <file> /dev/<group>/vol-<ID> found`, mount `/dev/mapper/found` read-only, and delete the file. The label in the LUKS header (`cryptsetup luksDump`) holds the ID of the volume. Revoke the root token afterwards.

| Source | Take | Do differently |
|---|---|---|
| ceph-csi `a58ba323`: `internal/util/cryptsetup/cryptsetup.go`, from line 562, and `internal/util/crypto.go` | LUKS2 through `cryptsetup`, 16 MiB for the header, `resize` with the key | the key goes through memory and not through a file in `/tmp`; the offset is written down in the header; a random key needs no slow key function, so 1000 rounds of PBKDF2 instead of Argon2, which would take memory at every start |
| same, `internal/util/crypto.go` | look with `blkid` what is on the device before anything is formatted | only a volume under construction (`part-…`) is ever formatted, never one that has its name |


## 3. Snapshots

```yaml
kind: Volume
name: uploads
spec:
  size: 50Gi
  snapshots: {every: 6h, keep: 3d}
```

**A snapshot is not a backup.** It lies on the same disk as the volume and shares its blocks, so it goes with that disk. It is there for mistakes: a wrong delete, a failed migration.

- **Taking.** The node does it by the rule, also while the core is away. By hand: `kermanich operate Volume/uploads snapshot`. One by hand stays as long as the rule says, or 7 days without a rule. `kermanich get Volume/uploads` lists them, the newest first.
- **What is in it:** the disk as after a power cut at that moment. Everything that programs had written is there, and `ext4` repairs the rest from its journal. For a database that is enough only if it survives a power cut. There is no moment for a program to prepare itself, and several volumes of one program are not taken at the same moment.
- **Letting go.** One that is older than `keep` goes, the newest one never by age. To keep less loses the older ones, so it needs a permit. At least `every: 5m`, and at most 200 at a time.
- **The disk must not run full because of them.** A full pool stops every volume of the machine. From 60 % in use the node looks every second. From 70 % it takes no new snapshots. From 80 % the oldest snapshot of the machine goes, whatever volume it belongs to, then the next one, but [deleted files](#room-of-deleted-files) come first. A volume is never touched. The volume says `note: the disk for volumes is nearly full…`. Data and metadata of the pool both count.
- **Snapshots do not count as promised room**, because they go when it is needed. So a volume of the size that was promised can always be filled, but snapshots may be gone earlier than `keep` says.
- **The trash keeps them:** a volume that comes back has its snapshots. Whoever destroys a volume destroys them too, and the question says so.

### Room of deleted files

A program deletes a file, and its file system knows that the blocks are free. The pool does not: it keeps them for this volume. So a pool that was full once stays full, although the volumes are empty. A **trim** tells the pool (`trim.rs`).

- **When:** each volume that is in use, once a week. The second of the week comes from the ID of the machine, so machines do not begin together. A machine that was off does it when it is back. **Early** when the pool passes 70 %, and then again after half an hour at the earliest.
- **Before a snapshot is given up.** At 80 % the oldest snapshot waits up to 2 minutes for the trim. It goes when the trim is done and the pool is still that full, when the 2 minutes are over, or at 90 % at once. Whoever asks for room gets an answer at once and never waits for a trim with a lock in hand.
- **How:** one volume at a time on a machine, in steps of 1 GiB, with `fstrim` at the lowest priority for disk and CPU. After each step comes a pause as long as the step was. An early trim makes no pauses.
- **Locks:** a step holds the lock of its volume and nothing else. A step does not begin while a command changes the pool, or while the volume or the pool is stopped. It does not keep commands for other volumes from beginning: if it did, one that hangs would hold them all up.
- **Limits:** 60 seconds for a step, then its program is killed and nobody waits for its end. One hour for a volume on one day. The next day it goes on where it stopped. It also stops when the UPS runs on battery, when the machine goes down, or when no copy uses the volume any more.
- **What a person sees:** `kermanich get Volume/…` has `trim: 2026-12-22T06:10:00Z: 12 GiB came back, 3 GiB are held by snapshots until they go`, and why the last try did not end. Blocks that a snapshot still has do not come back before the snapshot goes. The alert of the full disk says how much that is on the whole machine, if every volume is switched on. Otherwise LVM does not know it.
- **Not trimmed:** the scratch space, because its file has all its blocks from the beginning so that it can never lack them. Disks of EBS, because they cost by their size, whatever is in them. Images of Ceph need it and do not have it yet (planned).

**Prior art read**

| Where | What it does | What we do differently |
|---|---|---|
| util-linux `a9ddc8be`, `sys-utils/fstrim.c`, `fstrim.timer`, `fstrim.service.in` | Weekly, spread over 100 minutes, `Persistent=true`, everything in `/etc/fstab` or else in `mountinfo`, `--step 1G` | On a machine with an `fstab` the timer never reaches our volumes. We spread over the week, with a limit, and tell what came back |
| Linux v6.12 `fs/ext4/mballoc.c` (`ext4_trim_fs`) | Skips groups of 128 MiB that it has trimmed since the last delete there. Ends when its program is killed | Steps of whole groups. A program of its own, because a call that hangs in the agent could not be ended |
| Linux v6.12 `thin-provisioning.rst`; lvm2 `0b58c33c` `man/lvmthin.7_main` | Advises `fstrim` instead of mounting with `discard`, which slows every delete. Only whole chunks come back, and none that a snapshot has | The same |
| Ceph `69d32d96` `doc/rbd/qemu-rbd.rst`; ceph-csi `a58ba323` `internal/csi-addons/rbd/reclaimspace.go`; kubernetes-csi-addons `e744a4f6` `docs/reclaimspace.md` | A job by a time table that a person has to make for each volume. Holds the lock of the volume for the whole `fstrim`, without a limit | Nobody has to ask for it. The lock is held for one step |
| TopoLVM `97289f1f`, OpenEBS lvm-localpv `62a9ff55` | We found nothing about it there | |

Tests on real LVM, with `tests/real-disks.sh <program> trim`. They ran on 2026-12-22 on a fresh Debian 13 (amd64):

- `a_trim_gives_back_the_room_of_deleted_files`: the pool had 114 MiB in use, 1,014 with a file of 900 MiB, and 114 after deleting and trimming. With a snapshot the room came back when the snapshot was gone.
- `a_trim_that_hangs_is_left_behind`: the disk below stops answering in the middle.
- `a_power_cut_in_a_trim_takes_nothing_that_is_used`: 60 power cuts during 24,347 trims, nothing lost.

### After a power cut

LVM and the pool in the kernel each keep a list of the volumes, and a cut can fall between the two. What the agent does about it when it opens the pool:

- **Blocks that belong to nobody.** The pool can count blocks as used that no volume and no snapshot has. LVM checks the map before it switches the pool on, and by default refuses all of it for that (`Check of pool … failed (status:64)`). The agent runs the check with `--auto-repair`, which gives back such blocks and changes nothing else. **If there is any other error in the map, nothing is changed,** the volumes of the machine stay away, and the message says that only a person can repair it, because that can lose data.
- **The pool is switched on alone, and put right before any volume is.** LVM can have written down a new volume that the pool had not made when the power went. `vgchange -ay` does not make it either: it switches the pool on, gives up at this one (`Couldn't open thin internal device (-ENODATA)`), and the volumes after it stay off. Snapshots do not cause that, because they are not switched on by themselves. New volumes, volumes from a snapshot and copies for tests do.
- **A snapshot, a new volume or a copy that was not finished** is dropped. It has the name `snap-…` or `part-…`, and a volume gets another name only when it is complete. LVM would finish it with its next command, but fails for good when the pool has a device with the same number, and then no snapshot can be made or deleted any more.
- **A device that LVM does not know, of the step in which the pool still is,** is dropped: the command that made it never ended, so it was never a volume. The kernel writes the step into each device (`thin_ls -o DEV,TRANSACTION`). Only those are looked for that LVM's next numbers would meet.
- **An older one was a volume once, and stays,** with an `ALERT`: somebody has restored the group from a backup that did not know it, and it can be the only copy of its data.
- **A removal that was cut leaves nothing behind.** LVM writes the change down with a message for the pool, sends it, and writes the change down again without the message. If the cut comes before the last step, LVM 2.03.31 is wrong with the next `lvremove`: the volume is gone from its list, and the pool never hears of it and keeps the room. `lvcreate` clears the old message first. So before its first removal the agent looks whether a message is written down, and then makes and deletes a snapshot of the volume that goes. Somebody who runs `lvremove` by hand right after a cut still meets this, and then gets the `ALERT`.
- **Both only while the two lists have the same history:** they agree, or LVM is exactly one step ahead. With any other difference somebody has restored one of them, and the agent touches nothing. It never drops a volume here. If something fails, the log says `ALERT` and the volumes are used all the same.

Prior art read: lvm2 `v2_03_31`, `lib/metadata/lv_manip.c` (`lv_remove_single`), `lib/metadata/thin_manip.c` (`attach_thin_pool_message`, `update_thin_pool_lv`), `libdm/libdm-deptree.c` (`_thin_pool_node_send_messages`); the same in `0b58c33c`. LVM tells a person to look for the device by hand; we clear the old message before it can happen, and tell devices apart by the step in which they were made. Tests: `a_new_volume_that_was_cut_stops_no_other` and, in an image, `what_was_half_made_in_an_image_does_not_stop_it` write down the state in which a cut leaves a new volume, `a_removal_that_was_cut_leaves_nothing_in_the_pool` writes down each state between the steps, `a_volume_that_only_the_pool_knows_is_not_deleted` restores a backup, and the power-cut tests fail when an `ALERT` of this kind comes.

### A volume that a killed command has stopped

For a snapshot LVM stops the volume, and lets it go on when it is done. If it is killed in between, by our limit of 120 s, by the kernel or together with the agent, the volume stays stopped:

- The program hangs at its next write.
- **Every LVM command of the machine hangs as well**, for all volumes. LVM reads each disk that it sees, and one of them is the open LUKS device on the stopped volume. SIGTERM does nothing. After SIGKILL the command still waits in the kernel (`exit_aio`) and keeps a lock, until the volume goes on. Our limit gives the agent its answer; it does not end that process.

What the agent does:

- **Its own commands do not see the LUKS devices of our volumes.** They are refused by exactly the names that we give, `kermanich-vol-…` and `kermanich-part-vol-…`, so a group of yours that lies on LUKS is found as before. Your own `filter` and `global_filter` stay in force: LVM has these two lists, and ours takes the place of the one that you do not use. If you use both, a rule of yours that accepts the device under another name wins, and then only the next point helps.
- **When it starts, and after each of its commands that failed, it looks for stopped devices before it runs LVM**, with `dmsetup`, which reads no disk: first the parts of the pool, then the pool, then the volumes. Only what it makes in the group itself, because the group can hold volumes of yours that you stopped on purpose.
- **Not while an LVM command works on the group**, because that one may have stopped it and need it so. The agent takes the lock that LVM itself takes (`V_<group>`). So this holds for commands of a person too, and for one that was killed and is not gone yet. If the lock is not free within 10 s, nothing is changed, the volumes say why, and it is tried again.
- **Going on is right, whatever the command wanted.** A stopped device only holds writes back. If a new table was loaded and not switched to, it is thrown away: the one in use is what everything on the disk was written with, and the new one may be of a change that LVM never wrote down. If LVM did write it down, it loads it again from its own record (`lvchange --refresh`).
- **Then the unfinished snapshot is dropped, before `vgchange`.** LVM would otherwise make it now, while the program writes, and its content would be of no single moment.

A volume that somebody else's killed command has stopped while the agent runs is noticed only when one of its own commands fails or when it starts. Until then nothing says so.

### A disk that is there twice

LVM knows a disk by the label on it. It sees the same label twice when there are two ways to one disk (two paths without `multipathd`, the disk below DRBD, a second loop device) or when somebody attached a copy of it (a clone, a snapshot of the storage). With the wrong one, data would be lost.

- **The agent looks for that before it switches the group on or changes anything in it.** If the group has such a disk, it does nothing, and every volume says so with the names of both. After one of them is gone, it goes on by itself.
- LVM refuses too, but not completely: a refused `lvcreate` still switches the pool on, from the disk that LVM likes better (seen with LVM 2.03.31).
- **Programs that run go on.** A second disk that appears while the group is in use is noticed at the next snapshot, delete or new volume, or when the agent starts. Until then nothing says so.
- No problem: the paths below a multipath device and the members of an `md` array, which LVM leaves out itself, and a disk below LUKS, which has no label of LVM.
- What the machine does by itself when it starts is outside of this: LVM switches on a group when it sees its disk, and a copy that comes first is used. Do not leave a copy of a disk attached.

**Back to an earlier state** is always a new volume:

```yaml
kind: Volume
name: uploads-monday
spec: {size: 50Gi, from: "Volume/uploads@2026-12-21T10:00:00Z"}
```

Then let the program use `Volume/uploads-monday`. The old volume stays as it is, with the mistake in it, until somebody deletes it. `from` is read once, when the disk is made, and may stay in the file. In an existing volume the plan refuses it. If the snapshot is gone, nothing is made, least of all an empty disk. The new volume lies on the node of the snapshot, needs its full size as free room there, and has to be at least as large. It gets a key of its own. (The data key inside of LUKS stays the same as in the old volume, as with every copy of a LUKS disk.) A snapshot of a volume without encryption gives a volume without encryption, and it says so.

**Not built:** snapshots of several volumes at one moment, `quiesce`, a snapshot of another namespace or node as the source, looking at files in a snapshot without a new volume.

| Source | Take | Do differently |
|---|---|---|
| TopoLVM `97289f1f`: `internal/lvmd/command/lvm.go` | thin snapshots with `lvcreate -s`, restored as a volume of their own | it activates each one; ours stay switched off until they are needed |
| same: `internal/lvmd/lvservice.go` | – | it counts the full size of a snapshot as promised room, so snapshots are refused early on a disk with much free room. We count what is in use, and drop the oldest |
| OpenEBS `lvm-localpv` `62a9ff55`: `pkg/lvm/lvm_util.go` | a new thin volume is a snapshot of the snapshot, so it needs no time to copy | – |
| Linux, `dm-thin` (`Documentation/admin-guide/device-mapper/thin-provisioning.rst`) | a full pool holds writes for 60 s before they fail | we begin at 80 % and do not count on it |
| thin-provisioning-tools v1.1.0 `b745ab35057b`: `src/thin/check.rs`, `src/pdata/space_map/checker.rs` (GPL-3.0, only read) | `--auto-repair` gives back blocks that are counted and not used, and refuses with any other error | LVM's default is `-q` alone, which refuses in both cases |
| LVM 2.03.31 `3a6e221c569e`: `tools/toollib.c`, `lib/cache/lvmcache.c`, `lib/metadata/metadata.c` (GPL-2.0, only read) | what a duplicate is, and which ones are left out | it checks when a group is switched on and when its record is written; we check before every command that changes something |
| same: `lib/locking/file_locking.c`, `lib/misc/lvm-flock.c`, `lib/filters/filter-regex.c`, `lib/metadata/lv_manip.c` | which lock a command holds while a volume is stopped; a filter that only refuses covers all names of a disk; `--devices` switches both filters off | – |
| LVM 2.03.31, `man lvmthin`, "Metadata check and repair" | `lvconvert --repair` is for a person | we never run it |

## 4. Files on an NFS server

```yaml
kind: Volume
name: photos
spec:
  mode: shared
  nfs: {server: nas.example.com, path: /srv/photos}
```

A program uses it like any other volume, with `readOnly: true` if it only reads. Any number of copies on any machines use it at once. The server is yours: we run none, and look after nothing on it.

**What the server needs**

- NFS 4.1 over TCP, port 2049, an export to the address of each node.
- **One user for everybody:** `all_squash` with `anonuid` and `anongid` of the user who owns the files. Each copy has user IDs of its own on a machine. On local disks the kernel translates them, but Linux cannot do that on NFS ([Kubernetes has the same limit](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)). Without the option no copy could read what another one wrote. The plan says it, but it cannot see the export, so the node checks it at each start: it makes one empty file as the user of the program, looks at its owner and removes it. If the server keeps users apart, the copy does not start and says why.
- A program cannot change the owner of files there. Images that run `chown` at their start on the folder fail.
- No Kerberos: whoever can use an address of a node in your network can use the export.

**When the server is away**

| | What happens |
|---|---|
| Programs that touch the folder | wait in the kernel, as long as it takes, and go on without an error when the server is back. For up to 90 s after its start a Linux server lets nobody open files (its grace period) |
| Data | what a program wrote and closed, or `fsync`ed, is on the server, if the export says `sync`. The rest is in the memory of the node and is sent later. It is lost only if the node loses power as well |
| Copies without the folder, the agent, traffic | nothing |
| A new copy with the folder | waits, tries again, and says which server does not answer |
| Deleting a copy | its programs are killed, which NFS allows, and the mount goes. That takes up to 20 s more. What was written last stays in memory, and is sent when the server is back |

The options are `vers=4.1,proto=tcp,hard,sec=sys,timeo=600,retrans=2,nosuid,nodev`, and nobody can choose others. The node needs only the kernel's own client (`nfsv4`, in the kernel of Debian). `soft` would give programs errors that many of them do not check, and lose what they wrote. The node name that the server sees is made from the machine ID, because two machines with one host name would take each other's open files away.

**What does not apply:** `size`, `snapshots` and `from` are refused by the plan. We neither encrypt nor back up these files. **Deleting the volume never deletes a file on the server**, so it needs no permit. Server and path cannot be changed: make a second volume and let the program use that.

**The closed network** stays closed. The machine mounts, not the copy, and a copy cannot reach the server by itself unless a `NetworkPolicy` allows it.

**Upgrade:** `mode: shared` waits for `kermanich upgrade finish`. A node with an older agent gets no such copies.

**Not built:** the check of the export before the start of a copy, NFS 3, Kerberos, TLS (`xprtsec`), one sub-folder for each volume, a message when a server is away while the programs run (the health checks of the program say so, if they touch the folder), `shared` in `volumes` of a `StatefulService`.

| Source | Take | Do differently |
|---|---|---|
| Kubernetes `6554a3ac`: `pkg/volume/nfs/nfs.go` | server and path as fields, one mount for each pod, mount points found in the kernel's list and never by `stat` | no options of the user; its default is whatever the machine has in `nfsmount.conf`. We mount without `mount.nfs`, so a node needs no further package |
| same: `staging/src/k8s.io/mount-utils/mount_helper_common.go` | unmounting with a limit | it runs `umount -f` after the limit, which throws away what was not sent yet. We take the mount out of sight (`MNT_DETACH`), and the kernel sends the rest |
| csi-driver-nfs `996f0e39`: `pkg/nfs/nodeserver.go` | a limit for mounting | it can change owner and mode of the folder after mounting. We change nothing on the server |
| Linux: `Documentation/filesystems/nfs/client-identifier.rst` | a name of its own for each client | – |

## 5. IPv6 next to IPv4

Every copy has an IPv6 address next to its IPv4 one, and so has every `Service` and every lasting address. IPv4 stays first: names answer with IPv4 only, as [`node-network.md`](../design/base-resources/node-network.md) section 4 says, and programs that never ask for IPv6 see no change.

**Addresses are images.** Each IPv6 address is made from the IPv4 one, in the layout of `node-network.md`: 48 bits for the installation, 8 for the cell, 16 for the node, 32 for the workload, 24 for the copy. The installation's block is `fd` and 40 bits of SHA-256 of its name ([RFC 4193](https://datatracker.ietf.org/doc/html/rfc4193) private addresses). Lasting addresses have node number `fffe`, services `ffff`. One address has exactly one image, so:
- nothing new is stored or sent: the core and older nodes work as before, and a node computes every address itself;
- every rule for IPv6 is made by the same code, from the same permission, as its rule for IPv4.

Cell and workload are 0 until the network row stores them (cells are not linked yet).

**Closed by default holds for IPv6 as well.**
- A permission between workloads opens the same port between the IPv6 images of the same copies. Nothing else opens anything over IPv6.
- Nothing outside the installation is reached over IPv6: `Outside` and blocks of addresses in a `NetworkPolicy` are IPv4 only, and there is no translation of IPv6 senders. What is left is refused, also while the network is not closed: copies reach only the installation's block over IPv6.
- Refusals use `reject with icmpx`. A plain `reject with icmp` in a table for both families rejects IPv4 only and lets IPv6 go on to the next rule.
- Copies cannot steer the machine: no router advertisements are taken on their links, inside them or on the tunnel, and the table drops advertisements and redirects that come from copies ([CVE-2020-10749](https://groups.google.com/d/msg/kubernetes-security-announce/BMb_6ICCfp8/l_39ibg1AwAJ)).
- Tested on three machines: `many-closed` tries every way between copies over both families against three random policies. A way that works over IPv6 and not over IPv4 fails the test, and between copies both must give the same answer. The one exception is a service of the caller's own workload: each family picks a copy by itself, and the caller always reaches itself. It passed with 3,600 ways and three policies. Outside machines, the nodes and a world behind one machine stay out over IPv6, also while the world is open over IPv4.

**Where it works**

| Part | IPv6 |
|---|---|
| Copies | address and default route through `fe80::1`, the node's end of the link, with a fixed hardware address |
| Between machines | WireGuard lets through the images of each node's ranges. A node with an older agent lets nothing through over IPv6 |
| `Service` | the image of its address leads to copies like the IPv4 one, for TCP and UDP. **Ports that Envoy serves are refused over IPv6**: the proxy calls copies with the caller's address, and a caller over IPv6 has no IPv4 address |
| Resolver | listens on the node's IPv6 address as well, and answers with IPv4 only |
| Edge | Envoy listens on `::` on a socket of its own (`IPV6_V6ONLY`), so callers over IPv4 keep their plain addresses in logs and checks |
| Machines without IPv6 (`ipv6.disable=1`) | copies get IPv4 only, as before |

**The machine keeps its own IPv6.** A machine that forwards IPv6 ignores router advertisements on interfaces with `accept_ra = 1` and loses the default route that came from them. The node sets those to `2` before it turns forwarding on. Docker does not do this, and machines lost their IPv6 default route ([Red Hat bug 1065001](https://bugzilla.redhat.com/show_bug.cgi?id=1065001)).

**Not built:** AAAA answers for a port that asks for them (`ipv6: true`, a new field that waits for the store format), IPv6 to the outside (it needs either public addresses for copies or translation), Envoy-served ports over IPv6, links between cells, cell and workload numbers in the address, eBPF.

| Source | Take | Do differently |
|---|---|---|
| [KEP-563](https://github.com/kubernetes/enhancements/tree/master/keps/sig-network/563-dual-stack) dual stack, kubernetes/enhancements `c8f520d6` | the first family of a cluster never changes (Services, rule 4), and Services from before stay as they were | Kubernetes allocates a second address and stores it (`clusterIPs`, `ipFamilyPolicy`). Ours is computed, so there is no policy field and no allocation that can fail |
| same, "kube-proxy Operation" | iptables and ip6tables driven side by side | one `inet` table, with each IPv6 rule written next to its IPv4 twin by the same code. Two proxiers could drift apart |
| same, "CoreDNS Operation" | AAAA records per address family of the Service | IPv4 answers only until a port asks: programs that try IPv6 first would reach ports that listen on IPv4 only |
| CVE-2020-10749, containernetworking/plugins before 0.8.6 | IPv4-only clusters were open to rogue router advertisements from containers | advertisements are switched off on both ends of each link and dropped in the table |
| Red Hat bug 1065001, docker/for-linux#1373 | forwarding switches off router advertisements on the machine | `accept_ra = 2` first |

## 6. Keys in the TPM

Status: built, 2026-12-22. Tested with TPMs in software (`swtpm`), not with a real chip.

A node has three keys of its own: who it is in TLS (`tls.key`), what envelopes with secrets and volume keys are encrypted for (`node.key`), and WireGuard (`tunnel.key`). On a machine with a TPM 2.0 they lie on the disk only in sealed form, as `<name>.cred`, and only this TPM opens them. There is nothing to switch on. The machine needs `/dev/tpmrm0` and the package `tpm2-tools`, whose libraries systemd loads. `kermanich setup` installs it where there is a TPM.

**What it protects, and what not**

| What happens | With a TPM | Without |
|---|---|---|
| The disks of a node leave without the machine, or somebody copies them or a backup of them | the keys do not open: no secrets, no volumes, no posing as the node | whoever has them is the node |
| **The same on a machine of the core** | **everything is open:** the key that unlocks OpenBao is a plain file, `/etc/openbao/seal.key` | everything is open |
| **The whole machine is stolen** | **everything is open:** it starts and unlocks itself, as after a power cut | everything is open |
| Somebody is root on the running machine | they can read the keys from the memory of the agent and take them along | the same |

- **The keys are sealed by the TPM, not made in it.** The agent has them in memory while it runs. TLS here uses Ed25519 and the envelopes X25519, and TPMs do neither in general. Keys that never leave the chip would need P-256 in the TLS of all parts and in the envelopes.
- **It is not tied to what the machine has booted** (PCRs). PCR 7, the usual choice, says which certificates Secure Boot used. A Debian installer on a USB stick gives the same value as the Debian on the disk, so it would not stop a thief of the whole machine. The other PCRs change with every update of the kernel or the firmware, and the node would not come back after it.
- **Old plain keys may still be readable.** When keys from before are sealed, their files are deleted, but the blocks of a disk and old backups can still hold them. If that matters, make new keys (below).

**When a key is sealed.** A new node seals its keys when it makes them. On a node from before, the plain files are sealed once two things are true: the courier has written down who the node is, and the upgrade is finished (`kermanich upgrade finish`). An agent of the release before would not find the plain files and would make new keys. The sealed file is opened once as a test before the plain one is deleted. If sealing fails, the plain file stays and the log says why.

**When the TPM does not open them,** after a new mainboard, a cleared TPM, or on another machine:

- **Nothing is deleted, and no key is replaced by itself.** The log says `ALERT` with the reason.
- The agent runs on without keys. Programs that run stay up with their disks. What needs a key waits: a disk that is closed does not open, and programs that need secrets do not start. A node that joined is `silent` and then `unreachable` for the core. On a machine with a core of its own, agent and core still talk over the local socket.
- It asks the TPM again every 30 s. When the keys open, the agent starts anew by itself.
- **After several power cuts in a short time a TPM can refuse everything for minutes or hours.** It takes a power cut for a wrong guess if a key below a guarded parent was in use, and the parent that `systemd-creds` makes is guarded. The agent therefore tells the TPM after each use that it is done (`TPM2_Shutdown`), and only a cut in the moment of opening counts. If it happens all the same, the log says so, and the keys open by themselves later. **Do not make new keys then.** Found on 2026-12-22 in a test with 200 faults: before that, every power cut counted, and the third within 1000 s locked the TPM of the test.
- **The data is not lost.** The keys of the volumes are in OpenBao, and the node gets them again in a new envelope as soon as it has new keys. They are lost only if OpenBao and all its backups are lost as well.

```
kermanich node replace-key n2        # where the core is: prints a token for 15 minutes
kermanich-node new-keys <token>      # on the machine: makes new keys, and shows the fingerprint
kermanich node accept n2 <fingerprint>
```

- It stays the same node, with its ID, address, labels, disks and copies. The old key counts until a person accepts the new one, and never after that. So this is also the answer when a key may have been copied.
- On a machine with a core of its own: `kermanich-node new-keys`, without a token. Whoever is root there can do everything anyway.
- The courier takes another key for envelopes only from a node that also has another identity than before, and the core tells it which identity TLS has proven. A node cannot change one without the other.
- The old keys stay in `/var/lib/kermanich-node/old-keys/<time>/`. Delete them when everything works.
- If the machine stops in the middle, the command or the next start of the agent finishes the work.
- `replace-key` is refused until `kermanich upgrade finish`. Do not use `new-keys` on a machine of the core before that either.

**When the core was restored from a backup** on another machine, it has a new key of its own, because that key is in no backup. A machine that ran on refuses it (`invalid peer certificate`), and its programs and disks go on. Its administrator tells it whom to believe:

```
kermanich node replace-key n2        # where the restored core is: prints a token for 15 minutes
kermanich-node new-core <token>      # on the machine, as root: looks for the old core, and changes nothing
kermanich-node new-core <token> --old-core-is-gone   # after you have looked at the old core
```

- The token carries the key of the restored core. The core has to prove that key before the machine sends it anything.
- The machine keeps its own keys, so it opens its envelopes as before, and the core knows it by its key. Nobody has to accept it.
- **The machine cannot tell a core that is lost from a network that is down.** Two cores that give orders to one disk destroy it. So without the last word nothing is changed: the command names the addresses at which it has looked. If a core that the machine knows still answers with its key, that word does not help either.
- Nothing is changed if the answer is for another node or installation, if one of the two is an installation for tests and the other is not, or if the machine knows that core already.
- The list of cores is written last and in one step. After a power cut the machine listens to the old ones or to the new one, and the same command goes on.
- A machine that joined an installation for tests before that was written down on the machine is refused, because the two seem to differ. It has to join anew.
- No core can order this from afar.
- A token that is older than 15 minutes still works for a machine that the core knows by its key: the machine proves itself by that key, and the core by the key in the token.
- Are the keys of the machine lost as well? Then `kermanich-node new-keys <token> --old-core-is-gone` brings the restored core with the new keys, after a person has accepted them. This was tried only in tests of the files, not on a machine. In every other case `new-keys` refuses a core that the machine does not know.

**Programs that were started after the backup** are unknown to the restored core. They run on and keep their disks, and nobody but a person ends them. `kermanich status` names them, and `kermanich why` names the one that keeps a disk:

```
kermanich-node copies                # on the machine: all copies, with their programs and disks
kermanich-node stop-copy <id>        # ends this one in the usual order. Its disks stay
```

The agent starts anew for that, which stops no other program. If the core does know the copy, it makes another one.

| Prior art read | What it does | What we do differently |
|---|---|---|
| Kubernetes `v1.34.0` (`f28b4c9e`), `cmd/kubeadm/app/discovery/token/token.go` (`validateClusterCA`) | A new node checks the CA of the cluster against a hash that it was given with the token | The same check, also for a machine that has joined already, and only while its old cores are gone |
| same, `pkg/kubelet/kubelet_pods.go` (`HandlePodCleanups`) | Kills pods that it runs and that are not wanted any more. After a restore of etcd that includes what is newer than the backup | We leave them alone, because they may have the newest data |

**Before a planned change of the mainboard:** write `tpm: off` into `/etc/kermanich/node.yaml` and restart the agent. The keys are plain files again. Remove the line after the change and restart, and the new TPM seals them. `tpm: off` is also for machines whose TPM makes trouble.

**Tested:** [`tpm-run.sh`](https://github.com/kermanich/core/blob/main/e2e/disks/tpm-run.sh) with a real core on two machines, each with an encrypted disk: both lose their TPM, the programs run on, a closed disk does not open, new keys open it, and the content is the same. Then a planned change.

**Not built:** sealing OpenBao's key on the machines of the core (designed in [`secret.md`](https://github.com/kermanich/design/blob/main/base-resources/secret.md)), a yes from outside at each start, a challenge at joining that proves the key is in a TPM, a list in `kermanich doctor` of nodes without a TPM (only their log says it).

| Source | Take | Do differently |
|---|---|---|
| systemd `e3041c1c`: `man/systemd-creds.xml` | `systemd-creds encrypt --with-key=tpm2` with a name that is part of the seal, so that one key cannot be put in the place of another | not `auto` or `host+tpm2`: the host key lies on the same disk, adds nothing against its thief, and is one more thing to lose. No signed PCR policy |
| same, `man/systemd-cryptenroll.xml` | always have a second way in, for the day the token is lost. PCRs over program code break with updates | the second way is not a recovery key per disk. The volume keys are in OpenBao, which has its own recovery file |
| tpm2-tss | used only through systemd | no TPM library in our programs |
| Kubernetes: kubernetes/enhancements `4bc1288e` | nothing to take: no KEP is about a TPM, and the kubelet keeps its client key in a file. (KEP-4205 is about pressure numbers of the kernel.) A kubelet that lost its key joins again with a bootstrap token | joining again keeps the node, its disks and its address, and needs a person |

## 7. Ways out to a server by its name

A database gives its backups to a server outside, `backup.to`. In a closed installation nobody gets out without a permission, and `NetworkPolicy` knows only blocks of addresses or all of the outside. So the core names the program, the server and the port (`NetworkState::ways_out`), and the agent opens exactly that.

- **An address** is open at once.
- **A name:** when a copy asks our resolver for exactly this name, the agent opens the addresses of the answer, for this copy and this port, and only then passes the answer on. So the addresses are those that the copy uses. A service in a cloud gives other ones to everybody who asks, and a look by the core would miss them.
- The answer waits at most 1 s for the kernel. If it takes longer, the first packet may be lost and comes again.
- **What a name says is not trusted.** Our own ranges, the machines, link-local addresses and the metadata services of clouds stay closed, whoever owns the name.
- An address stays for 48 hours after the copy was told it for the last time. Packets are looked up one by one, so a shorter time would end a long upload. For each copy and name there are at most 256; the one that was not told for the longest time goes first.
- If the core takes the permission back, the way is closed at once, also for open connections.
- The notes are in `/run/kermanich-node/ways-out`, so that uploads go on while the agent starts anew. A file that cannot be read opens nothing: the copies ask again.
- An agent that does not know this does not get the list (`ways-out-by-name` in its features), and the way stays closed there.
- Only over TCP and IPv4, like everything outside. A program that asks another resolver (DNS over HTTPS) gets no way out.

**Prior art read:** `toFQDNs` of Cilium, `v1.18.4`, Apache-2.0: `pkg/fqdn/cache.go` (a shortest life, a limit for each name, addresses that stay while a connection uses them) and `pkg/option/config.go` (`tofqdns-proxy-response-max-delay`). The same: the resolver opens the way before it answers. Different: whole names and no patterns; what one copy was told counts for this copy alone; no look at open connections, but a long time instead. Nothing was ported.

**Tested:** unit tests for who may ask, which answers count, how long and how many addresses stay, and the text of the rules, with our own ranges, the machines and the metadata services excluded. On machines with a real database: `postgres/e2e/two-machines/run.sh`, 2026-12-23 (`postgres/spec5.md`, section 6). `many-closed` with three machines, 2026-12-23 (`by_name` in `test-core/src/many.rs`: one port of one server for one program, a name that changes its address, a name that leads to a machine or to 169.254.169.254, a question with the address of another copy, new rules, a restart of the agent, the permission taken back). A name outside opened within 22 ms, and of 3,600 ways between copies each was as the policies say.
