# Private images, encrypted disks, snapshots, files on NFS, IPv6, keys in the TPM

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

**What you see:** `ImageRefused` when the registry says no to who we are, `ImageNotFound` when it knows no such image (many registries say this instead of no), `SecretsUnavailable` when the courier cannot be asked.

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
- **The disk must not run full because of them.** A full pool stops every volume of the machine. From 60 % in use the node looks every second. From 70 % it takes no new snapshots. From 80 % the oldest snapshot of the machine goes, whatever volume it belongs to, then the next one. A volume is never touched. The volume says `note: the disk for volumes is nearly full…`. Data and metadata of the pool both count.
- **Snapshots do not count as promised room**, because they go when it is needed. So a volume of the size that was promised can always be filled, but snapshots may be gone earlier than `keep` says.
- **The trash keeps them:** a volume that comes back has its snapshots. Whoever destroys a volume destroys them too, and the question says so.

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

**Before a planned change of the mainboard:** write `tpm: off` into `/etc/kermanich/node.yaml` and restart the agent. The keys are plain files again. Remove the line after the change and restart, and the new TPM seals them. `tpm: off` is also for machines whose TPM makes trouble.

**Tested:** [`tpm-run.sh`](https://github.com/kermanich/core/blob/main/e2e/disks/tpm-run.sh) with a real core on two machines, each with an encrypted disk: both lose their TPM, the programs run on, a closed disk does not open, new keys open it, and the content is the same. Then a planned change.

**Not built:** sealing OpenBao's key on the machines of the core (designed in [`secret.md`](https://github.com/kermanich/design/blob/main/base-resources/secret.md)), a yes from outside at each start, a challenge at joining that proves the key is in a TPM, a list in `kermanich doctor` of nodes without a TPM (only their log says it).

| Source | Take | Do differently |
|---|---|---|
| systemd `e3041c1c`: `man/systemd-creds.xml` | `systemd-creds encrypt --with-key=tpm2` with a name that is part of the seal, so that one key cannot be put in the place of another | not `auto` or `host+tpm2`: the host key lies on the same disk, adds nothing against its thief, and is one more thing to lose. No signed PCR policy |
| same, `man/systemd-cryptenroll.xml` | always have a second way in, for the day the token is lost. PCRs over program code break with updates | the second way is not a recovery key per disk. The volume keys are in OpenBao, which has its own recovery file |
| tpm2-tss | used only through systemd | no TPM library in our programs |
| Kubernetes: kubernetes/enhancements `4bc1288e` | nothing to take: no KEP is about a TPM, and the kubelet keeps its client key in a file. (KEP-4205 is about pressure numbers of the kernel.) A kubelet that lost its key joins again with a bootstrap token | joining again keeps the node, its disks and its address, and needs a person |
