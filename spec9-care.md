# Spec 9: the machine looked after

Built: all three sections. Tested in VMs only: with a stand-in for `smartctl`, and with NUT's own `dummy-ups`.

Three things that a cloud does for its machines and bare metal does not: it watches the hardware, installs
updates, and survives a power cut. One idea holds all three together: **the agent says facts, the core
decides, one machine at a time.**

| | Agent (this repository) | Core (`control/src/upkeep/`) |
|---|---|---|
| Hardware | reads it, says it with every pulse | alerts; closes or drains if the owner has declared it |
| Updates | says what is due; installs and reboots when told | order, budget, window, watch, stop |
| UPS | reads `upsd`, says what it said | no new work on battery; the order of an ordered shutdown |

## Declared by the owner
One object `Upkeep` for the whole installation, in Git like the rest. **Without it there are alerts and
nothing else:** no machine is closed, drained, updated or rebooted.

```yaml
kind: Upkeep
name: machines
spec:
  health:
    close: [memory, disk]            # no new programs on a machine with such a fault
    drain:                           # and move them away, only for what stands here
      correctedErrors: 1000          # of memory, within 24 hours
      disk: failing
  updates:
    window: {days: [sat, sun], from: "02:00", until: "05:00", zone: Europe/Berlin}
    watch: 10m
    except: [n7]
```
The UPS stands on the machine that hangs on it, in `/etc/kermanich/node.yaml`: `ups: rack1@10.0.0.5:3493`.
It is a fact of the wiring, and the machine must know it when the core is away.

## 1. Hardware
| Part | Read from | Alert | 
|---|---|---|
| Memory | EDAC counters; `HardwareCorrupted` in `/proc/meminfo`; machine checks in the kernel log | any uncorrected error: urgent. 50 corrected ones within 24 h: not urgent |
| Disks | `smartctl --json` every 30 minutes, never waking a sleeping disk; "critical medium error" in the kernel log | the disk says that it fails: urgent. Spare below its limit, 90 % worn, unreadable places: not urgent |
| Heat | `hwmon` sensors that name their own limit; throttle counters | at the limit for 2 minutes: urgent. Slowed down by heat for 10 minutes: not urgent |
| Network | ports and members of a bond that had a carrier once and have none | after 2 minutes, not urgent |

- **Unknown is a state of its own.** A part that cannot be read is `unknown`, with the reason. It is never
  shown as well, never closes or drains, and never ends an alert or a close. A part that was readable before and
  is not now gives an alert of its own.
- **A machine without ECC memory says nothing about its memory.** A bad cell there shows only in a memory test.
  `kermanich node health` says so in words.
- Only lines that the kernel itself wrote count (facility 0): a program may write to `/dev/kmsg` too.
- A disk that was there and has vanished is a fault until the next boot. Sticks and cards that can be pulled out are
  not looked at. The disk of a virtual machine has no SMART and is unknown.
- Counters begin anew with each boot. The agent keeps 24 hourly sums on disk, so a reboot hides nothing.
- `close` stays until a person says `kermanich node open`, because a fault that went away has not been
  repaired. Whoever opens it accepts exactly the faults of that moment: a new one closes it again.
- `drain` only if everything else is calm (below).

## Calm: the one budget
Drains for hardware and updates ask the same question, and any "no" stops both. Something that runs already is
finished. A no is a sentence, and `kermanich updates` shows it.
- Every other machine is ready, not drained by anybody, not blocked, and without a serious fault.
- Every program is ready. One that has not been ready for more than a day counts no more: a program that nobody
  repairs must not hold up security for ever.
- Every member of the store answers, and without this machine more than half of the votes are left. So never
  with one or two members.
- No machine is on battery, and no release of kermanich is half installed.

## 2. Updates
1. **Look.** Once a day at a moment of its own each agent runs `apt-get update` and simulates. It says which
   packages of a `security` archive are due, whether a reboot is due, and why.
2. **Plan.** `kermanich updates` reads only: which machines, in which order, why, what stops in place because its
   disk lies there, and what is in the way. Machines without a member come first, the member that leads last.
3. **One machine:** drain → install exactly the versions of the plan → reboot if due → back with a new boot ID →
   drain ends → watch → next. If it leads, it hands over the lead first.
4. **Stop.** A machine that does not come back within 15 minutes, a failed install, or anything that is not
   calm during the watch stops everything until a person says `kermanich updates start`, with an urgent alert.
   A drain that does not end within 30 minutes is taken back. The machine is skipped and named, and the next is tried.
- An order carries the boot ID that it is meant for. An agent that has another one has done it already, so
  no order reboots twice.
- `apt-get --no-remove`, own settings files are kept, held packages stay. What would remove a package is not done.
- A reason for a reboot that is still there after the reboot is no reason for another one.
- A reboot is due when `/run/reboot-required` says so, a newer kernel is installed than runs, or a running program
  of the system uses a library that was replaced.
- `updates.window` only governs the start of a machine. `kermanich updates start` starts without it, and
  `kermanich updates stop` lets no other machine begin.
- The kernel and kermanich have separate ways: `kermanich upgrade` is untouched, and neither begins while the other is
  half done. The A/B images of the design replace step 3's install later; everything around it stays.
- A machine that boots slowly may count as lost meanwhile. Whoever takes the power of lost machines (`core/spec8-metal.md`)
  asks `upkeep::updates::restarts` first, or it cuts a machine that is just starting. **That question is not asked yet.**
- `unattended-upgrades` may stay for installing, but must not reboot by itself. The plan warns if it does.

## 3. UPS
The agent asks `upsd` every 5 seconds for `ups.status`, `battery.charge` and `battery.runtime`, read only.

| Status | Means | What follows |
|---|---|---|
| `OL` | mains | nothing. Ends what follows from `OB` |
| `OB` | battery | an alert. The machine takes no new programs; no updates, no drains |
| `OB` with `LB`, or `FSD`, two answers in a row | low | ordered shutdown of the machines on this UPS |
| `CAL` | it tests itself | nothing |
| no answer, stale, `WAIT` | unknown | an alert. **Never a shutdown.** What followed from `OB` stays |

**The ordered shutdown** goes in four steps over all machines that say `low`:
programs → databases, numbered programs and all that writes to a disk → machines without a member off → members off.
A step ends when every machine has done it, or after its time (65, 65 and 90 seconds). Nothing is written down as
stopped, so everything starts again with the machines. There is no way back after the first step, as in `upsmon`: a
machine that turned round half way is worse than one that restarts.
- If the core gives no order for 30 seconds, each agent does the same alone: programs, databases, off.
  A machine with a member waits 90 seconds longer than the others.
- How far a machine has come stands in memory only (`/run`). After a start it begins at the beginning, whatever the
  core still has written down.
- If mains is back when a machine would switch off, it starts again instead. Otherwise nobody would switch it on.
- What switches the power off at the UPS, so that the machines start when mains is back, is NUT's own `upsmon` on
  the machine with the cable. The boards must be set to start with power. There `upsmon` must not switch the machine off
  by itself, or it goes first and takes `upsd` with it: `SHUTDOWNCMD "/usr/bin/true"`, and `POWERDOWNFLAG` as
  usual, so that the end of the machine tells the UPS to cut the power. Not tried with a real UPS.
- NUT's protocol has no proof of who answers. Whoever can answer for `upsd` can turn the machines off, so
  `ups:` accepts only private addresses, and belongs on a management network.

## Prior art read
| Source | Licence | What | Different here |
|---|---|---|---|
| node-problem-detector `e63a17cc2182`, `config/kernel-monitor.json` | Apache-2.0 | messages of the kernel about hardware | a condition there is told as well when its monitor is silent; here it is unknown |
| node_exporter `c6e43ff0230c`, `collector/edac_linux.go`, `cpu_linux.go` | Apache-2.0 | files of EDAC and the throttle counters | an error in one controller drops all there; here one part |
| rasdaemon `2ef0f09d83a7`, `misc/rasdaemon.env`, `actions/ras-page-isolation.c` | GPL-2.0, read only | 50 corrected errors in 24 h as the limit for a page | we count by module and never take pages away |
| smartmontools `2c2bd31b8380`, `src/smartctl.8.in`, `src/nvmeprint.cpp` | GPL-2.0, runs as a program | bits of the exit status, names in the JSON | exit bits 0 to 2 are "unknown", not "failed" |
| kured `84d4f136eb0d`, `cmd/kured/main.go` | Apache-2.0 | sentinel, lock, window, blocking by alerts | its lock is released as soon as the machine is up again, and there is no watch and no stop. Members are not known to it |
| Flatcar update operator `09311b826403`, `pkg/operator/operator.go`; locksmith `6ea5e7c73bb8`, `README.md` | Apache-2.0 | one that decides, agents that ask; at most one; windows | the lock of a machine that never comes back holds up all others without telling anybody |
| unattended-upgrades `a191831d12c1`, `unattended-upgrade`, `data/50unattended-upgrades.Debian` | GPL-2.0, read only | origin `Debian-Security`, own files kept, a check of the power | the core gives the moment, and the versions are those of the plan |
| Kubernetes docs `49972e7ce628`, `concepts/cluster-administration/node-shutdown.md`, `kubeadm-upgrade.md` | CC BY 4.0 | shutdown in phases by priority; members one at a time | phases over all machines and not one by one |
| NUT `425175de1641`, `docs/net-protocol.txt`, `clients/upsmon.c` (`is_ups_critical`), `docs/man/dummy-ups.txt` | GPL-2.0+, runs as a program | the protocol; `OB` and `LB` together; no way back after `FSD` | `upsmon` takes a UPS that was on battery and went silent for low. Here silence never turns anything off |
