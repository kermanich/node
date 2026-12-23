#!/bin/bash
# The tests of the agent that need a real LVM: power cuts, killed commands, damage. For a fresh virtual machine
# with Debian 13 and nothing else, as root. It loads the machine for some minutes, and needs 10 GiB of disk and 2 GiB
# of memory:
#
#   cargo test -p kermanich-node --no-run      # says where the program with the tests is
#   real-disks.sh <that program> [filter]      # ROUNDS=60: power cuts. KILLS=60: killed snapshot commands
#
# The disks are files in /var/tmp/real-disks. The end says how many tests failed.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "it needs root" >&2; exit 2; }
t=$(readlink -f "${1:?the program with the tests}") filter=${2:-real_disks}
export DEBIAN_FRONTEND=noninteractive TMPDIR=/var/tmp/real-disks
p="cryptsetup-bin lvm2 thin-provisioning-tools e2fsprogs"
dpkg -s $p >/dev/null 2>&1 || { apt-get -qq update && apt-get -o DPkg::Lock::Timeout=300 -qqy install --no-install-recommends $p >/dev/null; } || exit 2
mkdir -p $TMPDIR; cd /
uname -r; dpkg-query -W $p
"$t" "$filter" --ignored --test-threads=1 --nocapture 2>&1 | tee $TMPDIR/log
code=${PIPESTATUS[0]}
echo "== what was repaired on the way"
grep -oE '[0-9]+ of [0-9]+ commands failed.*|after SIGKILL.*|had stopped it|was not finished before a cut|LVM does not know device|only half active|ALERT.*' $TMPDIR/log | sort | uniq -c
grep -q 'running 0 tests' $TMPDIR/log && { echo "no test ran: is this the program with the tests?"; exit 2; }
[ "$code" = 0 ] || dmesg | grep -iE 'device-mapper|ext4|dm-' | tail -20
exit "$code"
