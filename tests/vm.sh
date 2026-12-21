#!/bin/bash
# Every test that needs a real machine. Runs INSIDE a VM that may break, as root:
#   vm.sh <folder with the built programs>          everything, then a reboot
#   vm.sh <folder> <scenario>...                    only these
#   vm.sh after-reboot                              called by systemd after the reboot
# The reboot test goes on by itself. Its result: journalctl -u kermanich-node-test
set -uo pipefail
here=$(dirname "$(readlink -f "$0")")
core=/usr/local/bin/node-test-core
failed=0
run() {
    local begin=$SECONDS
    echo "== $1"
    timeout 600 $core "$1" || failed=1
    echo "   $((SECONDS - begin)) s"
}
if [ "$1" = after-reboot ]; then
    systemctl disable kermanich-node-test
    run rebooted-without-core
    run rebooted
    [ $failed = 0 ] && echo "ALL PASSED after the reboot" || echo "FAILED after the reboot"
    exit $failed
fi
built=$1
shift
"$here"/install.sh "$built" || exit 1
install -m 0755 "$built"/node-test-core "$built"/node-test-probe /usr/local/bin/
if [ $# -gt 0 ]; then
    for s in "$@"; do run "$s"; done
    exit $failed
fi
for s in basic order failures jobs volumes encrypted cloud-disk secrets edge weights edge-numbers proxy-dies weight-changes host certificates tokens sessions containment hostile holders damaged rolling full-scratch full-disk network-heals connections crowd thirty; do
    run $s
done
run before-reboot
[ $failed = 0 ] && echo "ALL PASSED before the reboot" || echo "FAILED before the reboot"
install -m 0755 "$here"/vm.sh /usr/local/bin/kermanich-node-vm-test
cat > /etc/systemd/system/kermanich-node-test.service <<UNIT
[Unit]
After=kermanich-node.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/kermanich-node-vm-test after-reboot
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable kermanich-node-test
systemctl reboot
exit $failed
