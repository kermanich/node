#!/bin/bash
# Prepares one of several machines that exist only for tests, as root, for `node-test-core many-*`:
#   many.sh first|other <folder with the built programs> <own address> <address of the first>
# On the first one run afterwards: OTHERS=<addresses, by comma> node-test-core many-talk
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
install -m 0755 "$2"/node-test-core "$2"/node-test-probe /usr/local/bin/
"$here"/install.sh "$2"
if [ "$1" = other ] && [ ! -e /var/lib/kermanich-node/joined ]; then
    # Nobody has told this machine who it is.
    systemctl stop kermanich-node
    rm -rf /etc/kermanich/installation.yaml /var/lib/kermanich-node/*
fi
cat > /etc/kermanich/node.yaml <<YAML
plainHttpRegistries: ["127.0.0.1:5555", "$4:5555"]
YAML
systemctl stop kermanich-test-hand 2>/dev/null || true
systemctl reset-failed kermanich-test-hand 2>/dev/null || true
systemd-run --quiet --unit kermanich-test-hand node-test-probe hand "$3:5001" only-for-tests
[ "$1" = other ] || systemctl restart kermanich-node
