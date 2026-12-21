#!/bin/bash
# Installs the agent on this machine, as root: install.sh <folder with the built programs>
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
for p in crun cryptsetup nft conntrack ip lvcreate thin_check mkfs.ext4; do
    command -v "$p" >/dev/null || { echo "$p is missing: apt install crun cryptsetup-bin nftables conntrack iproute2 lvm2 thin-provisioning-tools e2fsprogs"; exit 1; }
done
systemctl stop kermanich-node 2>/dev/null || true
install -m 0755 "$1"/kermanich-node "$1"/kermanich-hold /usr/local/bin/
install -m 0644 "$here"/../dist/*.service "$here"/../dist/*.slice /etc/systemd/system/
mkdir -p /etc/kermanich
[ -e /etc/kermanich/installation.yaml ] || cat > /etc/kermanich/installation.yaml <<'YAML'
installation: laptop
cell: a1
node:
  id: 01k9x3m7q2v8r4t6w0y1z5abcd
  name: kerm1
YAML
[ -e /etc/kermanich/node.yaml ] || cat > /etc/kermanich/node.yaml <<'YAML'
plainHttpRegistries: ["127.0.0.1:5555"]
YAML
systemctl daemon-reload
systemctl enable --now kermanich-copies kermanich-node
