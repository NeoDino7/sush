#!/usr/bin/env bash
# gen-nft.sh: regenerate the nft ruleset fixtures in internal/firewall/testdata/nft/.
#
# Each fixture <name>.json is `nft -j list ruleset` exactly as nft prints it, and
# <name>.txt is `nft -a list ruleset` (human readable, with handles), both taken
# from the same throwaway container started with
#   docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW
# A container has its own network namespace, so every nft/iptables command below
# runs ONLY inside a container and never touches the host firewall. Do not copy
# these commands to the host.
#
# Usage (from any directory, needs docker and network access for apt/pacman):
#   bash test/fixtures/gen-nft.sh
# Re-running overwrites every fixture.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
out_dir="$repo_root/internal/firewall/testdata/nft"
mkdir -p "$out_dir"

debian_image=debian:trixie
arch_image=archlinux:latest

# Name of the container in flight, removed on exit if timeout killed the client.
current=""
cleanup() {
  if [[ -n "$current" ]]; then
    timeout 60 docker rm -f "$current" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Runs first in every container: strict mode, and move stdout to fd 3 so that
# package manager noise goes to stderr and stdout carries only the tar stream.
prelude='set -euo pipefail
exec 3>&1 1>&2'

# Runs last in every container: capture both listings and ship them as a tar.
finish='echo "$FIXTURE: $(nft --version)"
mkdir -p /out
nft -j list ruleset > "/out/$FIXTURE.json"
nft -a list ruleset > "/out/$FIXTURE.txt"
tar -C /out -cf - "$FIXTURE.json" "$FIXTURE.txt" >&3'

apt_nft='export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q nftables'

apt_iptables='export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q iptables nftables'

pacman_nft='pacman -Sy --noconfirm nftables'

# sush's own-table setup for both directions (see Task 5 "Behavior" in the plan).
# Passed into the container through the SUSH_NFT environment variable.
sush_nft='add table inet sush
add chain inet sush sush_in
add rule inet sush sush_in ct state established,related accept comment "sush-base"
add rule inet sush sush_in iif lo accept comment "sush-base"
add rule inet sush sush_in meta l4proto { icmp, ipv6-icmp } accept comment "sush-base"
add chain inet sush input { type filter hook input priority 10; policy accept; }
add rule inet sush input jump sush_in
add chain inet sush sush_out
add rule inet sush sush_out ct state established,related accept comment "sush-base"
add rule inet sush sush_out oif lo accept comment "sush-base"
add rule inet sush sush_out meta l4proto { icmp, ipv6-icmp } accept comment "sush-base"
add chain inet sush output { type filter hook output priority 10; policy accept; }
add rule inet sush output jump sush_out'

# capture NAME IMAGE SETUP: run SETUP in a fresh container of IMAGE, then write
# NAME.json and NAME.txt into $out_dir.
capture() {
  local name=$1 image=$2 setup=$3
  echo "== $name ($image)" >&2
  current="sush-fixture-$name-$$"
  timeout 600 docker run --rm --name "$current" \
    --cap-add NET_ADMIN --cap-add NET_RAW \
    -e FIXTURE="$name" -e SUSH_NFT="$sush_nft" \
    "$image" bash -c "$prelude
$setup
$finish" | tar -xf - -C "$out_dir" --no-same-owner
  current=""
}

capture debian-stock "$debian_image" "$apt_nft
nft -f /etc/nftables.conf"

capture arch-stock "$arch_image" "$pacman_nft
nft -f /etc/nftables.conf"

capture iptables-nft "$debian_image" "$apt_iptables
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -j REJECT"

capture two-droppers "$arch_image" "$pacman_nft
nft -f /etc/nftables.conf
nft add table inet other
nft add chain inet other input '{ type filter hook input priority 0; policy drop; }'"

capture sush-own "$debian_image" "$apt_nft
nft flush ruleset
printf '%s\n' \"\$SUSH_NFT\" | nft -f -"

echo "fixtures written to $out_dir" >&2
