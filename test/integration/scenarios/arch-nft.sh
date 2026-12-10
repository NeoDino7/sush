#!/usr/bin/env bash
# archlinux with its stock /etc/nftables.conf loaded: sush hooks into
# inet filter input, after the stock rules but before the trailing reject.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "load the stock ruleset"
expect_exit 0 nft -f /etc/nftables.conf

step "allow in port 80"
expect_exit 0 firewall allow in port 80
expect_order 'jump sush_in' 'reject' nft -a list chain inet filter input

finish
