#!/usr/bin/env bash
# debian:trixie with nftables and no manager: sush builds its own inet sush
# table, persists it through /etc/sush/sush.nft, and stays on nft (with a
# warning) when someone adds an iptables-nft DROP next to it.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "selection on a bare nftables host"
expect_contains 'backend: nft' firewall status

step "default deny in"
expect_exit 0 firewall default deny in
expect_contains 'policy drop' nft list ruleset

step "allow in from 1.1.1.1 port 53"
expect_exit 0 firewall allow in from 1.1.1.1 port 53
capture nft list ruleset
last_contains 'ip saddr 1.1.1.1'
last_contains 'sush: allow in from 1.1.1.1 port 53'

step "repeating the same allow is a no-op"
expect_exit 0 firewall allow in from 1.1.1.1 port 53
last_contains 'already present'

step "a third change, then the include line is still there exactly once"
expect_exit 0 firewall allow in port 22 proto tcp
expect_eq 1 grep -c 'include "/etc/sush/sush.nft"' /etc/nftables.conf

step "reloading /etc/nftables.conf restores the sush table"
expect_exit 0 nft flush ruleset
expect_not_contains 'table inet sush' nft list ruleset
expect_exit 0 nft -f /etc/nftables.conf
expect_contains 'table inet sush' nft list ruleset

step "a hand-made iptables ban is a blocklist, not a second firewall"
expect_exit 0 iptables -A INPUT -s 198.51.100.9 -j DROP
capture firewall status
last_contains 'backend: nft'
last_not_contains 'iptables-nft'

step "a hand-made iptables catch-all DROP does not move sush off nft, but is named"
expect_exit 0 iptables -A INPUT -j DROP
capture firewall status
last_contains 'backend: nft'
last_match 'warning:.*iptables-nft'

step "delete"
expect_exit 0 firewall delete allow in from 1.1.1.1 port 53
expect_not_contains 'sush: allow in from 1.1.1.1 port 53' nft list ruleset

finish
