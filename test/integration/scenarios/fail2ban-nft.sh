#!/usr/bin/env bash
# archlinux with its stock ruleset (inet filter, policy drop) plus the table
# fail2ban adds (inet f2b-table: a reject rule at priority filter - 1): sush
# puts its rule into chain sush_in of inet filter and never adopts the
# fail2ban table, live or in its snapshot.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "the stock ruleset and a fail2ban table"
expect_exit 0 nft -f /etc/nftables.conf
load_f2b_table
capture nft -a list table inet f2b-table
F2B_BEFORE=$LAST_OUT

step "selection: inet filter is the firewall, the fail2ban table is not"
capture firewall status
last_contains 'backend: nft'

step "allow in port 8080 lands in inet filter"
expect_exit 0 firewall allow in port 8080
last_not_contains 'f2b'
expect_contains 'sush: allow in port 8080' nft list chain inet filter sush_in
expect_contains 'jump sush_in' nft list chain inet filter input
expect_not_contains 'inet sush' nft list tables

step "the fail2ban table is unchanged"
capture nft -a list table inet f2b-table
last_not_contains 'sush'
last_same 'before the change' "$F2B_BEFORE"
capture cat /etc/sush/sush.nft
last_contains 'table inet filter'
last_not_contains 'f2b'

finish
