#!/usr/bin/env bash
# debian:trixie with its stock ruleset (inet filter, policy accept) plus the
# table fail2ban adds (inet f2b-table: a reject rule at priority filter - 1):
# no table drops by default, so sush builds its own inet sush table and
# leaves both the stock table and the fail2ban table alone.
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

step "allow in port 8080 builds inet sush"
expect_exit 0 firewall allow in port 8080
last_not_contains 'f2b'
expect_contains 'sush: allow in port 8080' nft list chain inet sush sush_in
expect_not_contains 'sush' nft list table inet filter

step "the fail2ban table is unchanged"
capture nft -a list table inet f2b-table
last_not_contains 'sush'
last_same 'before the change' "$F2B_BEFORE"
capture cat /etc/sush/sush.nft
last_contains 'table inet sush'
last_not_contains 'f2b'

finish
