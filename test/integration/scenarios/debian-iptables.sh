#!/usr/bin/env bash
# debian:trixie with iptables-persistent and a ruleset ending in REJECT: sush
# refuses while two rulesets drop, picks iptables once only iptables drops,
# lands its jump before the REJECT, saves rules.v4, and stays on iptables
# (sticky, with a warning) when the second ruleset comes back.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "an iptables ruleset that ends in REJECT"
expect_exit 0 iptables -A INPUT -p tcp --dport 22 -j ACCEPT
expect_exit 0 iptables -A INPUT -j REJECT

step "a second dropping ruleset makes sush refuse"
expect_exit 0 nft add table inet other
expect_exit 0 nft add chain inet other input '{ type filter hook input priority 0; policy drop; }'
expect_exit 1 firewall allow in port 80
last_contains '2 rulesets'
expect_exit 0 nft delete table inet other

step "selection with only iptables dropping"
expect_contains 'backend: iptables' firewall status

step "allow in port 80 jumps in before the REJECT"
expect_exit 0 firewall allow in port 80
expect_order '-j SUSH-INPUT' '-j REJECT' iptables -S INPUT
expect_contains 'SUSH-INPUT' cat /etc/iptables/rules.v4

step "sticky: the second ruleset comes back, sush stays and warns"
expect_exit 0 nft add table inet other
expect_exit 0 nft add chain inet other input '{ type filter hook input priority 0; policy drop; }'
expect_exit 0 firewall allow in port 81
last_match 'warning:.*inet other'

finish
