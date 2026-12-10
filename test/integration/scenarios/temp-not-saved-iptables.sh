#!/usr/bin/env bash
# --temp rules stay out of the saved iptables rules (debian-iptables image,
# iptables-persistent): a temp rule and a permanent rule are both live, and
# /etc/iptables/rules.v4, which netfilter-persistent loads at boot, holds
# only the permanent one.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "an iptables ruleset that ends in REJECT, so sush picks iptables"
expect_exit 0 iptables -A INPUT -p tcp --dport 22 -j ACCEPT
expect_exit 0 iptables -A INPUT -j REJECT
expect_contains 'backend: iptables' firewall status

step "a temp rule and a permanent rule are both live"
expect_exit 0 firewall --temp allow in port 9000 proto tcp
expect_exit 0 firewall allow in port 9001 proto tcp
capture iptables -S
last_contains 'sush-temp: allow in port 9000 proto tcp'
last_contains 'sush: allow in port 9001 proto tcp'

step "only the permanent rule is saved"
capture cat /etc/iptables/rules.v4
last_contains 'sush: allow in port 9001 proto tcp'
last_not_contains '9000'

finish
