#!/usr/bin/env bash
# almalinux:9 with firewalld: rich rules get ascending priorities from 1000 in
# both the runtime and the permanent config, outbound rules create the
# sush-out policy, and delete removes from both.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "start firewalld"
start_firewalld || finish

step "selection"
expect_contains 'backend: firewalld' firewall status

step "two adds get priorities 1000 and 1001"
expect_exit 0 firewall allow in from 1.1.1.1 port 53
expect_exit 0 firewall allow in port 8080 proto tcp
capture firewall-cmd --list-rich-rules
last_contains 'priority="1000"'
last_contains 'priority="1001"'
capture firewall-cmd --permanent --list-rich-rules
last_contains 'priority="1000"'
last_contains 'priority="1001"'

step "an outbound rule creates the sush-out policy"
expect_exit 0 firewall allow out to 9.9.9.9 port 53
expect_contains 'sush-out' firewall-cmd --get-policies

step "delete removes from runtime and permanent"
expect_exit 0 firewall delete allow in from 1.1.1.1 port 53
expect_not_contains '1.1.1.1' firewall-cmd --list-rich-rules
expect_not_contains '1.1.1.1' firewall-cmd --permanent --list-rich-rules

finish
