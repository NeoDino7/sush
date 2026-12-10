#!/usr/bin/env bash
# debian:trixie with ufw enabled and a hand-made `ufw allow 80`: sush appends
# tagged ufw rules, warns about shadowed rules, and refuses --temp.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "enable ufw with an existing rule"
expect_exit 0 ufw --force enable
expect_exit 0 ufw allow 80

step "selection"
expect_contains 'backend: ufw' firewall status

step "allow in from 1.1.1.1 port 53"
expect_exit 0 firewall allow in from 1.1.1.1 port 53
expect_contains '1.1.1.1' ufw status

step "a rule behind the hand-made allow 80 never matches"
expect_stderr_contains 'never matches' firewall deny in from 5.5.5.5 port 80
last_exit 0

step "delete"
expect_exit 0 firewall delete allow in from 1.1.1.1 port 53
expect_not_contains '1.1.1.1' ufw status

step "--temp is refused"
expect_exit 1 firewall --temp allow in port 9
last_contains 'runtime-only'

finish
