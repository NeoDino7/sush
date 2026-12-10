#!/usr/bin/env bash
# --temp rules are live but never saved (debian-nft image): /etc/sush/sush.nft
# holds only permanent rules, so reloading /etc/nftables.conf (what a reboot
# does: flush ruleset, then the include) drops the temp rule and keeps the
# permanent one. Adding a temp rule again without --temp makes it permanent
# in place and saves it.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "a temp rule and a permanent rule are both live"
expect_exit 0 firewall --temp allow in port 9000 proto tcp
expect_exit 0 firewall allow in port 9001 proto tcp
capture nft list ruleset
last_contains 'sush-temp: allow in port 9000 proto tcp'
last_contains 'sush: allow in port 9001 proto tcp'

step "only the permanent rule is saved"
capture cat /etc/sush/sush.nft
last_contains 'sush: allow in port 9001 proto tcp'
last_not_contains '9000'

step "reboot: reload /etc/nftables.conf"
expect_contains 'flush ruleset' cat /etc/nftables.conf
expect_exit 0 nft -f /etc/nftables.conf
capture nft list ruleset
last_contains 'sush: allow in port 9001 proto tcp'
last_not_contains '9000'

step "the temp rule again, then without --temp: made permanent and saved"
expect_exit 0 firewall --temp allow in port 9000 proto tcp
expect_contains 'sush-temp: allow in port 9000 proto tcp' nft list ruleset
expect_exit 0 firewall allow in port 9000 proto tcp
last_contains 'making it permanent'
capture nft list ruleset
last_contains 'sush: allow in port 9000 proto tcp'
last_not_contains 'sush-temp:'
expect_contains 'sush: allow in port 9000 proto tcp' cat /etc/sush/sush.nft

finish
