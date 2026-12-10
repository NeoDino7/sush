#!/usr/bin/env bash
# SSH lockout guard (debian-nft image): with SSH_CONNECTION set and no
# terminal, `default deny in` refuses and names --yes; with --yes it first
# allows the session's client, then sets the policy.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

export SSH_CONNECTION="203.0.113.7 50000 172.17.0.2 22"

step "no terminal: refuse and point at --yes (stdin is /dev/null)"
expect_exit 1 firewall default deny in
last_contains '--yes'
expect_not_contains 'policy drop' nft list ruleset

step "--yes adds the session rule first"
expect_exit 0 firewall --yes default deny in
capture nft list ruleset
last_contains 'ip saddr 203.0.113.7 tcp dport 22 accept'
last_contains 'policy drop'

finish
