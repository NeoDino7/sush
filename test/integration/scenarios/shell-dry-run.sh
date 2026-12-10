#!/usr/bin/env bash
# The sush prompt with --dry-run (debian-nft image, stock ruleset loaded): a
# firewall line prints the native commands and "dry run: nothing changed",
# and neither the ruleset nor /etc/nftables.conf changes. Fed twice: through
# a pipe (without a terminal sush reads plain lines), and through a pty from
# script, which opens the real sush> line editor. That editor asks for the
# cursor position (ESC[6n) before each prompt and waits for the reply, so
# the input carries an ESC[1;1R reply in front of each line.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

step "the stock ruleset"
expect_exit 0 nft -f /etc/nftables.conf
capture nft list ruleset
RULES_BEFORE=$LAST_OUT
capture cat /etc/nftables.conf
CONF_BEFORE=$LAST_OUT

# nothing_changed checks the ruleset, the nftables config and /etc/sush.
nothing_changed() {
	capture nft list ruleset
	last_not_contains '8080'
	last_same 'before the dry run' "$RULES_BEFORE"
	capture cat /etc/nftables.conf
	last_same 'before the dry run' "$CONF_BEFORE"
	expect_exit 1 test -e /etc/sush
}

step "piped input"
capture bash -c "printf 'firewall allow in port 8080\nexit\n' | sush --dry-run"
last_exit 0
last_contains '> nft -f -'
last_contains 'th dport 8080 accept comment "sush: allow in port 8080"'
last_contains '> tee /etc/sush/sush.nft'
last_contains 'dry run: nothing changed'
nothing_changed

step "the sush> prompt on a pty"
capture bash -c "printf '\033[1;1Rfirewall allow in port 8080\r\033[1;1Rexit\r' | script -qec 'sush --dry-run' /dev/null"
last_exit 0
last_contains 'sush> '
last_contains '> nft -f -'
last_contains 'th dport 8080 accept comment "sush: allow in port 8080"'
last_contains '> tee /etc/sush/sush.nft'
last_contains 'dry run: nothing changed'
nothing_changed

finish
