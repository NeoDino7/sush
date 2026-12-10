#!/usr/bin/env bash
# SSH lockout guard through sudo (debian-nft image): the user admin has
# SSH_CONNECTION in its shell, as after an SSH login, and runs sush with
# sudo, which drops the variable. sush reads it from its parent processes,
# so `sudo firewall default deny in` still refuses without a terminal and
# names --yes, and with --yes allows the session's client first.
# The variable is then only in the environ of sudo itself (setuid, with
# admin's real uid), which root can read only with CAP_SYS_PTRACE: every
# root on a host has it, a container's root only when run.sh adds it.
set -u
# shellcheck source-path=SCRIPTDIR/..
# shellcheck source=lib.sh
. /it/lib.sh
ln -sf /usr/local/bin/sush /usr/local/bin/firewall

# Only admin's shell carries the session, never this root shell.
unset SSH_CONNECTION
SSH_ENV='export SSH_CONNECTION="203.0.113.7 50000 172.17.0.2 22"'
# shellcheck disable=SC2016 # expanded by the shells su and sudo start
SHOW='echo "SSH_CONNECTION=${SSH_CONNECTION:-unset}"'

step "root may read other processes' environ (CAP_SYS_PTRACE, bit 19)"
CAP_EFF=$(awk '/^CapEff:/ {print $2}' /proc/self/status)
if (((0x$CAP_EFF >> 19) & 1)); then
	ok_note "CapEff $CAP_EFF includes CAP_SYS_PTRACE"
else
	fail_note "CapEff $CAP_EFF lacks CAP_SYS_PTRACE; run.sh must start this container with --cap-add SYS_PTRACE"
fi

step "admin's shell has SSH_CONNECTION, sudo drops it"
expect_eq 'SSH_CONNECTION=203.0.113.7 50000 172.17.0.2 22' su admin -c "$SSH_ENV; $SHOW"
expect_eq 'SSH_CONNECTION=unset' su admin -c "$SSH_ENV; sudo sh -c '$SHOW'"

step "no terminal: sudo firewall refuses and points at --yes (stdin is /dev/null)"
expect_exit 1 su admin -c "$SSH_ENV; sudo firewall default deny in"
last_contains 'lock out your SSH session from 203.0.113.7'
last_contains '--yes'
expect_not_contains 'policy drop' nft list ruleset

step "sudo firewall --yes adds the session rule first"
expect_exit 0 su admin -c "$SSH_ENV; sudo firewall --yes default deny in"
capture nft list ruleset
last_contains 'ip saddr 203.0.113.7 tcp dport 22 accept'
last_contains 'policy drop'

step "an SSH session whose SSH_CONNECTION is out of reach: refuse, do not pass silently"
# A copy of bash named sshd stands in for the session process; no process
# carries SSH_CONNECTION. A second command keeps bash from exec-ing su in
# its place, so the sshd-named process stays an ancestor.
expect_exit 0 firewall default allow in
cp /bin/bash /tmp/sshd
expect_exit 1 /tmp/sshd -c "su admin -c 'sudo firewall default deny in'; exit \$?"
last_contains 'cannot read SSH_CONNECTION'
last_contains '--yes'
expect_not_contains 'policy drop' nft list ruleset

finish
