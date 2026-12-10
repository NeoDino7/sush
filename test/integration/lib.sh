# shellcheck shell=bash
# Assertion helpers for the sush integration scenarios.
#
# Scenarios source this file as /it/lib.sh inside a test container. Every
# command runs with stdin from /dev/null (nothing can prompt and wait) and a
# timeout. Assertions never exit: they print "ok: <desc>" or "FAIL: <desc>"
# plus the command's output, and count. A scenario ends with `finish`, which
# exits 1 when any assertion failed.
#
# One-shot assertions run a command and check it:
#   expect_exit <code> <cmd...>            exit status is <code>
#   expect_contains <needle> <cmd...>      stdout or stderr contains <needle>
#   expect_not_contains <needle> <cmd...>  neither stdout nor stderr contains it
#   expect_stderr_contains <needle> <cmd...>
#   expect_match <ERE> <cmd...>            some line of stdout or stderr matches
#   expect_eq <text> <cmd...>              stdout, trimmed, equals <text>
#   expect_order <first> <second> <cmd...> both appear on stdout, <first> on an
#                                          earlier line than <second>
# The same checks against the last command without running it again:
#   capture <cmd...>, then last_exit, last_contains, last_not_contains,
#   last_stderr_contains, last_match, last_eq, last_order.

IT_PASSED=0
IT_FAILED=0
IT_CMD_TIMEOUT=${IT_CMD_TIMEOUT:-60}
LAST_CMD=
LAST_OUT=
LAST_ERR=
LAST_RC=0
_IT_TMP=$(mktemp -d)

# _it_render prints argv as a readable, shell-like command line.
_it_render() {
	local a s=
	for a in "$@"; do
		case $a in
		'' | *[[:space:]\'\"\$\;\&\|\<\>\(\)\{\}\*\?\\]*)
			a="'${a//\'/\'\\\'\'}'"
			;;
		esac
		s+="${s:+ }$a"
	done
	printf '%s' "$s"
}

# _it_indent prints its first argument with every line indented.
_it_indent() {
	[ -n "$1" ] || return 0
	printf '%s\n' "$1" | sed 's/^/    /'
}

_it_ok() {
	IT_PASSED=$((IT_PASSED + 1))
	printf 'ok: %s\n' "$1"
}

# _it_fail records a failure and shows the last captured command.
_it_fail() {
	IT_FAILED=$((IT_FAILED + 1))
	printf 'FAIL: %s\n' "$1"
	printf '  command: %s (exit %s)\n' "$LAST_CMD" "$LAST_RC"
	if [ -n "$LAST_OUT" ]; then
		printf '  stdout:\n'
		_it_indent "$LAST_OUT"
	fi
	if [ -n "$LAST_ERR" ]; then
		printf '  stderr:\n'
		_it_indent "$LAST_ERR"
	fi
	if [ -z "$LAST_OUT" ] && [ -z "$LAST_ERR" ]; then
		printf '  (no output)\n'
	fi
}

# fail_note records a failure that is not about a captured command.
fail_note() {
	IT_FAILED=$((IT_FAILED + 1))
	printf 'FAIL: %s\n' "$1"
	shift
	local line
	for line in "$@"; do
		_it_indent "$line"
	done
}

ok_note() {
	_it_ok "$1"
}

# step prints a heading so long scenario logs are easy to scan.
step() {
	printf -- '-- %s\n' "$*"
}

# capture runs a command once and keeps its stdout, stderr and exit status.
capture() {
	LAST_CMD=$(_it_render "$@")
	timeout "$IT_CMD_TIMEOUT" "$@" </dev/null >"$_IT_TMP/out" 2>"$_IT_TMP/err"
	LAST_RC=$?
	LAST_OUT=$(cat "$_IT_TMP/out")
	LAST_ERR=$(cat "$_IT_TMP/err")
	if [ "$LAST_RC" -eq 124 ]; then
		LAST_ERR+="${LAST_ERR:+$'\n'}(timed out after ${IT_CMD_TIMEOUT}s)"
	fi
}

_it_all() {
	printf '%s\n%s' "$LAST_OUT" "$LAST_ERR"
}

last_exit() {
	local desc="$LAST_CMD exits $1"
	if [ "$LAST_RC" -eq "$1" ]; then
		_it_ok "$desc"
	else
		_it_fail "$desc (got $LAST_RC)"
	fi
}

last_contains() {
	local desc="$LAST_CMD output contains \"$1\""
	case $(_it_all) in
	*"$1"*) _it_ok "$desc" ;;
	*) _it_fail "$desc" ;;
	esac
}

last_not_contains() {
	local desc="$LAST_CMD output does not contain \"$1\""
	case $(_it_all) in
	*"$1"*) _it_fail "$desc" ;;
	*) _it_ok "$desc" ;;
	esac
}

last_stderr_contains() {
	local desc="$LAST_CMD stderr contains \"$1\""
	case $LAST_ERR in
	*"$1"*) _it_ok "$desc" ;;
	*) _it_fail "$desc" ;;
	esac
}

last_match() {
	local desc="$LAST_CMD output has a line matching /$1/"
	if _it_all | grep -Eq -- "$1"; then
		_it_ok "$desc"
	else
		_it_fail "$desc"
	fi
}

last_eq() {
	local got desc="$LAST_CMD prints \"$1\""
	got=$(printf '%s' "$LAST_OUT" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
	if [ "$got" = "$1" ]; then
		_it_ok "$desc"
	else
		_it_fail "$desc (got \"$got\")"
	fi
}

# _it_line prints the number of the first stdout line containing $1.
_it_line() {
	printf '%s\n' "$LAST_OUT" | grep -nF -m1 -- "$1" | cut -d: -f1
}

last_order() {
	local a b desc="$LAST_CMD lists \"$1\" before \"$2\""
	a=$(_it_line "$1")
	b=$(_it_line "$2")
	if [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ]; then
		_it_ok "$desc"
	else
		_it_fail "$desc (lines: ${a:-missing}, ${b:-missing})"
	fi
}

expect_exit() {
	local code=$1
	shift
	capture "$@"
	last_exit "$code"
}

expect_contains() {
	local needle=$1
	shift
	capture "$@"
	last_contains "$needle"
}

expect_not_contains() {
	local needle=$1
	shift
	capture "$@"
	last_not_contains "$needle"
}

expect_stderr_contains() {
	local needle=$1
	shift
	capture "$@"
	last_stderr_contains "$needle"
}

expect_match() {
	local re=$1
	shift
	capture "$@"
	last_match "$re"
}

expect_eq() {
	local want=$1
	shift
	capture "$@"
	last_eq "$want"
}

expect_order() {
	local first=$1 second=$2
	shift 2
	capture "$@"
	last_order "$first" "$second"
}

# start_firewalld starts a system D-Bus and firewalld in the background and
# waits up to 30 seconds for `firewall-cmd --state` to print "running".
# Records one ok/FAIL; returns 1 when firewalld never came up.
# In an almalinux:9 container that is all it takes: the bus only needs its
# socket directory, and firewalld (nftables backend) needs nothing beyond
# NET_ADMIN. Its "libcap-ng failed to drop Linux capabilities" log line is
# harmless.
start_firewalld() {
	mkdir -p /run/dbus
	if [ ! -S /run/dbus/system_bus_socket ]; then
		if ! dbus-daemon --system --fork >/tmp/dbus.log 2>&1; then
			fail_note "start dbus-daemon --system" "$(cat /tmp/dbus.log)"
			return 1
		fi
	fi
	firewalld --nofork --nopid >/tmp/firewalld.log 2>&1 &
	local i state
	for i in $(seq 1 30); do
		state=$(firewall-cmd --state 2>/dev/null)
		if [ "$state" = running ]; then
			ok_note "firewalld is running after ${i}s"
			return 0
		fi
		sleep 1
	done
	fail_note "firewalld did not reach state running within 30s (last: ${state:-none})" \
		"firewalld log:" "$(tail -n 40 /tmp/firewalld.log 2>/dev/null)"
	return 1
}

# finish prints the tally and exits 1 when any assertion failed.
finish() {
	printf '%d passed, %d failed\n' "$IT_PASSED" "$IT_FAILED"
	rm -rf "$_IT_TMP"
	if [ "$IT_FAILED" -ne 0 ]; then
		exit 1
	fi
	exit 0
}
