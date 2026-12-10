#!/usr/bin/env bash
# Container integration tests for sush.
#
# Usage: test/integration/run.sh [scenario...]
#
# Scenarios: debian-nft debian-ufw debian-iptables arch-nft alma-firewalld
# ssh-guard sudo-guard fail2ban-nft fail2ban-nft-debian temp-not-saved
# temp-not-saved-iptables shell-dry-run functional functional-arch. No
# arguments runs all of them.
#
# Builds bin/sush (CGO_ENABLED=0) when it is missing or older than the Go
# sources, builds the images the chosen scenarios need as sush-it-<image>, and
# runs each scenario in a throwaway container with NET_ADMIN and NET_RAW, so
# every firewall change stays inside that container's network namespace.
# `functional` starts a server and a client container on network sush-it-net
# and checks that `firewall deny in port 8080` really blocks a connection.
# `functional-arch` does the same on Arch: under the stock ruleset (policy
# drop) the client is blocked until `firewall allow in port 8080`.
#
# SUSH_BIN=/path/to/sush runs that binary instead of building bin/sush.
#
# Prints PASS or FAIL per scenario. Exits 0 and prints "all scenarios passed"
# only when every scenario passed; 1 when any failed; 2 on a usage error.
set -u

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
IT="$ROOT/test/integration"
ALL=(debian-nft debian-ufw debian-iptables arch-nft alma-firewalld ssh-guard sudo-guard
	fail2ban-nft fail2ban-nft-debian temp-not-saved temp-not-saved-iptables shell-dry-run
	functional functional-arch)
NET=sush-it-net
RUN_LABEL="sush-it.run=$$"
SCENARIO_TIMEOUT=300
BUILD_TIMEOUT=1200
WORK=$(mktemp -d)

usage() {
	printf 'usage: %s [scenario...]\nscenarios: %s\n' "$0" "${ALL[*]}"
}

die() {
	printf 'run.sh: %s\n' "$*" >&2
	exit 1
}

JOB_PID=
READER_PID=

# shellcheck disable=SC2329 # called from cleanup
remove_labelled_containers() {
	local ids
	ids=$(docker ps -aq --filter "label=$RUN_LABEL" 2>/dev/null)
	if [ -n "$ids" ]; then
		printf '%s\n' "$ids" | xargs -r docker rm -f >/dev/null 2>&1
	fi
}

# cleanup runs on exit, including after Ctrl-C. It stops the running step,
# then removes every container and network this run labelled. Containers are
# started with --rm; this catches the ones left behind by a timeout or an
# interrupt.
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	local ids
	if [ -n "$JOB_PID" ]; then
		kill -TERM "$JOB_PID" 2>/dev/null
		# Removing the containers ends any docker run/exec the step waits on,
		# so the step can run its own trap and exit.
		remove_labelled_containers
		wait "$JOB_PID" 2>/dev/null
	fi
	if [ -n "$READER_PID" ]; then
		kill "$READER_PID" 2>/dev/null
	fi
	remove_labelled_containers
	ids=$(docker network ls -q --filter "label=$RUN_LABEL" 2>/dev/null)
	if [ -n "$ids" ]; then
		printf '%s\n' "$ids" | xargs -r docker network rm >/dev/null 2>&1
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'echo; echo "interrupted"; exit 130' INT TERM

image_for() {
	case $1 in
	ssh-guard | sudo-guard | fail2ban-nft-debian | temp-not-saved | shell-dry-run | functional) echo debian-nft ;;
	fail2ban-nft | functional-arch) echo arch-nft ;;
	temp-not-saved-iptables) echo debian-iptables ;;
	*) echo "$1" ;;
	esac
}

# indented runs a command (or function) as a background job with its output
# indented by two spaces, and returns its exit status. Running it in the
# background lets Ctrl-C reach the INT trap at once, and JOB_PID tells
# cleanup which step to stop.
indented() {
	local fifo="$WORK/out.fifo" rc
	rm -f "$fifo"
	mkfifo "$fifo" || die "mkfifo failed"
	while IFS= read -r line || [ -n "$line" ]; do
		printf '  %s\n' "$line"
	done <"$fifo" &
	READER_PID=$!
	"$@" >"$fifo" 2>&1 &
	JOB_PID=$!
	wait "$JOB_PID"
	rc=$?
	wait "$READER_PID"
	JOB_PID=
	READER_PID=
	return "$rc"
}

# ensure_binary sets SUSH_BIN to an absolute path of a sush binary, building
# bin/sush when it is missing or older than any Go source.
ensure_binary() {
	if [ -n "${SUSH_BIN:-}" ]; then
		[ -f "$SUSH_BIN" ] || die "SUSH_BIN=$SUSH_BIN does not exist"
		SUSH_BIN="$(cd "$(dirname "$SUSH_BIN")" && pwd)/$(basename "$SUSH_BIN")"
		echo "using SUSH_BIN=$SUSH_BIN"
		return
	fi
	SUSH_BIN="$ROOT/bin/sush"
	local stale=
	if [ -f "$SUSH_BIN" ]; then
		stale=$(find "$ROOT/cmd" "$ROOT/internal" "$ROOT/go.mod" "$ROOT/go.sum" \
			\( -name '*.go' -o -name go.mod -o -name go.sum \) \
			-newer "$SUSH_BIN" -print -quit 2>/dev/null)
		if [ -z "$stale" ]; then
			echo "using bin/sush"
			return
		fi
	fi
	if ! command -v go >/dev/null 2>&1; then
		PATH="$PATH:$HOME/.local/go/bin:/usr/local/go/bin"
	fi
	if ! command -v go >/dev/null 2>&1; then
		if [ -f "$SUSH_BIN" ]; then
			echo "warning: go not found; bin/sush is older than $stale, using it anyway"
			return
		fi
		die "bin/sush is missing and go is not in PATH"
	fi
	echo "building bin/sush"
	(cd "$ROOT" && CGO_ENABLED=0 go build -o bin/sush ./cmd/sush) || die "go build failed"
}

# build_image builds sush-it-<image>; on failure it prints the log tail.
build_image() {
	local img=$1 log="$WORK/build-$1.log"
	printf 'building image sush-it-%s\n' "$img"
	if timeout "$BUILD_TIMEOUT" docker build -t "sush-it-$img" "$IT/images/$img" >"$log" 2>&1; then
		return 0
	fi
	printf '  image sush-it-%s failed to build; last lines:\n' "$img"
	tail -n 30 "$log" | sed 's/^/    /'
	return 1
}

# shellcheck disable=SC2329 # invoked through indented
run_scenario() {
	local s=$1 name rc caps=(--cap-add NET_ADMIN --cap-add NET_RAW)
	name="sush-it-$s-$$"
	# sudo-guard: sush finds SSH_CONNECTION in the environ of sudo, which runs
	# with the user's real uid. Root on a host may read it; root in a container
	# needs SYS_PTRACE for that.
	[ "$s" = sudo-guard ] && caps+=(--cap-add SYS_PTRACE)
	timeout "$SCENARIO_TIMEOUT" docker run --rm --init --name "$name" --label "$RUN_LABEL" \
		"${caps[@]}" \
		-v "$SUSH_BIN:/usr/local/bin/sush:ro" \
		-v "$IT:/it:ro" \
		"sush-it-$(image_for "$s")" "/it/scenarios/$s.sh"
	rc=$?
	if [ "$rc" -eq 124 ]; then
		echo "timed out after ${SCENARIO_TIMEOUT}s"
	fi
	docker rm -f "$name" >/dev/null 2>&1
	return "$rc"
}

# functional: two containers on sush-it-net. The server listens on 8080; the
# client must reach it, must not reach it after `firewall deny in port 8080`,
# and must reach it again after `firewall delete deny in port 8080`.
# Runs only as a background job through indented, so its traps and exits
# stay inside that job's subshell.
# shellcheck disable=SC2329 # invoked through indented
functional() {
	mode=$1
	srv="sush-it-server-$$"
	img=sush-it-debian-nft
	[ "$mode" = arch ] && img=sush-it-arch-nft
	failed=0
	net_created=0
	remove_all() {
		docker rm -f "$srv" >/dev/null 2>&1
		if [ "$net_created" -eq 1 ]; then
			docker network rm "$NET" >/dev/null 2>&1
		fi
	}
	trap remove_all EXIT
	trap 'exit 130' INT TERM

	check() {
		local desc=$1 want=$2 out rc
		shift 2
		out=$("$@" 2>&1)
		rc=$?
		if { [ "$want" = 0 ] && [ "$rc" -eq 0 ]; } || { [ "$want" = nonzero ] && [ "$rc" -ne 0 ]; }; then
			printf 'ok: %s\n' "$desc"
			return 0
		fi
		failed=$((failed + 1))
		printf 'FAIL: %s (exit %s)\n' "$desc" "$rc"
		[ -z "$out" ] || printf '%s\n' "$out" | sed 's/^/    /'
		return 1
	}
	client() {
		timeout 30 docker run --rm --label "$RUN_LABEL" --network "$NET" "$img" \
			nc -z -w2 "$srv" 8080
	}
	on_server() {
		timeout 60 docker exec "$srv" "$@"
	}

	# A network left behind by an earlier run that was killed carries our label
	# key; remove it (this fails harmlessly if containers still use it).
	stale=$(docker network ls -q --filter "name=^$NET\$" --filter label=sush-it.run)
	[ -z "$stale" ] || docker network rm "$NET" >/dev/null 2>&1
	check "create network $NET" 0 docker network create --label "$RUN_LABEL" "$NET" || exit 1
	net_created=1
	check "start server $srv (nc -lk 8080)" 0 \
		docker run -d --rm --init --name "$srv" --label "$RUN_LABEL" --network "$NET" \
		--cap-add NET_ADMIN --cap-add NET_RAW \
		-v "$SUSH_BIN:/usr/local/bin/sush:ro" \
		"$img" bash -c 'ln -sf /usr/local/bin/sush /usr/local/bin/firewall && exec nc -lk 8080' ||
		exit 1

	reached=0
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if client >/dev/null 2>&1; then
			reached=1
			break
		fi
		sleep 1
	done
	if [ "$reached" -eq 1 ]; then
		echo "ok: client reaches $srv:8080 before any rule"
	else
		echo "FAIL: client never reached $srv:8080 before any rule"
		exit 1
	fi

	if [ "$mode" = arch ]; then
		check "server: load the stock /etc/nftables.conf (policy drop)" 0 on_server nft -f /etc/nftables.conf
		check "client cannot reach $srv:8080 under the stock ruleset" nonzero client
		check "server: firewall allow in port 8080" 0 on_server firewall allow in port 8080
		check "client reaches $srv:8080 after the allow" 0 client
		[ "$failed" -eq 0 ]
		return
	fi
	check "server: firewall deny in port 8080" 0 on_server firewall deny in port 8080
	check "client cannot reach $srv:8080 after the deny" nonzero client
	check "server: firewall delete deny in port 8080" 0 on_server firewall delete deny in port 8080
	check "client reaches $srv:8080 after the delete" 0 client

	[ "$failed" -eq 0 ]
}

# --- arguments
SELECTED=()
for arg in "$@"; do
	case $arg in
	-h | --help)
		usage
		exit 0
		;;
	esac
	known=0
	for s in "${ALL[@]}"; do
		[ "$arg" = "$s" ] && known=1
	done
	if [ "$known" -eq 0 ]; then
		printf 'run.sh: unknown scenario "%s"\n' "$arg" >&2
		usage >&2
		exit 2
	fi
	SELECTED+=("$arg")
done
[ "${#SELECTED[@]}" -gt 0 ] || SELECTED=("${ALL[@]}")

docker info >/dev/null 2>&1 || die "docker is not available"
ensure_binary

# --- images
BROKEN=" "
BUILT=" "
for s in "${SELECTED[@]}"; do
	img=$(image_for "$s")
	case $BUILT$BROKEN in *" $img "*) continue ;; esac
	if build_image "$img"; then
		BUILT+="$img "
	else
		BROKEN+="$img "
	fi
done

# --- scenarios
RESULTS=()
FAILED=0
for s in "${SELECTED[@]}"; do
	img=$(image_for "$s")
	echo
	echo "== $s (image sush-it-$img)"
	case $BROKEN in
	*" $img "*)
		RESULTS+=("FAIL: $s (image sush-it-$img did not build)")
		FAILED=$((FAILED + 1))
		echo "${RESULTS[-1]}"
		continue
		;;
	esac
	if [ "$s" = functional ]; then
		indented functional deny
	elif [ "$s" = functional-arch ]; then
		indented functional arch
	else
		indented run_scenario "$s"
	fi
	rc=$?
	if [ "$rc" -eq 0 ]; then
		RESULTS+=("PASS: $s")
	else
		RESULTS+=("FAIL: $s (exit $rc)")
		FAILED=$((FAILED + 1))
	fi
	echo "${RESULTS[-1]}"
done

echo
echo "summary:"
printf '  %s\n' "${RESULTS[@]}"
if [ "$FAILED" -eq 0 ]; then
	echo "all scenarios passed"
	exit 0
fi
echo "$FAILED of ${#SELECTED[@]} scenarios failed"
exit 1
