#!/bin/sh
# Starts a band of daemons on this machine and pings it: once with every host
# up, and once after stopping the last host.
#
# Builds band, then writes keys, logs and a members file to a new temporary
# directory. The daemons listen only on 127.0.0.1 and stop when the script
# exits. The directory is kept, so that the logs can be read.

set -u

HOSTS=3
PORT=47100
PIDS=

usage() {
	cat <<EOF
Usage: ${0##*/} [-n HOSTS] [-p PORT]

  -n HOSTS  how many hosts to start, at least 2 (default $HOSTS)
  -p PORT   first UDP port; each host takes the next one (default $PORT)
  -h        show this help
EOF
}

say() { printf '%s: %s\n' "${0##*/}" "$1" >&2; }
err() {
	say "error: $1"
	exit 1
}
check_cmd() { command -v "$1" >/dev/null 2>&1; }
need_cmd() { check_cmd "$1" || err "need '$1' (command not found)"; }
ensure() { "$@" || err "command failed: $*"; }

is_number() {
	case $1 in
	'' | *[!0-9]*) return 1 ;;
	esac
}

parse_args() {
	while getopts n:p:h opt; do
		case $opt in
		n) HOSTS=$OPTARG ;;
		p) PORT=$OPTARG ;;
		h)
			usage
			exit 0
			;;
		*)
			usage >&2
			exit 1
			;;
		esac
	done
	is_number "$HOSTS" && [ "$HOSTS" -ge 2 ] || err "-n needs a number, 2 or more"
	is_number "$PORT" || err "-p needs a port number"
}

stop_all() {
	for pid in $PIDS; do
		kill "$pid" 2>/dev/null
	done
	wait
}

init_hosts() {
	n=1
	while [ "$n" -le "$HOSTS" ]; do
		id=$(ensure "$BAND" init --home "$DIR/$n") || exit 1
		printf '%s 127.0.0.1:%s\n' "$id" "$((PORT + n - 1))" >>"$DIR/members"
		n=$((n + 1))
	done
}

start_hosts() {
	n=1
	while [ "$n" -le "$HOSTS" ]; do
		"$BAND" run --home "$DIR/$n" --members "$DIR/members" \
			>"$DIR/$n.log" 2>&1 &
		LAST=$!
		PIDS="$PIDS $LAST"
		wait_ready "$n" "$LAST"
		n=$((n + 1))
	done
}

wait_ready() {
	tries=0
	until grep -q '^ready ' "$DIR/$1.log"; do
		kill -0 "$2" 2>/dev/null || err "host $1 stopped: $(cat "$DIR/$1.log")"
		tries=$((tries + 1))
		[ "$tries" -le 100 ] || err "host $1 was not ready after 10 s"
		sleep 0.1
	done
}

main() {
	parse_args "$@"
	need_cmd cargo
	need_cmd mktemp
	need_cmd grep

	ROOT=$(cd "$(dirname "$0")/.." && pwd) || err "cannot find the repository"
	ensure cargo build --quiet --manifest-path "$ROOT/Cargo.toml"
	BAND="${CARGO_TARGET_DIR:-$ROOT/target}/debug/band"
	DIR=$(ensure mktemp -d) || exit 1

	trap stop_all EXIT
	trap 'exit 130' INT TERM
	init_hosts
	start_hosts

	say "pinging a band of $HOSTS"
	ensure "$BAND" ping --home "$DIR/1"

	say "stopping host $HOSTS, then pinging again"
	ensure kill "$LAST"
	wait "$LAST"
	if "$BAND" ping --home "$DIR/1"; then
		err "the stopped host still answered"
	fi
	say "logs and keys are in $DIR"
}

main "$@" || exit 1
