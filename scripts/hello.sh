#!/bin/sh
# Starts a band of daemons on this machine, announces a value on the last
# host, stops that host, and shows that the others still know the value.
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

create_hosts() {
	n=1
	while [ "$n" -le "$HOSTS" ]; do
		id=$(ensure "$BAND" keygen --home "$DIR/$n") || exit 1
		printf '%s 127.0.0.1:%s\n' "$id" "$((PORT + n - 1))" >>"$DIR/members"
		n=$((n + 1))
	done
}

start_hosts() {
	n=1
	while [ "$n" -le "$HOSTS" ]; do
		"$BAND" daemon --home "$DIR/$n" --members "$DIR/members" \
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

# Waits until the first host has heard from the last one.
wait_known() {
	tries=0
	until "$BAND" members --home "$DIR/1" | grep -q ' 1 hello$'; do
		tries=$((tries + 1))
		[ "$tries" -le 300 ] || err "the record did not arrive within 30 s"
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
	create_hosts
	start_hosts

	say "calling the roll of a band of $HOSTS"
	ensure "$BAND" rollcall --home "$DIR/1"

	say "announcing 'hello' on host $HOSTS, and waiting for host 1 to learn it"
	ensure "$BAND" announce --home "$DIR/$HOSTS" hello
	wait_known

	say "stopping host $HOSTS, then calling the roll again"
	ensure kill "$LAST"
	wait "$LAST"
	if "$BAND" rollcall --home "$DIR/1"; then
		err "the stopped host still answered"
	fi

	say "what host 1 knows of each member now"
	ensure "$BAND" members --home "$DIR/1"
	say "logs and keys are in $DIR"
}

main "$@" || exit 1
