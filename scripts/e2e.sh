#!/bin/sh
# Builds the band image and runs the container tests against it.
#
# Each test starts its own Docker network and containers and removes them
# again. The image, named band-e2e, stays.
#
# Reads BAND_CHAOS_SEED and BAND_CHAOS_STEPS, which repeat or lengthen the
# random test.

set -u

usage() {
	cat <<EOF
Usage: ${0##*/} [TEST]

  TEST  run only the tests whose names contain this
  -h    show this help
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

main() {
	case ${1-} in
	-*)
		usage
		[ "$1" = -h ]
		return
		;;
	esac
	need_cmd cargo
	need_cmd docker
	docker version >/dev/null 2>&1 || err "Docker is not running"

	ROOT=$(cd "$(dirname "$0")/.." && pwd) || err "cannot find the repository"
	ensure cd "$ROOT"
	ensure docker build --quiet --tag band-e2e --file e2e/Dockerfile . >/dev/null
	ensure cargo test --package band --test containers -- \
		--ignored --nocapture "$@"
}

main "$@" || exit 1
