#!/bin/sh
# Runs every check on band, or only the ones named. Changes nothing in the
# source tree.
#
# `nix develop` provides Lean and cargo-fuzz. Kani comes from
# `cargo install --locked kani-verifier@0.69.0`, then `cargo kani setup`.

set -u

NIGHTLY=nightly-2026-11-08
FUZZ_SECONDS=${FUZZ_SECONDS:-60}

usage() {
	cat <<EOF
Usage: ${0##*/} [CHECK...]

  lint   formatting, clippy and shellcheck
  test   unit, property and process tests
  kani   proofs about the record and registry code
  lean   proofs about a model of a whole band
  fuzz   each fuzz target for FUZZ_SECONDS (default $FUZZ_SECONDS)
  e2e    containers on a hostile network; needs Docker

With no CHECK, runs them all in this order.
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

lint() {
	need_cmd shellcheck
	ensure cargo fmt --check
	ensure cargo clippy --quiet --all-targets -- --deny warnings
	ensure shellcheck scripts/*.sh
}

run_tests() {
	ensure cargo test --quiet
}

kani() {
	need_cmd cargo-kani
	ensure cargo kani --package band-core --output-format terse
}

# Lean only warns about a proof with a hole in it, so warnings must fail.
lean() {
	need_cmd lean
	ensure command lean -DwarningAsError=true proofs/Registry.lean
}

fuzz() {
	need_cmd cargo-fuzz
	for target in decode exchange; do
		ensure cargo "+$NIGHTLY" fuzz run --fuzz-dir fuzz "$target" -- \
			-max_total_time="$FUZZ_SECONDS" -max_len=20000 -len_control=0
	done
}

e2e() {
	ensure scripts/e2e.sh
}

main() {
	need_cmd cargo
	ROOT=$(cd "$(dirname "$0")/.." && pwd) || err "cannot find the repository"
	ensure cd "$ROOT"

	[ $# -gt 0 ] || set -- lint test kani lean fuzz e2e
	for check in "$@"; do
		case $check in
		lint | kani | lean | fuzz | e2e) ;;
		test) check=run_tests ;;
		-h)
			usage
			return
			;;
		*)
			usage >&2
			return 1
			;;
		esac
		say "$check"
		"$check"
	done
	say "all passed"
}

main "$@" || exit 1
