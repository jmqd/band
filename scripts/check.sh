#!/bin/sh
# Runs every check on band, or only the ones named. Changes no tracked file.
#
# The power cuts leave no container behind, not even one from an interrupted
# run. The images band-linux and band-power, and a volume with the Linux
# build, band-linux-target, stay.
#
# The simulated bands go the same way every time. BAND_SIM_SEED and
# BAND_SIM_RUNS try other seeds, as in
# `BAND_SIM_SEED=1000 BAND_SIM_RUNS=200 scripts/check.sh test`.
#
# `nix develop` provides every tool but Docker, Nix, Rust and Kani. Kani comes
# from `cargo install --locked kani-verifier@0.69.0`, then `cargo kani setup`.

set -u

NIGHTLY=nightly-2026-11-08
FUZZ_SECONDS=${FUZZ_SECONDS:-60}

usage() {
	cat <<EOF
Usage: ${0##*/} [CHECK...]

  lint   formatting, clippy and shellcheck
  test   unit, property and process tests, and simulated bands; needs Nix
  linux  the same tests in a Linux container; needs Docker and Nix
  kani   proofs about the record and registry code
  lean   proofs about a model of a whole band
  fuzz   a hostile peer in a sync, for FUZZ_SECONDS (default $FUZZ_SECONDS)
  lab    real bands on a network that breaks; needs Docker and Nix
  power  power cuts, on a disk of their own; needs Docker

With no CHECK, runs them all in this order. One more takes half an hour and
runs only by name:

  mutants  breaks the code in every small way, and lists the breaks that
           no test notices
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
	ensure cargo clippy --locked --quiet --all-targets -- --deny warnings
	ensure shellcheck scripts/*.sh
	# Without `biased`, Tokio picks a branch at random, and a simulated run
	# could not repeat. Clippy cannot see whether it is there.
	grep -rnA1 'select! {$' crates/*/src | grep -vE 'select! \{$|biased;$|^--$' &&
		err "a select! must start with biased;"
	return 0
}

run_tests() {
	need_cmd nix
	ensure cargo test --locked --quiet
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
	ensure cargo metadata --locked --format-version 1 \
		--manifest-path fuzz/Cargo.toml >/dev/null
	ensure cargo "+$NIGHTLY" fuzz run --fuzz-dir fuzz exchange -- \
		-max_total_time="$FUZZ_SECONDS" -max_len=20000 -len_control=0
}

need_docker() {
	need_cmd docker
	docker version >/dev/null 2>&1 || err "Docker is not running"
}

# Takes options for `docker run`, then band-linux and what to run in it. The
# container has no Nix, so it gets what Nix makes of the bands.
in_linux() {
	need_docker
	need_cmd nix
	bands=$(nix eval --json --file lab/bands.nix) || err "lab/bands.nix is wrong"
	ensure docker build --quiet --target linux --tag band-linux \
		--file lab/Dockerfile . >/dev/null
	ensure docker run --rm --init --volume "$ROOT:/src:ro" --workdir /src \
		--volume band-linux-target:/target --env CARGO_TARGET_DIR=/target \
		--env BAND_LAB_BANDS="$bands" "$@"
}

linux() {
	in_linux band-linux cargo test --locked --quiet
}

# Only a privileged container may lay out networks.
lab() {
	in_linux --privileged band-linux \
		cargo test --locked --release --package band --test lab -- --ignored
}

power() {
	need_docker
	docker ps --all --quiet --filter ancestor=band-power |
		xargs docker rm --force >/dev/null 2>&1
	ensure docker build --quiet --tag band-power --file lab/Dockerfile . \
		>/dev/null
	ensure cargo test --locked --package band --test power -- --ignored
}

# `cargo test` runs neither the Kani proofs nor the power cuts, which are what
# notices a directory that is not flushed.
mutants() {
	need_cmd cargo-mutants
	cargo mutants --workspace --test-workspace=true --jobs 3 --output target \
		--exclude-re 'proofs::|Record::unsigned|flush_directory'
	# 2 and 3 say that some breaks went unnoticed or hung, and it has listed
	# them. A person must judge those.
	case $? in
	0 | 2 | 3) ;;
	*) err "command failed: cargo mutants" ;;
	esac
}

main() {
	need_cmd cargo
	ROOT=$(cd "$(dirname "$0")/.." && pwd) || err "cannot find the repository"
	ensure cd "$ROOT"

	[ $# -gt 0 ] || set -- lint test linux kani lean fuzz lab power
	for check in "$@"; do
		case $check in
		lint | linux | kani | lean | fuzz | lab | power | mutants) ;;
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
