# Where scripts/check.sh builds and tests band on Linux: Rust, plus the tools
# that the lab uses to lay out networks and break them.
FROM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS linux
RUN apt-get update \
    && apt-get install --yes --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*

# The band binary, plus the tools that tests use to break its network and cut
# its power.
FROM linux AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
# The cache may hold a newer build of another checkout, and Cargo goes by
# modification times. Touching the sources makes it build these.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    touch crates/*/src/*.rs \
    && cargo build --locked --release --package band \
    && cp target/release/band /band

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
    && apt-get install --yes --no-install-recommends e2fsprogs iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /band /usr/local/bin/band
