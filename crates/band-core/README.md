# band-core

The protocol behind [`band`](https://crates.io/crates/band), a daemon that
groups hosts with no host in charge. It holds signed records, the registry of
members, heartbeats, and the rules for judging which hosts are up.

Nothing in this crate does I/O: it has no sockets, clocks or threads. The caller
passes in the time and the bytes that arrive, and carries out what it returns,
so a test can run a whole band in one thread.

**This is an early alpha.** The API and the formats will change, and nobody has
audited the security.

## License

MIT
