# band

Band is a daemon that groups hosts with no host in charge. Hosts find out about
each other by gossip: each signs what it says about itself, and passes on what
the others say. The aim is to run services across hosts that settle among
themselves who runs what, without a control plane.

**This is an early alpha.** Commands, formats and the Rust API will change, and
nobody has audited the security.

| Works today                                       | Planned                                         |
| ------------------------------------------------- | ----------------------------------------------- |
| Calling every member of a band to see who answers | Admitting members with a root key               |
| Announcing something about a host to the others   | Locks, semaphores and leases                    |
| Seeing which members are up                       | Starting and stopping services as claims change |

[The design](https://github.com/jmqd/band/blob/main/DESIGN.html) covers the
guarantees and what is still open.

## Install

Band runs on Linux and macOS. It needs Rust 1.91 or later and a C compiler.

```sh
cargo install band --version 0.1.0-alpha.1
```

## Start a band

Create keys on each host. This prints the host's ID and its endpoint ID.

```sh
band keygen --home ~/.band
```

Write a members file with one line per host, holding what `keygen` printed and
the address where the others can reach that host over UDP. Give every host the
same file.

```text
<host ID> <endpoint ID> 192.0.2.1:47100
<host ID> <endpoint ID> 192.0.2.2:47100
```

Run the daemon on each host:

```sh
band daemon --home ~/.band --members members
```

Then, from any of them:

```sh
band rollcall --home ~/.band        # call every member, and print who answers
band announce --home ~/.band hello  # tell the others something about this host
band members --home ~/.band         # list what this host knows of each member
band watch --home ~/.band           # the same, and then every change
```

To try it on one machine, run `scripts/hello.sh` in a clone of the repository.

## Crates

- `band` is the daemon and its commands.
- [`band-core`](https://crates.io/crates/band-core) is the protocol as state
  machines that do no I/O.

## License

MIT
