use std::{
    collections::BTreeSet,
    fmt,
    io::Write,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use band::sync::{self, exchange, lock};
use band_core::{
    HostId, Registry, SigningKey,
    ping::{self, PING, PONG},
};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, Incoming, RecvStream, SendStream, presets},
};
use rand::seq::SliceRandom;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};

use crate::{
    home::{ClaimedHome, Home, Keys},
    members::{Member, Members},
};

/// How long another host may take to connect, to answer a ping, or to hang up.
const REPLY_TIMEOUT: Duration = Duration::from_secs(3);

/// How long the exchange of a sync may take. Over a slow link with packet loss,
/// a large band's digests alone need several seconds.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

/// How often this host starts a sync with another.
const GOSSIP_INTERVAL: Duration = Duration::from_secs(1);

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

struct Daemon {
    /// Held for the whole of each publish, so that every record gets its own
    /// number. It has its own lock so that a slow disk delays nothing else.
    home: Mutex<ClaimedHome>,
    signing_key: SigningKey,
    endpoint: Endpoint,
    members: Members,
    registry: Mutex<Registry>,
    /// The hosts whose last sync failed.
    unreachable: Mutex<BTreeSet<HostId>>,
}

/// Runs until the process is told to stop.
pub async fn run(home: Home, members: Members) -> Result<()> {
    let Keys {
        signing_key,
        endpoint_key,
    } = home.keys()?;
    let home = home.claim()?;
    let id = signing_key.id();
    let member = members
        .get(&id)
        .with_context(|| format!("this host, {id}, is not in the members file"))?;
    ensure!(
        member.endpoint_id == endpoint_key.public(),
        "the members file lists another endpoint for this host, whose own is {}",
        endpoint_key.public()
    );
    let mut registry = Registry::new(members.iter().map(|member| member.id));

    if let Some(record) = home.record()? {
        ensure!(
            record.author() == id,
            "the record saved here belongs to another host, {}",
            record.author()
        );
        registry.merge(record);
    }

    let mut terminate = signal(SignalKind::terminate())?;
    let endpoint = bind(endpoint_key, member.address).await?;
    let socket = home.listen()?;
    println!("ready {id} {}", member.address);

    let daemon = Arc::new(Daemon {
        home: Mutex::new(home),
        signing_key,
        endpoint,
        members,
        registry: Mutex::new(registry),
        unreachable: Mutex::default(),
    });
    let result = tokio::select! {
        () = daemon.clone().serve_members() => Err(anyhow!("the network endpoint stopped")),
        never = daemon.clone().gossip() => never,
        result = daemon.clone().serve_local(socket) => result,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = terminate.recv() => Ok(()),
    };
    daemon.endpoint.close().await;
    result
}

async fn bind(key: SecretKey, address: SocketAddr) -> Result<Endpoint> {
    Endpoint::builder(presets::Empty)
        .crypto_provider(Arc::new(crypto()))
        .relay_mode(RelayMode::Disabled)
        .secret_key(key)
        .alpns(vec![ping::ALPN.to_vec(), sync::ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr(address)?
        .bind()
        .await
        .with_context(|| format!("cannot listen on {address}"))
}

/// Allows only the category 5 hybrid key exchange, so a host that offers only
/// weaker ones cannot connect.
fn crypto() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    // Two daemons pick AES-256, which is listed first, but nothing enforces it:
    // QUIC needs AES-128 for its first packets, so iroh 1.7 and rustls 0.23
    // reject a provider that leaves it out. Drop it from this list once they
    // accept that: https://github.com/rustls/rustls/pull/3559
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider
}

impl Daemon {
    fn id(&self) -> HostId {
        self.signing_key.id()
    }

    /// Signs `value` as this host's newest record and returns its sequence
    /// number. Other hosts learn of it by gossip.
    fn publish(&self, value: &[u8]) -> Result<u64> {
        let home = lock(&self.home);
        let seq = lock(&self.registry).next_seq(&self.id());
        let record = self.signing_key.sign(seq, value)?;
        // The disk comes first. If another host could see the record before a
        // crash lost it, this host would reuse the number.
        home.save(&record)?;
        ensure!(
            lock(&self.registry).merge(record),
            "the band had a later record of this host than its own disk; publish again"
        );

        Ok(seq)
    }

    /// Starts a sync with every other member once, in random order, then goes
    /// round again. Random order spreads news fast, and taking turns bounds
    /// how long any two live hosts go without a sync.
    async fn gossip(self: Arc<Self>) -> ! {
        let mut ticks = interval(GOSSIP_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut turns: Vec<Member> = vec![];

        loop {
            ticks.tick().await;

            if turns.is_empty() {
                turns.extend(self.members.iter().filter(|peer| peer.id != self.id()));
                turns.shuffle(&mut rand::rng());
            }

            if let Some(peer) = turns.pop() {
                // A dead host must not hold up the turns of live ones.
                let daemon = self.clone();
                tokio::spawn(async move {
                    let result = daemon.sync(&peer).await;
                    daemon.note(peer.id, result);
                });
            }
        }
    }

    /// Logs how a sync went only if the last one went otherwise, so that a
    /// host that stays down costs one line.
    fn note(&self, peer: HostId, result: Result<()>) {
        let mut unreachable = lock(&self.unreachable);

        match result {
            Ok(()) if unreachable.remove(&peer) => log(format_args!("syncing with {peer} again")),
            Err(e) if unreachable.insert(peer) => log(format_args!("no sync with {peer}: {e:#}")),
            _ => {}
        }
    }

    async fn sync(&self, member: &Member) -> Result<()> {
        let (connection, mut send, mut receive) = self.dial(member, sync::ALPN).await?;
        in_time("syncing", EXCHANGE_TIMEOUT, async {
            exchange(&self.registry, &mut send, &mut receive).await?;
            // The other end finishes its stream only after it has everything,
            // so hanging up before then could discard records still in flight.
            receive.read_to_end(0).await?;
            Ok(())
        })
        .await?;
        connection.close(0u32.into(), b"done");
        Ok(())
    }

    /// Returns the round trip on an open connection, without the handshake.
    async fn ping(&self, member: &Member) -> Result<Duration> {
        let (connection, mut send, mut receive) = self.dial(member, ping::ALPN).await?;
        let start = Instant::now();
        in_time("answering", REPLY_TIMEOUT, async {
            send.write_all(&PING).await?;
            send.finish()?;
            let mut message = [0; PONG.len()];
            receive.read_exact(&mut message).await?;
            ensure!(message == PONG, "answered with something other than a pong");
            Ok(())
        })
        .await?;
        let took = start.elapsed();
        connection.close(0u32.into(), b"done");
        Ok(took)
    }

    async fn dial(
        &self,
        member: &Member,
        alpn: &[u8],
    ) -> Result<(Connection, SendStream, RecvStream)> {
        let address = EndpointAddr::new(member.endpoint_id).with_ip_addr(member.address);
        let what = format!("connecting to {}", member.address);

        in_time(&what, REPLY_TIMEOUT, async {
            let connection = self.endpoint.connect(address, alpn).await?;
            let (send, receive) = connection.open_bi().await?;
            Ok((connection, send, receive))
        })
        .await
    }

    async fn serve_members(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let daemon = self.clone();
            tokio::spawn(async move {
                let from = incoming.remote_addr();

                if let Err(e) = daemon.answer(incoming).await {
                    log(format_args!("dropped a connection from {from:?}: {e:#}"));
                }
            });
        }
    }

    async fn answer(&self, incoming: Incoming) -> Result<()> {
        let connection =
            in_time("connecting", REPLY_TIMEOUT, async { Ok(incoming.await?) }).await?;
        let endpoint_id = connection.remote_id();

        let Some(member) = self.members.by_endpoint_id(&endpoint_id) else {
            connection.close(NOT_A_MEMBER.into(), b"not a member");
            bail!("refused endpoint {endpoint_id}: not a member");
        };

        in_time("talking", EXCHANGE_TIMEOUT, async {
            let (mut send, mut receive) = connection.accept_bi().await?;

            if connection.alpn() == sync::ALPN {
                exchange(&self.registry, &mut send, &mut receive).await?;
            } else {
                pong(&mut send, &mut receive).await?;
            }

            Ok(send.finish()?)
        })
        .await
        .with_context(|| format!("no answer for {}", member.id))?;
        // Dropping the connection could discard an answer still in flight, so
        // give the caller time to hang up. If it never does, it has crashed,
        // and there is nothing left to do for it.
        drop(timeout(REPLY_TIMEOUT, connection.closed()).await);
        Ok(())
    }

    async fn serve_local(self: Arc<Self>, socket: UnixListener) -> Result<()> {
        loop {
            let (stream, _) = socket.accept().await?;
            let daemon = self.clone();
            tokio::spawn(async move {
                if let Err(e) = daemon.command(stream).await {
                    log(format_args!("cannot answer a local command: {e:#}"));
                }
            });
        }
    }

    /// Serves one local command: a line that names it, then its input up to
    /// the end of the stream. The answer ends with a line that starts with
    /// `done` or `error`.
    async fn command(self: Arc<Self>, stream: UnixStream) -> Result<()> {
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        let (mut name, mut input) = (String::new(), vec![]);
        read.read_line(&mut name).await?;
        read.read_to_end(&mut input).await?;

        let answer = match name.trim_end() {
            "ping" => self.ping_all(&mut write).await,
            "publish" => {
                let daemon = self.clone();

                tokio::task::spawn_blocking(move || daemon.publish(&input))
                    .await?
                    .map(|seq| seq.to_string())
            }
            "records" => {
                let records = self.records();
                write.write_all(records.as_bytes()).await?;
                Ok(String::new())
            }
            other => Err(anyhow!("this daemon does not know the command {other:?}")),
        };
        let last = match answer {
            Ok(result) => format!("done {result}\n"),
            Err(e) => format!("error {e:#}\n"),
        };
        write.write_all(last.as_bytes()).await?;
        Ok(())
    }

    /// One line for each member. Values are escaped, so that no host can forge
    /// another's line.
    fn records(&self) -> String {
        lock(&self.registry)
            .iter()
            .map(|(id, record)| match record {
                Some(record) => format!(
                    "{id} {} {}\n",
                    record.version().seq(),
                    record.value().escape_ascii()
                ),
                None => format!("{id} -\n"),
            })
            .collect()
    }

    /// Writes one line for each member, and returns how many answered and how
    /// many there are.
    async fn ping_all(
        self: &Arc<Self>,
        write: &mut (impl AsyncWriteExt + Unpin),
    ) -> Result<String> {
        let mut round = JoinSet::new();
        let mut answered = 0;

        for &member in self.members.iter() {
            if member.id == self.id() {
                answered += 1;
                let line = format!("pong {} this host\n", member.id);
                write.write_all(line.as_bytes()).await?;
                continue;
            }
            let daemon = self.clone();
            round.spawn(async move { (member.id, daemon.ping(&member).await) });
        }
        while let Some(finished) = round.join_next().await {
            let (id, result) = finished?;
            let line = match result {
                Ok(took) => {
                    answered += 1;
                    format!("pong {id} {:.2} ms\n", took.as_secs_f64() * 1e3)
                }
                Err(e) => format!("lost {id} {e:#}\n"),
            };
            write.write_all(line.as_bytes()).await?;
        }

        Ok(format!("{answered} {}", self.members.iter().len()))
    }
}

async fn in_time<T>(
    what: &str,
    limit: Duration,
    step: impl Future<Output = Result<T>>,
) -> Result<T> {
    timeout(limit, step)
        .await
        .unwrap_or_else(|_| bail!("{what} took over {limit:?}"))
}

async fn pong(send: &mut SendStream, receive: &mut RecvStream) -> Result<()> {
    let mut message = [0; PING.len()];
    receive.read_exact(&mut message).await?;
    ensure!(message == PING, "sent something other than a ping");
    send.write_all(&PONG).await?;
    Ok(())
}

/// Unlike `eprintln!`, does not panic when nobody can read the log any more.
fn log(line: fmt::Arguments<'_>) {
    drop(writeln!(std::io::stderr(), "band: {line}"));
}
