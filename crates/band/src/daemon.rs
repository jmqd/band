use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use band::sync::{self, exchange, lock};
use band_core::{
    HostId, Record, Registry, SigningKey,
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
    home::{Home, Keys},
    members::{Member, Members},
};

/// How long one exchange with a member may take, connection included.
const PATIENCE: Duration = Duration::from_secs(3);

/// How often this host starts a sync with another.
const GOSSIP_INTERVAL: Duration = Duration::from_secs(1);

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

struct Daemon {
    home: Home,
    signing_key: SigningKey,
    endpoint: Endpoint,
    members: Members,
    registry: Mutex<Registry>,
}

/// Runs until the process is told to stop.
pub async fn run(home: Home, members: Members) -> Result<()> {
    let _lock = home.lock()?;
    let Keys { signing, endpoint } = home.keys()?;
    let id = signing.id();
    let member = members
        .get(&id)
        .with_context(|| format!("this host, {id}, is not in the members file"))?;
    ensure!(
        member.endpoint == endpoint.public(),
        "the members file lists another endpoint for this host, whose own is {}",
        endpoint.public()
    );
    let mut registry = Registry::new(members.iter().map(|member| member.id));

    if let Some(record) = home.record()? {
        registry.merge(record);
    }

    let mut terminate = signal(SignalKind::terminate())?;
    let endpoint = bind(endpoint, member.address).await?;
    let socket = home.listen()?;
    println!("ready {id} {}", member.address);

    let daemon = Arc::new(Daemon {
        home,
        signing_key: signing,
        endpoint,
        members,
        registry: Mutex::new(registry),
    });
    let result = tokio::select! {
        () = daemon.clone().serve_members() => Ok(()),
        () = daemon.gossip() => Ok(()),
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

    /// Syncs with every other member once, in random order, then starts over.
    /// Random order spreads news fast, and taking turns bounds how long any
    /// two live hosts go without a sync.
    async fn gossip(&self) {
        let mut ticks = interval(GOSSIP_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut turns: Vec<Member> = vec![];

        loop {
            ticks.tick().await;

            if turns.is_empty() {
                turns.extend(self.members.iter().filter(|peer| peer.id != self.id()));
                turns.shuffle(&mut rand::rng());
            }

            if let Some(peer) = turns.pop()
                && let Err(e) = patiently(self.sync(&peer)).await
            {
                eprintln!("band: no sync with {}: {e:#}", peer.id);
            }
        }
    }

    /// Signs `value` as this host's newest record and returns its sequence
    /// number. Other hosts learn of it by gossip.
    fn publish(&self, value: &[u8]) -> Result<u64> {
        // Holding the lock throughout gives each value its own number.
        let mut registry = lock(&self.registry);
        let held = registry.get(&self.id());
        let seq = held.map_or(0, |record| record.version().seq()) + 1;
        let record = self.signing_key.sign(seq, value)?;
        // The disk comes first. If another host could see the record before a
        // crash lost it, this host would reuse the number.
        self.home.save(&record)?;
        registry.merge(record);
        Ok(seq)
    }

    async fn serve_members(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let daemon = self.clone();
            tokio::spawn(async move {
                if let Err(e) = patiently(daemon.answer(incoming)).await {
                    eprintln!("band: dropped a connection: {e:#}");
                }
            });
        }
    }

    async fn answer(&self, incoming: Incoming) -> Result<()> {
        let connection = incoming.await?;
        let peer = connection.remote_id();

        let Some(member) = self.members.by_endpoint(&peer) else {
            connection.close(NOT_A_MEMBER.into(), b"not a member");
            bail!("refused endpoint {peer}: not a member");
        };

        let (mut send, mut receive) = connection.accept_bi().await?;
        let answered = if connection.alpn() == sync::ALPN {
            exchange(&self.registry, &mut send, &mut receive).await
        } else {
            pong(&mut send, &mut receive).await
        };
        answered.with_context(|| format!("talking to {}", member.id))?;
        send.finish()?;
        // Dropping the connection could discard an answer still in flight, so
        // wait for the caller to hang up.
        connection.closed().await;
        Ok(())
    }

    async fn dial(
        &self,
        member: &Member,
        alpn: &[u8],
    ) -> Result<(Connection, SendStream, RecvStream)> {
        let peer = EndpointAddr::new(member.endpoint).with_ip_addr(member.address);
        let connection = self.endpoint.connect(peer, alpn).await?;
        let (send, receive) = connection.open_bi().await?;
        Ok((connection, send, receive))
    }

    async fn sync(&self, member: &Member) -> Result<()> {
        let (connection, mut send, mut receive) = self.dial(member, sync::ALPN).await?;
        exchange(&self.registry, &mut send, &mut receive).await?;
        // The other end finishes its stream only after it has everything, so
        // hanging up before then could discard records still in flight.
        receive.read_to_end(0).await?;
        connection.close(0u32.into(), b"done");
        Ok(())
    }

    /// Returns the round trip on an open connection, without the handshake.
    async fn ping(&self, member: &Member) -> Result<Duration> {
        let (connection, mut send, mut receive) = self.dial(member, ping::ALPN).await?;
        let start = Instant::now();
        send.write_all(&PING).await?;
        send.finish()?;
        let mut message = [0; PONG.len()];
        receive.read_exact(&mut message).await?;
        let took = start.elapsed();
        ensure!(message == PONG, "answered with something other than a pong");
        connection.close(0u32.into(), b"done");
        Ok(took)
    }

    async fn serve_local(self: Arc<Self>, socket: UnixListener) -> Result<()> {
        loop {
            let (stream, _) = socket.accept().await?;
            let daemon = self.clone();
            tokio::spawn(async move {
                if let Err(e) = daemon.command(stream).await {
                    eprintln!("band: local command failed: {e:#}");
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
        let mut name = String::new();
        read.read_line(&mut name).await?;
        let answer = match name.trim_end() {
            "ping" => self.ping_all(&mut write).await,
            "publish" => {
                let mut value = vec![];
                // One byte over the limit is enough for signing to refuse it.
                read.take(Record::MAX_VALUE_LEN as u64 + 1)
                    .read_to_end(&mut value)
                    .await?;
                let daemon = self.clone();

                tokio::task::spawn_blocking(move || daemon.publish(&value))
                    .await?
                    .map(|seq| seq.to_string())
            }
            "records" => {
                let records = self.records();
                write.write_all(records.as_bytes()).await?;
                Ok(String::new())
            }
            other => bail!("unknown command {other:?}"),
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
            round.spawn(async move { (member.id, patiently(daemon.ping(&member)).await) });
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

async fn patiently<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(PATIENCE, work)
        .await
        .unwrap_or_else(|_| bail!("no answer within {PATIENCE:?}"))
}

async fn pong(send: &mut SendStream, receive: &mut RecvStream) -> Result<()> {
    let mut message = [0; PING.len()];
    receive.read_exact(&mut message).await?;
    ensure!(message == PING, "sent something other than a ping");
    send.write_all(&PONG).await?;
    Ok(())
}
