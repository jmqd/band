use std::{
    fmt,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, LazyLock, Mutex,
        mpsc::{SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use band::sync::{self, exchange, lock};
use band_core::{
    Heart, HostId, Liveness, Registry, WorkingKey,
    ping::{self, PING, PONG},
};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, IncomingAddr, QuicTransportConfig, RecvStream, SendStream, presets},
};
use rand::seq::IteratorRandom;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep, timeout},
};

use crate::{
    home::{Home, Keys, LockedHome},
    members::{Member, Members},
};

/// How long another host may take to connect or to answer a ping.
const REPLY_TIMEOUT: Duration = Duration::from_secs(3);

/// How long an exchange may take. Over a slow link with packet loss, a large
/// band's digests alone need several seconds.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

/// How many peers a host tells at once when it has news. Each of them does the
/// same, so news reaches nearly every host within seconds, and the regular
/// syncs reach the rest.
const FANOUT: usize = 4;

/// The least time between two rounds of passing on news. News that comes in
/// meanwhile goes out together in the next one.
const NEWS_INTERVAL: Duration = Duration::from_secs(1);

/// How many hosts may be connecting to this one at the same moment. Members
/// need only a few.
const MAX_HANDSHAKES: usize = 200;

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

struct Daemon {
    /// Held for the whole of each publish, so that every record gets its own
    /// number. It has its own lock so that a slow disk delays nothing else.
    home: Mutex<LockedHome>,
    working_key: WorkingKey,
    endpoint: Endpoint,
    members: Members,
    registry: Mutex<Registry>,
    /// This host's session, from its first beat until it leaves.
    heart: Mutex<Option<Heart>>,
    /// How much news this host has had, as last counted by the registry.
    news: watch::Sender<u64>,
    sync_every: Duration,
}

/// Runs until the process is told to stop.
pub async fn run(home: Home, members: Members, sync_every: Duration) -> Result<()> {
    let Keys {
        working_key,
        endpoint_key,
    } = home.keys()?;
    let home = home.lock()?;
    let id = working_key.id();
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
        working_key,
        endpoint,
        members,
        registry: Mutex::new(registry),
        heart: Mutex::new(None),
        news: watch::Sender::new(0),
        sync_every,
    });
    let mut tasks: JoinSet<()> = daemon
        .peers()
        .map(|&peer| daemon.clone().gossip(peer))
        .collect();
    // Subscribing here, before the first beat, means that no news is missed.
    let news = daemon.news.subscribe();
    tasks.spawn(daemon.clone().pass_on_news(news));
    tasks.spawn(daemon.clone().keep_time());
    let result = tokio::select! {
        () = daemon.serve_members() => Err(anyhow!("the network endpoint stopped")),
        never = daemon.serve_local(socket) => never,
        Some(_) = tasks.join_next() => Err(anyhow!("a background task stopped")),
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = terminate.recv() => Ok(()),
    };
    // Once these have ended, nothing can open another session.
    tasks.shutdown().await;

    if result.is_ok() {
        daemon.leave().await;
    }

    daemon.endpoint.close().await;
    result
}

async fn bind(key: SecretKey, address: SocketAddr) -> Result<Endpoint> {
    Endpoint::builder(presets::Empty)
        .crypto_provider(Arc::new(crypto()))
        .relay_mode(RelayMode::Disabled)
        // Looking for the largest packet that fits takes a quarter of an idle
        // sync's traffic, and the connection closes before that pays off.
        .transport_config(
            QuicTransportConfig::builder()
                .mtu_discovery_config(None)
                .build(),
        )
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
        self.working_key.id()
    }

    fn peers(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|member| member.id != self.id())
    }

    /// Signs `value` as this host's newest record and returns its sequence
    /// number. Other hosts learn of it by gossip.
    fn publish(&self, value: &[u8]) -> Result<u64> {
        // Waiting would pile publishes up behind a disk that never answers.
        let Ok(home) = self.home.try_lock() else {
            bail!("an earlier publish is still being saved");
        };

        let seq = lock(&self.registry).next_seq(&self.id());
        let record = self.working_key.sign(seq, value)?;
        // The disk comes first. If another host could see the record before a
        // crash lost it, this host would reuse the number.
        home.save(&record)?;
        ensure!(
            lock(&self.registry).merge(record),
            "the band had a later record of this host than its own disk; publish again"
        );
        self.note_news();

        Ok(seq)
    }

    /// Counts off this host's ticks: at each, it shows that it is up and looks
    /// for hosts that have gone quiet.
    async fn keep_time(self: Arc<Self>) {
        let mut ticks = interval(self.sync_every);
        // A host that was frozen must not count the ticks it missed.
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            ticks.tick().await;
            self.beat();
            let quiet = lock(&self.registry).tick();

            for peer in quiet.iter().filter_map(|id| self.members.get(id)) {
                tokio::spawn(self.clone().check(*peer));
            }
        }
    }

    /// Shows a sign of life, in a new session if there is no usable one.
    fn beat(&self) {
        let id = self.id();
        let mut heart = lock(&self.heart);
        let held = lock(&self.registry).session(&id);
        let beat = heart
            .as_mut()
            .filter(|heart| held == Some(heart.session()))
            .and_then(Heart::beat);

        let beat = beat.or_else(|| {
            if heart
                .as_ref()
                .is_some_and(|heart| held > Some(heart.session()))
            {
                log(format_args!(
                    "the band had a later session of this host. If this keeps \
                     happening, another daemon is running with the same keys"
                ));
            }

            // The clock puts a new session above those of earlier runs, which
            // this host no longer knows. If the clock is wrong, the band sends
            // the greater one back, and the next beat goes above that.
            let now = UNIX_EPOCH
                .elapsed()
                .map_or(0, |time| time.as_millis() as u64);
            let number = held.map_or(now, |held| now.max(held.seq() + 1));
            let (session, record) = Heart::start(&self.working_key, number, rand::random());
            lock(&self.registry).merge(record);
            heart.insert(session).beat()
        });

        let mut registry = lock(&self.registry);

        if let Some(beat) = beat {
            registry.hear(&id, &beat);
        }

        registry.met(&id);
        drop(registry);
        self.note_news();
    }

    /// Dials a host that has gone quiet, to tell one that has died from one
    /// whose signs of life are only slow to get here.
    async fn check(self: Arc<Self>, peer: Member) {
        // On a bad network a single ping can fail by chance.
        if self.ping(&peer).await.is_ok() {
            return;
        }

        if let Err(e) = self.ping(&peer).await {
            lock(&self.registry).unanswered(&peer.id);
            log(format_args!(
                "{} is quiet and does not answer: {e:#}",
                peer.id
            ));
        }
    }

    /// Wakes [`Self::pass_on_news`] if the registry has had news.
    fn note_news(&self) {
        let count = lock(&self.registry).news();
        self.news.send_if_modified(|noted| {
            let more = count > *noted;
            *noted = count.max(*noted);
            more
        });
    }

    async fn pass_on_news(self: Arc<Self>, mut news: watch::Receiver<u64>) {
        let mut rounds = interval(NEWS_INTERVAL);
        rounds.set_missed_tick_behavior(MissedTickBehavior::Delay);

        while news.changed().await.is_ok() {
            rounds.tick().await;
            self.spread(NEWS_INTERVAL).await;
        }
    }

    /// Syncs with a few random peers at once. Returns when all are done or
    /// `patience` runs out, and lets any that are still going finish.
    async fn spread(self: &Arc<Self>, patience: Duration) {
        let up: Vec<HostId> = lock(&self.registry)
            .iter()
            .filter(|(_, liveness, _)| matches!(liveness, Liveness::Alive | Liveness::Unknown))
            .map(|(id, ..)| *id)
            .collect();
        let up = up.iter().filter(|id| **id != self.id());
        let peers = up.filter_map(|id| self.members.get(id)).copied();
        let mut syncs: JoinSet<_> = peers
            .sample(&mut rand::rng(), FANOUT)
            .into_iter()
            .map(|peer| {
                let daemon = self.clone();
                // If this fails, the regular sync with the same peer logs why.
                async move { drop(daemon.sync(&peer).await) }
            })
            .collect();
        let finish = async { while syncs.join_next().await.is_some() {} };
        drop(timeout(patience, finish).await);
        syncs.detach_all();
    }

    /// Tells the band that this host is going, so that nobody waits for it.
    async fn leave(self: &Arc<Self>) {
        let Some(heart) = lock(&self.heart).take() else {
            return;
        };

        lock(&self.registry).hear(&self.id(), &heart.stop());
        self.spread(REPLY_TIMEOUT).await;
    }

    /// Syncs with `peer` regularly, for as long as the daemon runs. Each peer
    /// has a task of its own, so a dead one holds up no other, and each starts
    /// at a random moment, which spreads heartbeats fast.
    async fn gossip(self: Arc<Self>, peer: Member) {
        // On average this host then starts one sync in every `sync_every`.
        let cycle = self.sync_every * self.peers().count() as u32;
        sleep(cycle.mul_f64(rand::random())).await;
        let mut turns = interval(cycle);
        turns.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut failing = false;

        loop {
            turns.tick().await;
            let result = self.sync(&peer).await;

            // Only changes are logged, so a host that stays down costs a line.
            match &result {
                Ok(()) if failing => log(format_args!("syncing with {} again", peer.id)),
                Err(e) if !failing => log(format_args!("no sync with {}: {e:#}", peer.id)),
                _ => {}
            }

            failing = result.is_err();
        }
    }

    async fn sync(&self, member: &Member) -> Result<()> {
        let (connection, mut send, mut receive) = self.dial(member, sync::ALPN).await?;
        let result = in_time("syncing", EXCHANGE_TIMEOUT, async {
            exchange(&self.registry, &mut send, &mut receive).await?;
            // The other end finishes its stream only after it has everything,
            // so hanging up before then could discard records still in flight.
            receive.read_to_end(0).await?;
            Ok(())
        })
        .await;
        // Even a sync that broke off may have brought some.
        self.note_news();
        result?;
        connection.close(0u32.into(), b"done");
        Ok(())
    }

    /// Returns how long the answer took once the connection was open. In a
    /// large band that includes waiting for the other pings this host sends at
    /// once.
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

        let opened = in_time(&what, REPLY_TIMEOUT, async {
            let connection = self.endpoint.connect(address, alpn).await?;
            let (send, receive) = connection.open_bi().await?;
            Ok((connection, send, receive))
        })
        .await?;
        lock(&self.registry).met(&member.id);
        Ok(opened)
    }

    async fn serve_members(self: &Arc<Self>) {
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));

        while let Some(incoming) = self.endpoint.accept().await {
            let from = incoming.remote_addr();

            // This many at once is a flood. Then only members may connect. They
            // call from the address they listen on, and because an address can
            // be forged, they must first show that they get what is sent there.
            if slots.available_permits() <= MAX_HANDSHAKES / 2 {
                if !self.is_member_address(&from) {
                    incoming.ignore();
                    continue;
                }

                if !incoming.remote_addr_validated() {
                    drop(incoming.retry());
                    continue;
                }
            }

            let Ok(slot) = slots.clone().try_acquire_owned() else {
                // An honest caller asks again.
                incoming.ignore();
                continue;
            };

            let daemon = self.clone();
            tokio::spawn(async move {
                let result = async {
                    let connected =
                        in_time("connecting", REPLY_TIMEOUT, async { Ok(incoming.await?) });
                    let connection = connected.await?;
                    drop(slot);
                    daemon.answer(connection).await
                };

                if let Err(e) = result.await {
                    log(format_args!("dropped a connection from {from:?}: {e:#}"));
                }
            });
        }
    }

    fn is_member_address(&self, address: &IncomingAddr) -> bool {
        self.members
            .iter()
            .any(|member| matches!(address, IncomingAddr::Ip(ip) if *ip == member.address))
    }

    async fn answer(&self, connection: Connection) -> Result<()> {
        let endpoint_id = connection.remote_id();

        let Some(member) = self.members.by_endpoint_id(&endpoint_id) else {
            connection.close(NOT_A_MEMBER.into(), b"not a member");
            bail!("refused endpoint {endpoint_id}: not a member");
        };

        lock(&self.registry).met(&member.id);
        let result = in_time("serving it", EXCHANGE_TIMEOUT, async {
            let (mut send, mut receive) = connection.accept_bi().await?;

            if connection.alpn() == sync::ALPN {
                exchange(&self.registry, &mut send, &mut receive).await?;
            } else {
                pong(&mut send, &mut receive).await?;
            }

            Ok(send.finish()?)
        })
        .await;
        self.note_news();
        result.with_context(|| format!("member {}", member.id))?;
        // Dropping the connection discards whatever is still in flight, so
        // wait for the caller to hang up. It gives up within this time itself.
        drop(timeout(EXCHANGE_TIMEOUT, connection.closed()).await);
        Ok(())
    }

    async fn serve_local(self: &Arc<Self>, socket: UnixListener) -> ! {
        loop {
            let stream = match socket.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    log(format_args!("cannot accept a local command: {e}"));
                    // Most likely too many files are open, which may pass.
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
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
    async fn command(self: &Arc<Self>, stream: UnixStream) -> Result<()> {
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
            Err(e) => format!("error {}\n", one_line(&e)),
        };
        write.write_all(last.as_bytes()).await?;
        Ok(())
    }

    /// One line for each member. Values are escaped, so that no host can forge
    /// another's line.
    fn records(&self) -> String {
        lock(&self.registry)
            .iter()
            .map(|(id, liveness, record)| match record {
                Some(record) => format!(
                    "{id} {liveness} {} {}\n",
                    record.version().seq(),
                    record.value().escape_ascii()
                ),
                None => format!("{id} {liveness} -\n"),
            })
            .collect()
    }

    /// Writes one line for each member, and fails unless all answer.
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
                Err(e) => format!("lost {id} {}\n", one_line(&e)),
            };
            write.write_all(line.as_bytes()).await?;
        }

        let members = self.members.iter().len();
        let tally = format!("{answered} of {members} members answered");
        ensure!(answered == members, "{tally}");
        Ok(tally)
    }
}

async fn in_time<T>(
    what: &str,
    limit: Duration,
    step: impl Future<Output = Result<T>>,
) -> Result<T> {
    match timeout(limit, step).await {
        Ok(result) => result.with_context(|| format!("{what} failed")),
        Err(_) => bail!("{what} took over {limit:?}"),
    }
}

async fn pong(send: &mut SendStream, receive: &mut RecvStream) -> Result<()> {
    let mut message = [0; PING.len()];
    receive.read_exact(&mut message).await?;
    ensure!(message == PING, "sent something other than a ping");
    send.write_all(&PONG).await?;
    Ok(())
}

/// Keeps an error to one line. It can quote bytes that a stranger sent, and
/// both the log and the answers to local commands go by lines.
fn one_line(e: &anyhow::Error) -> String {
    printable(format_args!("{e:#}"))
}

fn printable(text: fmt::Arguments<'_>) -> String {
    text.to_string().replace(char::is_control, " ")
}

/// Writes a line to standard error, from a thread of its own. A log that is
/// closed or full then costs lines, and not the daemon.
fn log(line: fmt::Arguments<'_>) {
    static LINES: LazyLock<SyncSender<String>> = LazyLock::new(|| {
        let (send, lines) = sync_channel(256);
        thread::spawn(move || {
            for line in lines {
                drop(writeln!(std::io::stderr(), "band: {line}"));
            }
        });

        send
    });
    drop(LINES.try_send(printable(line)));
}
