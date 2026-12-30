use std::{
    collections::BTreeMap,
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
use rand::seq::SliceRandom;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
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

/// How often this host looks for news. What came in since the last time goes
/// out together.
const NEWS_INTERVAL: Duration = Duration::from_secs(1);

/// How long a host that stops may take to say so, and then to hang up. Docker
/// kills a container that takes 10 seconds.
const LEAVE_TIMEOUT: Duration = Duration::from_secs(7);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// How many quiet hosts to dial at the same moment. If many go quiet at once,
/// dialing them all would make each too slow to answer in time.
const MAX_CHECKS: usize = 32;

/// How many hosts a line in the log names.
const MAX_NAMED: usize = 10;

/// How many hosts may be connecting to this one at the same moment. Members
/// need only a few.
const MAX_HANDSHAKES: usize = 200;

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

struct Daemon {
    /// Held for the whole of each announcement, so that every record gets its
    /// own number. It has its own lock so that a slow disk delays nothing else.
    home: Mutex<LockedHome>,
    working_key: WorkingKey,
    endpoint: Endpoint,
    members: Members,
    registry: Mutex<Registry>,
    /// This host's session. Take this lock before the registry's.
    heart: Mutex<Heart>,
    checks: Semaphore,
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
    let heart = Heart::open(
        &working_key,
        &mut registry,
        sync_every,
        now(),
        rand::random(),
    );

    let daemon = Arc::new(Daemon {
        home: Mutex::new(home),
        working_key,
        endpoint,
        members,
        registry: Mutex::new(registry),
        heart: Mutex::new(heart),
        checks: Semaphore::new(MAX_CHECKS),
        sync_every,
    });
    let mut tasks: JoinSet<()> = daemon
        .peers()
        .map(|&peer| daemon.clone().gossip(peer))
        .collect();
    tasks.spawn(daemon.clone().keep_time());
    tasks.spawn(daemon.clone().follow_news());
    let result = tokio::select! {
        () = daemon.serve_members() => Err(anyhow!("the network endpoint stopped")),
        never = daemon.serve_local(socket) => never,
        Some(_) = tasks.join_next() => Err(anyhow!("a background task stopped")),
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = terminate.recv() => Ok(()),
    };
    // Once these have ended, no beat can follow the farewell.
    tasks.shutdown().await;

    if result.is_ok() {
        daemon.leave().await;
    }

    drop(timeout(CLOSE_TIMEOUT, daemon.endpoint.close()).await);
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

    /// Signs `payload` as this host's newest record and returns its sequence
    /// number, which is the time. Other hosts learn of it by gossip.
    fn announce(&self, payload: &[u8]) -> Result<u64> {
        // Waiting would pile announcements up behind a disk that never answers.
        let Ok(home) = self.home.try_lock() else {
            bail!("an earlier announcement is still being saved");
        };

        let seq = lock(&self.registry).next_seq(&self.id(), now());
        let record = self.working_key.sign(seq, payload)?;
        // The disk comes first. If another host could see the record before a
        // crash lost it, this host might use the number again.
        home.save(&record)?;
        ensure!(
            lock(&self.registry).merge(record),
            "the band had a later record of this host than its own disk; announce again"
        );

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
            let quiet = lock(&self.registry).tick(self.sync_every);

            for peer in quiet.iter().filter_map(|id| self.members.get(id)) {
                tokio::spawn(self.clone().check(*peer));
            }
        }
    }

    fn beat(&self) {
        let mut heart = lock(&self.heart);
        let mut registry = lock(&self.registry);

        if heart.is_superseded(&self.working_key, &registry) {
            log(format_args!(
                "the band had a later session of this host, so its clock \
                 was wrong, now or before. If this keeps happening, another \
                 daemon is running with the same keys"
            ));
        }

        heart.beat(&self.working_key, &mut registry, now(), rand::random());
    }

    /// Dials a host that has gone quiet, to tell one that has died from one
    /// whose signs of life are only slow to get here.
    async fn check(self: Arc<Self>, peer: Member) {
        let _slot = self.checks.acquire().await;

        // On a bad network a single ping can fail by chance.
        if self.ping(&peer).await.is_ok() {
            return;
        }

        if let Err(e) = self.ping(&peer).await {
            lock(&self.registry).unanswered(&peer.id);
            log(format_args!("{} does not answer: {e:#}", peer.id));
        }
    }

    /// Acts on what syncs have brought in: logs who came and went, opens a new
    /// session if the band had a later one, and passes on news.
    async fn follow_news(self: Arc<Self>) {
        let mut rounds = interval(NEWS_INTERVAL);
        rounds.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut seen = BTreeMap::new();
        let mut untold = false;

        loop {
            rounds.tick().await;
            self.log_changes(&mut seen);

            if lock(&self.heart).is_superseded(&self.working_key, &lock(&self.registry)) {
                self.beat();
            }

            if lock(&self.registry).take_news() || untold {
                untold = !self.spread_news().await;
            }
        }
    }

    /// Logs each verdict that is not as `seen`. Hosts often come and go
    /// together, so those that did share a line.
    fn log_changes(&self, seen: &mut BTreeMap<HostId, Liveness>) {
        let mut changed: BTreeMap<Liveness, Vec<HostId>> = BTreeMap::new();

        for id in self.peers().map(|peer| peer.id) {
            let now = lock(&self.registry).liveness(&id);

            if seen.insert(id, now).unwrap_or_default() != now {
                changed.entry(now).or_default().push(id);
            }
        }

        for (liveness, ids) in changed {
            let named: Vec<_> = ids.iter().take(MAX_NAMED).map(HostId::to_string).collect();
            let more = match ids.len() - named.len() {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            log(format_args!("now {liveness}: {}{more}", named.join(" ")));
        }
    }

    /// Returns whether this host's news is on its way: at least one peer has
    /// it, or none seems to be up, and then the regular syncs must do.
    async fn spread_news(self: &Arc<Self>) -> bool {
        let mut syncs = self.sync_with_some(&[Liveness::Alive, Liveness::Unknown]);
        let mut told = syncs.is_empty();

        while !told && let Some(synced) = syncs.join_next().await {
            told = synced.unwrap_or(false);
        }

        syncs.detach_all();
        told
    }

    /// Starts syncs with a few random peers at once, out of those with one of
    /// the verdicts in `preferred`, and in that order. Each returns whether it
    /// succeeded.
    fn sync_with_some(self: &Arc<Self>, preferred: &[Liveness]) -> JoinSet<bool> {
        let mut peers: Vec<_> = self
            .peers()
            .filter_map(|peer| {
                let liveness = lock(&self.registry).liveness(&peer.id);
                let rank = preferred.iter().position(|one| *one == liveness)?;
                Some((rank, *peer))
            })
            .collect();
        peers.shuffle(&mut rand::rng());
        peers.sort_by_key(|(rank, _)| *rank);

        peers
            .into_iter()
            .take(FANOUT)
            .map(|(_, peer)| {
                let daemon = self.clone();
                async move { daemon.sync(&peer).await.is_ok() }
            })
            .collect()
    }

    /// Tells the band that this host is going, so that nobody waits for it.
    async fn leave(self: &Arc<Self>) {
        lock(&self.heart).leave(
            &self.working_key,
            &mut lock(&self.registry),
            now(),
            rand::random(),
        );
        // A host that finds all others silent may itself be the one that was
        // cut off, and be back by now.
        let preferred = [Liveness::Alive, Liveness::Unknown, Liveness::Silent];
        let mut syncs = self.sync_with_some(&preferred);
        let mut told = syncs.is_empty();
        let finish = async {
            while let Some(synced) = syncs.join_next().await {
                told |= synced.unwrap_or(false);
            }
        };
        drop(timeout(LEAVE_TIMEOUT, finish).await);

        if !told {
            log(format_args!("leaving, but could not tell any other host"));
        }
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
        in_time("syncing", EXCHANGE_TIMEOUT, async {
            exchange(&self.registry, &member.id, &mut send, &mut receive).await?;
            // The other end finishes its stream only after it has everything,
            // so hanging up before then could discard records still in flight.
            receive.read_to_end(0).await?;
            Ok(())
        })
        .await?;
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
        lock(&self.registry).answered(&member.id);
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

        in_time("serving it", EXCHANGE_TIMEOUT, async {
            let (mut send, mut receive) = connection.accept_bi().await?;

            if connection.alpn() == sync::ALPN {
                exchange(&self.registry, &member.id, &mut send, &mut receive).await?;
            } else {
                pong(&mut send, &mut receive).await?;
            }

            Ok(send.finish()?)
        })
        .await
        .with_context(|| format!("member {}", member.id))?;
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
            "rollcall" => self.call_roll(&mut write).await,
            "announce" => {
                let daemon = self.clone();

                tokio::task::spawn_blocking(move || daemon.announce(&input))
                    .await?
                    .map(time_of)
            }
            "members" => {
                write.write_all(self.list_members().as_bytes()).await?;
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

    /// One line for each member. Payloads are escaped, so that no host can
    /// forge another's line.
    fn list_members(&self) -> String {
        let registry = lock(&self.registry);

        registry
            .iter()
            .map(|(id, record)| {
                let liveness = registry.liveness(id);

                match record {
                    Some(record) => format!(
                        "{id} {liveness} {} {}\n",
                        time_of(record.version().seq()),
                        record.payload().escape_ascii()
                    ),
                    None => format!("{id} {liveness} -\n"),
                }
            })
            .collect()
    }

    /// Pings every member and writes a line for each. Fails unless all answer.
    async fn call_roll(
        self: &Arc<Self>,
        write: &mut (impl AsyncWriteExt + Unpin),
    ) -> Result<String> {
        let mut round = JoinSet::new();
        let mut answered = 0;

        for &member in self.members.iter() {
            if member.id == self.id() {
                answered += 1;
                let line = format!("{} this host\n", member.id);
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
                    format!("{id} answered {:.2} ms\n", took.as_secs_f64() * 1e3)
                }
                Err(e) => format!("{id} unanswered {}\n", one_line(&e)),
            };
            write.write_all(line.as_bytes()).await?;
        }

        let members = self.members.iter().len();
        let tally = format!("{answered} of {members} members answered");
        ensure!(answered == members, "{tally}");
        Ok(tally)
    }
}

/// Milliseconds since 1970, or 0 if the clock is set before that. Only a hint:
/// nothing goes wrong for long if the clock is off.
fn now() -> u64 {
    UNIX_EPOCH
        .elapsed()
        .map_or(0, |time| time.as_millis() as u64)
}

/// Prints a sequence number as the time it stands for, at a fixed width. Its
/// author may have signed any number, and one too great for a date stays one.
fn time_of(seq: u64) -> String {
    let nanoseconds = i128::from(seq) * 1_000_000;

    match OffsetDateTime::from_unix_timestamp_nanos(nanoseconds) {
        Ok(time) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            time.year(),
            u8::from(time.month()),
            time.day(),
            time.hour(),
            time.minute(),
            time.second(),
            time.millisecond()
        ),
        Err(_) => seq.to_string(),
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
