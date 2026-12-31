use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU32, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use band::sync::{self, Synced, exchange, hear_news, lock, now, tell_news};
use band_core::{
    announcer::Announcer,
    chain::Secret,
    clock::Timestamp,
    heart::Heart,
    identity::{HostId, WorkingKey},
    interval::Interval,
    liveness::Liveness,
    payload::Payload,
    ping::{self, PING, PONG},
    registry::{Merged, Registry},
};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, IncomingAddr, QuicTransportConfig, RecvStream, SendStream, presets},
};
use rand::seq::SliceRandom;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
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

/// How many syncs a host starts after news, at most, to see whether it missed
/// any. A peer with another members file never holds the same records.
const MAX_SETTLING_SYNCS: u32 = 10;

/// How long a host that stops may take to say so, and then to hang up. Docker
/// kills a container that takes 10 seconds.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(7);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the daemon waits at the end for its log to be written, so that the
/// lines that say why it stopped are not lost. With the two above, this must
/// stay under Docker's limit.
const LOG_TIMEOUT: Duration = Duration::from_millis(500);

/// How far ahead of its clock a host's announcements may be dated before it
/// says so. In a burst, each is dated a millisecond after the last.
const CLOCK_TOLERANCE: Duration = Duration::from_secs(60);

/// How many quiet hosts to dial at the same moment. When hosts are too busy to
/// answer in time, all look quiet, and dialing them makes them busier. With 32,
/// a hundred daemons on 4 processors could keep each other from recovering. The
/// price is that finding many dead hosts takes longer: 6 seconds for every 8.
const MAX_CHECKS: usize = 8;

/// How many hosts a line in the log names.
const MAX_NAMED: usize = 10;

/// How many hosts may be connecting to this one at the same moment. Members
/// need only a few.
const MAX_HANDSHAKES: usize = 200;

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

/// The verdicts on hosts that are worth calling, the likeliest first.
const SEEMS_UP: [Liveness; 2] = [Liveness::Alive, Liveness::Unknown];

struct Daemon {
    /// Held for the whole of each announcement, so that the last one saved is
    /// the newest. It has its own lock so that a slow disk delays nothing else.
    announcing: Mutex<Announcing>,
    working_key: Arc<WorkingKey>,
    endpoint: Endpoint,
    members: Members,
    registry: Mutex<Registry>,
    /// This host's session. Take this lock before the registry's.
    heart: Mutex<Heart>,
    checks: Semaphore,
    sync_every: Interval,
    /// How many more syncs this host may start to see whether it missed news.
    /// None are needed once a peer holds the same records.
    settling: AtomicU32,
    /// Hosts that another member lists and this one does not, once logged.
    strangers: Mutex<BTreeSet<HostId>>,
}

struct Announcing {
    announcer: Announcer,
    home: LockedHome,
}

/// What a sync is about.
#[derive(Clone)]
enum Topic {
    Everything,
    /// Only what this host knows of these.
    News(Arc<BTreeSet<HostId>>),
}

/// Runs until the process is told to stop.
pub async fn run(home: Home, members: Members, sync_every: Interval) -> Result<()> {
    let Keys {
        working_key,
        endpoint_key,
    } = home.keys()?;
    let working_key = Arc::new(working_key);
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

    if let Some(announcement) = home.announcement()? {
        ensure!(
            announcement.author() == id,
            "the announcement saved here belongs to another host, {}",
            announcement.author()
        );
        warn_if_ahead(announcement.time());
        registry.merge(announcement, now());
    }

    let mut terminate = signal(SignalKind::terminate())?;
    let endpoint = bind(endpoint_key, member.address).await?;
    let socket = home.listen()?;
    println!("ready {id} {}", member.address);
    let heart = Heart::open(
        working_key.clone(),
        &mut registry,
        sync_every,
        now(),
        secret(),
    );

    let daemon = Arc::new(Daemon {
        announcing: Mutex::new(Announcing {
            announcer: Announcer::new(working_key.clone()),
            home,
        }),
        working_key,
        endpoint,
        members,
        registry: Mutex::new(registry),
        heart: Mutex::new(heart),
        checks: Semaphore::new(MAX_CHECKS),
        sync_every,
        settling: AtomicU32::new(0),
        strangers: Mutex::default(),
    });
    let mut tasks: JoinSet<()> = daemon
        .peers()
        .map(|&peer| daemon.clone().gossip(peer))
        .collect();
    tasks.spawn(daemon.clone().keep_time());
    tasks.spawn(daemon.clone().follow_news());
    tasks.spawn(daemon.clone().settle());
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
        daemon.say_farewell().await;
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
        .alpns(
            [ping::ALPN, sync::ALPN, sync::NEWS_ALPN]
                .map(Vec::from)
                .into(),
        )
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

    /// Signs `payload` as this host's newest announcement. Other hosts learn of
    /// it by gossip.
    fn announce(&self, payload: Payload) -> Result<Timestamp> {
        // Waiting would pile announcements up behind a disk that never answers.
        let Ok(mut announcing) = self.announcing.try_lock() else {
            bail!("an earlier announcement is still being saved");
        };

        let Announcing { announcer, home } = &mut *announcing;
        let announcement = announcer.sign(&lock(&self.registry), now(), payload);
        let time = announcement.time();
        // The disk comes first. If another host could see the announcement
        // before a crash lost it, this host might use the time again.
        home.save(&announcement)?;
        ensure!(
            lock(&self.registry).merge(announcement, now()) == Merged::Kept,
            "the band had a later announcement of this host than its own disk; announce again"
        );
        warn_if_ahead(time);

        Ok(time)
    }

    /// Counts off this host's ticks: at each, it shows that it is up and looks
    /// for hosts that have gone quiet.
    async fn keep_time(self: Arc<Self>) {
        let mut ticks = interval(self.sync_every.duration());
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

        if heart.is_superseded(&registry) {
            log(format_args!(
                "the band had a later session of this host, so its clock \
                 was wrong, now or before. If this keeps happening, another \
                 daemon is running with the same keys"
            ));
        }

        heart.beat(&mut registry, now(), secret());
    }

    /// Dials a host that has gone quiet, to tell one that has died from one
    /// whose signs of life are only slow to get here.
    async fn check(self: Arc<Self>, peer: Member) {
        let _slot = self.checks.acquire().await;
        let mut failure = None;

        // On a bad network a single ping can fail by chance.
        for _ in 0..2 {
            // The peer may have been heard of while this waited.
            if !lock(&self.registry).is_quiet(&peer.id) {
                return;
            }

            match self.ping(&peer).await {
                Ok(_) => return,
                Err(e) => failure = Some(e),
            }
        }

        if let Some(e) = failure {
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
        let mut news = BTreeSet::new();

        loop {
            rounds.tick().await;
            self.log_changes(&mut seen);

            if lock(&self.heart).is_superseded(&lock(&self.registry)) {
                self.beat();
            }

            let mut fresh = lock(&self.registry).take_news();

            if !fresh.is_empty() {
                self.settling.store(MAX_SETTLING_SYNCS, Ordering::Relaxed);
                news.append(&mut fresh);
            }

            if !news.is_empty() && reached_any(self.tell_some(&SEEMS_UP, &news)).await {
                news.clear();
            }
        }
    }

    /// After news, looks for a peer that holds the same records. Being told by
    /// others leaves out a host or two, and when much happens at once, many
    /// hosts miss some of it. A host that starts catches up in the same way,
    /// because its own session is news.
    async fn settle(self: Arc<Self>) {
        let mut rounds = interval(NEWS_INTERVAL);
        rounds.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            rounds.tick().await;
            let left = self.settling.load(Ordering::Relaxed);

            if left == 0 {
                continue;
            }

            // If no peer seems to be up, the regular syncs must do.
            let is_settled = match self.some_peers(&SEEMS_UP).first() {
                Some(peer) => {
                    matches!(self.sync(peer, &Topic::Everything).await, Ok(Synced::Alike))
                }
                None => true,
            };
            let next = if is_settled { 0 } else { left - 1 };
            // This fails if there was more news meanwhile, which starts over.
            let _updated =
                self.settling
                    .compare_exchange(left, next, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    /// Logs each verdict that is not as `seen`. Hosts often come and go
    /// together, so those that did share a line.
    fn log_changes(&self, seen: &mut BTreeMap<HostId, Liveness>) {
        let mut changed: BTreeMap<Liveness, Vec<HostId>> = BTreeMap::new();
        let verdicts: Vec<_> = lock(&self.registry)
            .iter()
            .filter(|(id, _)| **id != self.id())
            .map(|(id, member)| (*id, member.liveness))
            .collect();

        for (id, now) in verdicts {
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

    /// Returns a few random peers, out of those with one of the verdicts in
    /// `preferred`, and in that order.
    fn some_peers(&self, preferred: &[Liveness]) -> Vec<Member> {
        let mut peers: Vec<_> = lock(&self.registry)
            .iter()
            .filter(|(id, _)| **id != self.id())
            .filter_map(|(id, member)| {
                let rank = preferred.iter().position(|one| *one == member.liveness)?;
                Some((rank, *self.members.get(id)?))
            })
            .collect();
        peers.shuffle(&mut rand::rng());
        peers.sort_by_key(|(rank, _)| *rank);
        peers.truncate(FANOUT);
        peers.into_iter().map(|(_, peer)| peer).collect()
    }

    /// Starts to tell a few peers at once what this host knows of `news`. Each
    /// call returns whether it succeeded.
    fn tell_some(
        self: &Arc<Self>,
        preferred: &[Liveness],
        news: &BTreeSet<HostId>,
    ) -> JoinSet<bool> {
        let topic = Topic::News(Arc::new(news.clone()));

        self.some_peers(preferred)
            .into_iter()
            .map(|peer| {
                let (daemon, topic) = (self.clone(), topic.clone());
                async move { daemon.sync(&peer, &topic).await.is_ok() }
            })
            .collect()
    }

    /// Tells the band that this host is stopping, so that nobody waits for it.
    async fn say_farewell(self: &Arc<Self>) {
        lock(&self.heart).stop(&mut lock(&self.registry), now(), secret());
        // A host that finds all others silent may itself be the one that was
        // cut off, and be back by now.
        let preferred = [Liveness::Alive, Liveness::Unknown, Liveness::Silent];
        let mut syncs = self.tell_some(&preferred, &BTreeSet::from([self.id()]));
        let mut told = syncs.is_empty();
        let finish = async {
            while let Some(synced) = syncs.join_next().await {
                told |= synced.unwrap_or(false);
            }
        };
        drop(timeout(FAREWELL_TIMEOUT, finish).await);

        if !told {
            log(format_args!("stopping, but could not tell any other host"));
        }
    }

    /// Syncs with `peer` regularly, for as long as the daemon runs. Each peer
    /// has a task of its own, so a dead one holds up no other, and each starts
    /// at a random moment, which spreads heartbeats fast.
    async fn gossip(self: Arc<Self>, peer: Member) {
        // On average this host then starts one sync in every `sync_every`.
        let cycle = self.sync_every.duration() * self.peers().count() as u32;
        sleep(cycle.mul_f64(rand::random())).await;
        let mut turns = interval(cycle);
        turns.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut failing = false;

        loop {
            turns.tick().await;
            let result = self.sync(&peer, &Topic::Everything).await;

            // Only changes are logged, so a host that stays down costs a line.
            match &result {
                Ok(_) if failing => log(format_args!("syncing with {} again", peer.id)),
                Err(e) if !failing => log(format_args!("no sync with {}: {e:#}", peer.id)),
                _ => {}
            }

            failing = result.is_err();
        }
    }

    async fn sync(&self, member: &Member, topic: &Topic) -> Result<Synced> {
        let (registry, id) = (&self.registry, &member.id);
        let (alpn, what) = match topic {
            Topic::Everything => (sync::ALPN, "syncing"),
            Topic::News(_) => (sync::NEWS_ALPN, "telling news"),
        };
        let (connection, mut send, mut receive) = self.dial(member, alpn).await?;
        let synced = in_time(what, EXCHANGE_TIMEOUT, async {
            let synced = match topic {
                Topic::Everything => exchange(registry, id, &mut send, &mut receive).await?,
                Topic::News(about) => {
                    tell_news(registry, id, about, &mut send, &mut receive).await?
                }
            };
            self.report(&synced, id);
            // The other end finishes its stream only after it has everything,
            // so hanging up before then could discard records still in flight.
            receive.read_to_end(0).await?;
            Ok(synced)
        })
        .await?;
        connection.close(0u32.into(), b"done");
        Ok(synced)
    }

    /// Logs each host that `peer` lists as a member and this host does not. The
    /// same ones come up at every sync, so each costs one line.
    fn report(&self, synced: &Synced, peer: &HostId) {
        let Synced::Traded { strangers } = synced else {
            return;
        };

        let mut reported = lock(&self.strangers);

        for stranger in strangers {
            // No honest peer lists more hosts than a band can have.
            if reported.len() < sync::MAX_MEMBERS && reported.insert(*stranger) {
                log(format_args!(
                    "{peer} lists {stranger} as a member, and this host's \
                     members file does not. This host ignores its records \
                     until the files agree"
                ));
            }
        }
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
        lock(&self.registry).answered(&member.id, now());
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

            let (registry, id) = (&self.registry, &member.id);

            match connection.alpn() {
                sync::ALPN => {
                    self.report(&exchange(registry, id, &mut send, &mut receive).await?, id);
                }
                sync::NEWS_ALPN => {
                    self.report(&hear_news(registry, id, &mut send, &mut receive).await?, id);
                }
                // The endpoint accepts no other.
                _ => pong(&mut send, &mut receive).await?,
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
            "announce" => match Payload::new(input) {
                Ok(payload) => {
                    let daemon = self.clone();

                    tokio::task::spawn_blocking(move || daemon.announce(payload))
                        .await?
                        .map(|time| time.to_string())
                }
                Err(e) => Err(e.into()),
            },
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

    /// One line for each member. A payload prints escaped, so no host can forge
    /// another's line.
    fn list_members(&self) -> String {
        let registry = lock(&self.registry);
        let now = now();
        let or_dash = |text: Option<String>| text.unwrap_or_else(|| "-".to_owned());

        registry
            .iter()
            .map(|(id, member)| {
                let liveness = member.liveness;
                let heard = member.last_heard.map(|heard| now.since(heard).to_string());
                let announced = member.announcement.map(|announcement| {
                    format!("{} {}", announcement.time(), announcement.payload())
                });

                format!(
                    "{id} {liveness} {} {}\n",
                    or_dash(heard),
                    or_dash(announced)
                )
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

/// Says so if this host's last announcement, dated `time`, is well ahead of its
/// clock. The band keeps the right one all the same, but shows a wrong date.
fn warn_if_ahead(time: Timestamp) {
    let ahead = time.ahead_of(now());

    if ahead.duration() > CLOCK_TOLERANCE {
        log(format_args!(
            "this host's last announcement is dated {time}, {ahead} ahead of \
             its clock. The clock is behind now, or was ahead before. Until it \
             passes that date, new announcements are dated just after the last"
        ));
    }
}

fn secret() -> Secret {
    Secret::from_random(rand::random())
}

/// Returns whether one of `calls` has succeeded, as soon as one does. If there
/// are none, because no peer seems to be up, the regular syncs must do.
async fn reached_any(mut calls: JoinSet<bool>) -> bool {
    let mut reached = calls.is_empty();

    while !reached && let Some(call) = calls.join_next().await {
        reached = call.unwrap_or(false);
    }

    calls.detach_all();
    reached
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

enum LogEntry {
    Line(String),
    /// Is answered once every line before it is written.
    Flush(SyncSender<()>),
}

/// Leads to a thread that writes the log. A log that is closed or full then
/// costs lines, and not the daemon.
static LOG: LazyLock<SyncSender<LogEntry>> = LazyLock::new(|| {
    let (send, entries) = sync_channel(256);
    thread::spawn(move || {
        for entry in entries {
            match entry {
                LogEntry::Line(line) => drop(writeln!(std::io::stderr(), "band: {line}")),
                LogEntry::Flush(done) => drop(done.try_send(())),
            }
        }
    });

    send
});

/// Writes a line to standard error, sooner or later.
fn log(line: fmt::Arguments<'_>) {
    drop(LOG.try_send(LogEntry::Line(printable(line))));
}

/// Waits until the log is written, or does not get written in time.
pub fn flush_log() {
    let (done, flushed) = sync_channel(1);

    if LOG.try_send(LogEntry::Flush(done)).is_ok() {
        let _in_time = flushed.recv_timeout(LOG_TIMEOUT);
    }
}
