//! One host's part in the band: what it tells the others, and what it makes of
//! them.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use band_core::{
    announcer::Announcer,
    chain::Secret,
    clock::Timestamp,
    heart::Heart,
    identity::{HostId, WorkingKey},
    interval::Interval,
    liveness::Liveness,
    payload::Payload,
    ping::{PING, PONG},
    record::Announcement,
    registry::{Merged, Registry},
};
use rand::{RngExt, seq::SliceRandom};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, sleep, timeout},
};

use crate::{
    members::{Member, Members},
    platform::{Call, Caller, Platform, Protocol},
    sync::{self, Clock, Shared, Synced, exchange, hear_news, tell_news},
};

/// How long another host may take to connect or to answer a ping.
pub(crate) const REPLY_TIMEOUT: Duration = Duration::from_secs(3);

/// How long an exchange may take. Over a slow link with packet loss, a large
/// band's digests alone need several seconds.
pub(crate) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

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

/// How long a host that stops may take to say so. Docker kills a container that
/// takes 10 seconds.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(7);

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

/// The verdicts on hosts that are worth calling, the likeliest first.
const SEEMS_UP: [Liveness; 2] = [Liveness::Alive, Liveness::Unknown];

pub struct Daemon<P> {
    platform: P,
    /// Held for the whole of each announcement, so that the last one saved is
    /// the newest. It has its own lock so that a slow disk delays nothing else.
    announcer: Mutex<Announcer>,
    pub(crate) id: HostId,
    pub(crate) members: Arc<Members>,
    known: Shared,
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

/// What a daemon starts with.
pub struct Setup {
    pub working_key: WorkingKey,
    pub members: Arc<Members>,
    /// This host's last announcement, if it ever made one.
    pub saved: Option<Announcement>,
    pub sync_every: Interval,
    pub clock: Clock,
    /// Decides whom this host calls and when, and nothing that must be secret.
    pub seed: u64,
}

/// What a sync is about.
#[derive(Clone)]
enum Topic {
    Everything,
    /// Only what this host knows of these.
    News(Arc<BTreeSet<HostId>>),
}

impl<P: Platform> Daemon<P> {
    /// Opens this host's session. Fails if what it saved is not its own.
    ///
    /// # Panics
    ///
    /// If this host is not a member.
    pub fn new(setup: Setup, platform: P) -> Result<Arc<Self>> {
        let Setup {
            working_key,
            members,
            saved,
            sync_every,
            clock,
            seed,
        } = setup;
        let working_key = Arc::new(working_key);
        let id = working_key.id();
        let registry = Registry::new(members.iter().map(|member| member.id));
        let known = Shared::with(registry, clock, seed);

        if let Some(announcement) = saved {
            ensure!(
                announcement.author() == id,
                "the announcement saved here belongs to another host, {}",
                announcement.author()
            );
            warn_if_ahead(&platform, announcement.time(), &known);
            known.merge(announcement);
        }

        let now = known.now();
        let heart = known.update(|registry| {
            Heart::open(working_key.clone(), registry, sync_every, now, secret())
        });

        Ok(Arc::new(Self {
            platform,
            announcer: Mutex::new(Announcer::new(working_key)),
            id,
            members,
            known,
            heart: Mutex::new(heart),
            checks: Semaphore::new(MAX_CHECKS),
            sync_every,
            settling: AtomicU32::new(0),
            strangers: Mutex::default(),
        }))
    }

    /// What this host knows of the band.
    pub fn known(&self) -> &Shared {
        &self.known
    }

    /// Takes part in the band until `stop` is done. If that ended well, tells
    /// the band that this host has stopped on purpose.
    pub async fn run(self: Arc<Self>, stop: impl Future<Output = Result<()>>) -> Result<()> {
        let mut tasks = JoinSet::new();

        for &peer in self.peers() {
            tasks.spawn(self.platform.wrap(self.clone().gossip(peer)));
        }

        tasks.spawn(self.platform.wrap(self.clone().keep_time()));
        tasks.spawn(self.platform.wrap(self.clone().follow_news()));
        tasks.spawn(self.platform.wrap(self.clone().settle()));
        let result = tokio::select! {
            // A fixed order, because a simulated run must repeat exactly.
            biased;
            result = stop => result,
            () = self.answer_calls() => Err(anyhow!("the network endpoint stopped")),
            Some(_) = tasks.join_next() => Err(anyhow!("a background task stopped")),
        };
        // Once these have ended, no beat can follow the farewell.
        tasks.shutdown().await;

        if result.is_ok() {
            self.say_farewell().await;
        }

        result
    }

    pub(crate) fn log(&self, line: fmt::Arguments<'_>) {
        self.platform.log(line);
    }

    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(self.platform.wrap(task));
    }

    fn peers(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|member| member.id != self.id)
    }

    /// Signs `payload` as this host's newest announcement. Other hosts learn of
    /// it by gossip.
    pub fn announce(&self, payload: Payload) -> Result<Timestamp> {
        // Waiting would pile announcements up behind a disk that never answers.
        let Ok(mut announcer) = self.announcer.try_lock() else {
            bail!("an earlier announcement is still being saved");
        };

        let announcement = announcer.sign(&self.known.read(), self.known.now(), payload);
        let time = announcement.time();
        // The disk comes first. If another host could see the announcement
        // before a crash lost it, this host might use the time again.
        self.platform.save(&announcement)?;
        ensure!(
            self.known.merge(announcement) == Merged::Kept,
            "the band had a later announcement of this host than its own disk; announce again"
        );
        warn_if_ahead(&self.platform, time, &self.known);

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
            let quiet = self.known.update(|registry| registry.tick(self.sync_every));

            for peer in quiet.iter().filter_map(|id| self.members.get(id)) {
                self.spawn(self.clone().check(*peer));
            }
        }
    }

    fn beat(&self) {
        let mut heart = lock(&self.heart);

        if heart.is_superseded(&self.known.read()) {
            self.log(format_args!(
                "the band had a later session of this host, so its clock \
                 was wrong, now or before. If this keeps happening, another \
                 daemon is running with the same keys"
            ));
        }

        let now = self.known.now();
        self.known
            .update(|registry| heart.beat(registry, now, secret()));
    }

    /// Dials a host that has gone quiet, to tell one that has died from one
    /// whose signs of life are only slow to get here.
    async fn check(self: Arc<Self>, peer: Member) {
        let _slot = self.checks.acquire().await;
        let mut failure = None;

        // On a bad network a single ping can fail by chance.
        for _ in 0..2 {
            // The peer may have been heard of while this waited.
            if !self.known.read().is_quiet(&peer.id) {
                return;
            }

            match self.ping(&peer).await {
                Ok(_) => return,
                Err(e) => failure = Some(e),
            }
        }

        if let Some(e) = failure {
            self.known.update(|registry| registry.unanswered(&peer.id));
            self.log(format_args!("{} does not answer: {e:#}", peer.id));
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

            if lock(&self.heart).is_superseded(&self.known.read()) {
                self.beat();
            }

            let mut fresh = self.known.update(Registry::take_news);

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
        let verdicts: Vec<_> = self
            .known
            .read()
            .iter()
            .filter(|(id, _)| **id != self.id)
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
            self.log(format_args!("now {liveness}: {}{more}", named.join(" ")));
        }
    }

    /// Returns a few random peers, out of those with one of the verdicts in
    /// `preferred`, and in that order.
    fn some_peers(&self, preferred: &[Liveness]) -> Vec<Member> {
        let mut peers: Vec<_> = self
            .known
            .read()
            .iter()
            .filter(|(id, _)| **id != self.id)
            .filter_map(|(id, member)| {
                let rank = preferred.iter().position(|one| *one == member.liveness)?;
                Some((rank, *self.members.get(id)?))
            })
            .collect();
        self.known.roll(|dice| peers.shuffle(dice));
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

                self.platform
                    .wrap(async move { daemon.sync(&peer, &topic).await.is_ok() })
            })
            .collect()
    }

    /// Tells the band that this host is stopping, so that nobody waits for it.
    async fn say_farewell(self: &Arc<Self>) {
        {
            let mut heart = lock(&self.heart);
            let now = self.known.now();
            self.known
                .update(|registry| heart.stop(registry, now, secret()));
        }
        // A host that finds all others silent may itself be the one that was
        // cut off, and be back by now.
        let preferred = [Liveness::Alive, Liveness::Unknown, Liveness::Silent];
        let mut syncs = self.tell_some(&preferred, &BTreeSet::from([self.id]));
        let mut told = syncs.is_empty();
        let finish = async {
            while let Some(synced) = syncs.join_next().await {
                told |= synced.unwrap_or(false);
            }
        };
        drop(timeout(FAREWELL_TIMEOUT, finish).await);

        if !told {
            self.log(format_args!("stopping, but could not tell any other host"));
        }
    }

    /// Syncs with `peer` regularly, for as long as the daemon runs. Each peer
    /// has a task of its own, so a dead one holds up no other, and each starts
    /// at a random moment, which spreads heartbeats fast.
    async fn gossip(self: Arc<Self>, peer: Member) {
        // On average this host then starts one sync in every `sync_every`.
        let cycle = self.sync_every.duration() * self.peers().count() as u32;
        let wait = self.known.roll(|dice| dice.random());
        sleep(cycle.mul_f64(wait)).await;
        let mut turns = interval(cycle);
        turns.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut failing = false;

        loop {
            turns.tick().await;
            let result = self.sync(&peer, &Topic::Everything).await;

            // Only changes are logged, so a host that stays down costs a line.
            match &result {
                Ok(_) if failing => self.log(format_args!("syncing with {} again", peer.id)),
                Err(e) if !failing => self.log(format_args!("no sync with {}: {e:#}", peer.id)),
                _ => {}
            }

            failing = result.is_err();
        }
    }

    async fn sync(&self, member: &Member, topic: &Topic) -> Result<Synced> {
        let (known, id) = (&self.known, &member.id);
        let (protocol, what) = match topic {
            Topic::Everything => (Protocol::Sync, "syncing"),
            Topic::News(_) => (Protocol::News, "telling news"),
        };
        let mut call = self.dial(member, protocol).await?;
        let synced = in_time(what, EXCHANGE_TIMEOUT, async {
            let (send, receive) = call.streams();
            let synced = match topic {
                Topic::Everything => exchange(known, id, send, &mut *receive).await?,
                Topic::News(about) => tell_news(known, id, about, send, &mut *receive).await?,
            };
            self.report(&synced, id);
            // The other end finishes its stream only after it has everything,
            // so hanging up before then could discard records still in flight.
            ensure!(
                receive.read(&mut [0]).await? == 0,
                "it said more than it should"
            );

            Ok(synced)
        })
        .await?;
        call.hang_up();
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
                self.log(format_args!(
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
    pub(crate) async fn ping(&self, member: &Member) -> Result<Duration> {
        let mut call = self.dial(member, Protocol::Ping).await?;
        let start = Instant::now();
        in_time("answering", REPLY_TIMEOUT, async {
            let (send, receive) = call.streams();
            send.write_all(&PING).await?;
            send.shutdown().await?;
            let mut message = [0; PONG.len()];
            receive.read_exact(&mut message).await?;
            ensure!(message == PONG, "answered with something other than a pong");
            Ok(())
        })
        .await?;
        let took = start.elapsed();
        self.known.answered(&member.id);
        call.hang_up();
        Ok(took)
    }

    async fn dial(&self, member: &Member, protocol: Protocol) -> Result<P::Call> {
        let what = format!("connecting to {}", member.address);
        in_time(&what, REPLY_TIMEOUT, self.platform.dial(member, protocol)).await
    }

    async fn answer_calls(self: &Arc<Self>) {
        while let Some(caller) = self.platform.accept().await {
            let daemon = self.clone();
            self.spawn(async move {
                let id = caller.id;

                if let Err(e) = daemon.answer(caller).await {
                    daemon.log(format_args!("dropped a call from {id}: {e:#}"));
                }
            });
        }
    }

    async fn answer(&self, caller: Caller<P::Call>) -> Result<()> {
        let Caller {
            id,
            protocol,
            mut call,
        } = caller;

        in_time("serving it", EXCHANGE_TIMEOUT, async {
            let (send, receive) = call.streams();

            match protocol {
                Protocol::Sync => {
                    let synced = exchange(&self.known, &id, &mut *send, receive).await?;
                    self.report(&synced, &id);
                }
                Protocol::News => {
                    let synced = hear_news(&self.known, &id, &mut *send, receive).await?;
                    self.report(&synced, &id);
                }
                Protocol::Ping => pong(send, receive).await?,
            }

            Ok(send.shutdown().await?)
        })
        .await?;
        // Dropping the call discards whatever is still in flight, so wait for
        // the caller to hang up. It gives up within this time itself.
        drop(timeout(EXCHANGE_TIMEOUT, call.hung_up()).await);
        Ok(())
    }
}

/// Says so if this host's last announcement, dated `time`, is well ahead of its
/// clock. The band keeps the right one all the same, but shows a wrong date.
fn warn_if_ahead(platform: &impl Platform, time: Timestamp, known: &Shared) {
    let ahead = time.ahead_of(known.now());

    if ahead.duration() > CLOCK_TOLERANCE {
        platform.log(format_args!(
            "this host's last announcement is dated {time}, {ahead} ahead of \
             its clock. The clock is behind now, or was ahead before. Until it \
             passes that date, new announcements are dated just after the last"
        ));
    }
}

/// Locks what a panicking thread may have held. Nothing kept behind a lock
/// here is ever left half changed.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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

pub(crate) async fn in_time<T>(
    what: &str,
    limit: Duration,
    step: impl Future<Output = Result<T>>,
) -> Result<T> {
    match timeout(limit, step).await {
        Ok(result) => result.with_context(|| format!("{what} failed")),
        Err(_) => bail!("{what} took over {limit:?}"),
    }
}

async fn pong(
    send: &mut (impl AsyncWrite + Unpin),
    receive: &mut (impl AsyncRead + Unpin),
) -> Result<()> {
    let mut message = [0; PING.len()];
    receive.read_exact(&mut message).await?;
    ensure!(message == PING, "sent something other than a ping");
    send.write_all(&PONG).await?;
    Ok(())
}

/// Keeps text to one line, because the log and the answers to local commands go
/// by lines. It can quote bytes that a stranger sent.
pub(crate) fn printable(text: fmt::Arguments<'_>) -> String {
    text.to_string().replace(char::is_control, " ")
}
