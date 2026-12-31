//! Runs a daemon on a real machine: iroh is its network, a directory its disk,
//! and standard error its log.

use std::{
    fmt,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, LazyLock,
        mpsc::{SyncSender, sync_channel},
    },
    thread,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail, ensure};
use band_core::{interval::Interval, ping, record::Announcement};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{
        Connection, Incoming, IncomingAddr, QuicTransportConfig, RecvStream, SendStream, presets,
    },
};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc},
    time::timeout,
};

use crate::{
    daemon::{Daemon, EXCHANGE_TIMEOUT, REPLY_TIMEOUT, Setup, in_time, printable},
    home::{Home, Keys, LockedHome},
    local,
    members::{Member, Members},
    platform::{Call, Caller, Platform, Protocol},
    sync,
};

/// How long a host that stops may take to hang up, after its farewell.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the daemon waits at the end for its log to be written, so that the
/// lines that say why it stopped are not lost. With the time that a farewell
/// may take, this must stay under Docker's limit of 10 seconds.
const LOG_TIMEOUT: Duration = Duration::from_millis(500);

/// How many hosts may be connecting to this one at the same moment. Members
/// need only a few.
const MAX_HANDSHAKES: usize = 200;

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

struct Machine {
    home: LockedHome,
    endpoint: Endpoint,
    callers: Mutex<mpsc::Receiver<Caller<Line>>>,
}

/// Runs until the process is told to stop.
pub async fn run(home: Home, members: Members, sync_every: Interval) -> Result<()> {
    let Keys {
        working_key,
        endpoint_key,
    } = home.keys()?;
    let home = home.lock()?;
    let id = working_key.id();
    let member = *members
        .get(&id)
        .with_context(|| format!("this host, {id}, is not in the members file"))?;
    ensure!(
        member.endpoint_id == endpoint_key.public(),
        "the members file lists another endpoint for this host, whose own is {}",
        endpoint_key.public()
    );
    let saved = home.announcement()?;
    let members = Arc::new(members);

    let mut terminate = signal(SignalKind::terminate())?;
    let endpoint = bind(endpoint_key, member.address).await?;
    let socket = home.listen()?;
    let (send, callers) = mpsc::channel(1);
    tokio::spawn(keep_door(endpoint.clone(), members.clone(), send));
    let machine = Machine {
        home,
        endpoint: endpoint.clone(),
        callers: Mutex::new(callers),
    };
    let setup = Setup {
        working_key,
        members,
        saved,
        sync_every,
        clock: Box::new(|| SystemTime::now().into()),
        seed: rand::random(),
    };
    let daemon = Daemon::new(setup, machine)?;
    println!("ready {id} {}", member.address);

    let stop = async {
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.map_err(Into::into),
            _ = terminate.recv() => Ok(()),
            never = local::serve(&daemon, socket) => never,
        }
    };
    let result = daemon.clone().run(stop).await;
    drop(timeout(CLOSE_TIMEOUT, endpoint.close()).await);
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
            [Protocol::Ping, Protocol::Sync, Protocol::News]
                .map(|protocol| alpn(protocol).to_vec())
                .into(),
        )
        .clear_ip_transports()
        .bind_addr(address)?
        .bind()
        .await
        .with_context(|| format!("cannot listen on {address}"))
}

fn alpn(protocol: Protocol) -> &'static [u8] {
    match protocol {
        Protocol::Ping => ping::ALPN,
        Protocol::Sync => sync::ALPN,
        Protocol::News => sync::NEWS_ALPN,
    }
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

impl Platform for Machine {
    type Call = Line;

    async fn dial(&self, member: &Member, protocol: Protocol) -> Result<Line> {
        let address = EndpointAddr::new(member.endpoint_id).with_ip_addr(member.address);
        let connection = self.endpoint.connect(address, alpn(protocol)).await?;
        let (send, receive) = connection.open_bi().await?;

        Ok(Line {
            connection,
            send,
            receive,
        })
    }

    async fn accept(&self) -> Option<Caller<Line>> {
        self.callers.lock().await.recv().await
    }

    fn save(&self, announcement: &Announcement) -> Result<()> {
        self.home.save(announcement)
    }

    fn log(&self, line: fmt::Arguments<'_>) {
        log(line);
    }
}

/// A connection, and the one stream each way that it is opened for.
struct Line {
    connection: Connection,
    send: SendStream,
    receive: RecvStream,
}

impl Call for Line {
    type Send = SendStream;
    type Receive = RecvStream;

    fn streams(&mut self) -> (&mut SendStream, &mut RecvStream) {
        (&mut self.send, &mut self.receive)
    }

    fn hang_up(self) {
        self.connection.close(0u32.into(), b"done");
    }

    async fn hung_up(self) {
        self.connection.closed().await;
    }
}

/// Lets members in, and keeps everyone else out.
async fn keep_door(endpoint: Endpoint, members: Arc<Members>, callers: mpsc::Sender<Caller<Line>>) {
    let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));

    while let Some(incoming) = endpoint.accept().await {
        let from = incoming.remote_addr();

        // This many at once is a flood. Then only members may connect. They
        // call from the address they listen on, and because an address can
        // be forged, they must first show that they get what is sent there.
        if slots.available_permits() <= MAX_HANDSHAKES / 2 {
            if !is_member_address(&members, &from) {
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

        let (members, callers) = (members.clone(), callers.clone());
        tokio::spawn(async move {
            match let_in(incoming, slot, &members).await {
                // This fails only once the daemon has stopped.
                Ok(caller) => drop(callers.send(caller).await),
                Err(e) => log(format_args!("dropped a connection from {from:?}: {e:#}")),
            }
        });
    }
}

fn is_member_address(members: &Members, address: &IncomingAddr) -> bool {
    members
        .iter()
        .any(|member| matches!(address, IncomingAddr::Ip(ip) if *ip == member.address))
}

/// Frees the slot once the other end has proved who it is.
async fn let_in(
    incoming: Incoming,
    slot: OwnedSemaphorePermit,
    members: &Members,
) -> Result<Caller<Line>> {
    let connection = in_time("connecting", REPLY_TIMEOUT, async { Ok(incoming.await?) }).await?;
    drop(slot);
    let endpoint_id = connection.remote_id();

    let Some(member) = members.by_endpoint_id(&endpoint_id) else {
        connection.close(NOT_A_MEMBER.into(), b"not a member");
        bail!("refused endpoint {endpoint_id}: not a member");
    };

    let protocol = match connection.alpn() {
        sync::ALPN => Protocol::Sync,
        sync::NEWS_ALPN => Protocol::News,
        // The endpoint accepts no other.
        _ => Protocol::Ping,
    };
    let (send, receive) = in_time("waiting for it to speak", EXCHANGE_TIMEOUT, async {
        Ok(connection.accept_bi().await?)
    })
    .await
    .with_context(|| format!("member {}", member.id))?;

    Ok(Caller {
        id: member.id,
        protocol,
        call: Line {
            connection,
            send,
            receive,
        },
    })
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
