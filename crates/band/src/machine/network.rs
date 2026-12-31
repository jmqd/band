//! A real network: QUIC over UDP, by way of iroh.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use band_core::ping;
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{
        Connection, Incoming, IncomingAddr, QuicTransportConfig, RecvStream, SendStream, presets,
    },
};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};

use super::{Machine, SystemTimer, Threads, log::StandardError};
use crate::{
    daemon::{EXCHANGE_TIMEOUT, REPLY_TIMEOUT},
    effects::{Call, Caller, Log, Network, Protocol, Tasks},
    members::{Member, Members},
    sync,
    time::{at_most, in_time},
};

/// How long a host that stops may take to hang up, after its farewell.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// How many hosts may be connecting to this one at the same moment. Members
/// need only a few.
const MAX_HANDSHAKES: usize = 200;

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

pub struct Iroh {
    endpoint: Endpoint,
    timer: SystemTimer,
    callers: Mutex<mpsc::Receiver<Caller<Line>>>,
}

impl Iroh {
    /// Listens on `address`, and lets `members` in from now on.
    pub(super) async fn open(
        machine: &Machine,
        key: SecretKey,
        address: SocketAddr,
        members: Arc<Members>,
    ) -> Result<Self> {
        let endpoint = bind(key, address).await?;
        let (send, callers) = mpsc::channel(1);
        let door = Door {
            timer: machine.timer,
            log: machine.log.clone(),
            tasks: machine.tasks.clone(),
            endpoint: endpoint.clone(),
            members,
            callers: send,
        };
        machine.tasks.spawn(Arc::new(door).keep());

        Ok(Self {
            endpoint,
            timer: machine.timer,
            callers: Mutex::new(callers),
        })
    }

    /// Hangs up on everyone, once the daemon is done with the network.
    pub(super) fn closer(&self) -> Closer {
        Closer {
            timer: self.timer,
            endpoint: self.endpoint.clone(),
        }
    }
}

pub(super) struct Closer {
    timer: SystemTimer,
    endpoint: Endpoint,
}

impl Closer {
    pub(super) async fn close(self) {
        // The process is about to end, which closes whatever this leaves.
        let _in_time = at_most(&self.timer, CLOSE_TIMEOUT, self.endpoint.close()).await;
    }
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

impl Network for Iroh {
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
}

/// A connection, and the one stream each way that it is opened for.
pub struct Line {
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
struct Door {
    timer: SystemTimer,
    log: StandardError,
    tasks: Threads,
    endpoint: Endpoint,
    members: Arc<Members>,
    callers: mpsc::Sender<Caller<Line>>,
}

impl Door {
    async fn keep(self: Arc<Self>) {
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

            let door = self.clone();
            self.tasks.spawn(async move {
                match door.let_in(incoming, slot).await {
                    // This fails only once the daemon has stopped.
                    Ok(caller) => drop(door.callers.send(caller).await),
                    Err(e) => door
                        .log
                        .line(format_args!("dropped a connection from {from:?}: {e:#}")),
                }
            });
        }
    }

    fn is_member_address(&self, address: &IncomingAddr) -> bool {
        self.members
            .iter()
            .any(|member| matches!(address, IncomingAddr::Ip(ip) if *ip == member.address))
    }

    /// Frees the slot once the other end has proved who it is.
    async fn let_in(&self, incoming: Incoming, slot: OwnedSemaphorePermit) -> Result<Caller<Line>> {
        let connected = async { Ok(incoming.await?) };
        let connection = in_time(&self.timer, "connecting", REPLY_TIMEOUT, connected).await?;
        drop(slot);
        let endpoint_id = connection.remote_id();

        let Some(member) = self.members.by_endpoint_id(&endpoint_id) else {
            connection.close(NOT_A_MEMBER.into(), b"not a member");
            bail!("refused endpoint {endpoint_id}: not a member");
        };

        let protocol = match connection.alpn() {
            sync::ALPN => Protocol::Sync,
            sync::NEWS_ALPN => Protocol::News,
            // The endpoint accepts no other.
            _ => Protocol::Ping,
        };
        let spoken = async { Ok(connection.accept_bi().await?) };
        let what = "waiting for it to speak";
        let (send, receive) = in_time(&self.timer, what, EXCHANGE_TIMEOUT, spoken)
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
}
