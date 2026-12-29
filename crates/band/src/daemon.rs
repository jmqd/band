use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use band_core::ping::{ALPN, PING, PONG};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
    endpoint::{Incoming, presets},
};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::timeout,
};

use crate::{home::Home, members::Members};

/// How long one exchange with a member may take, connection included.
const PATIENCE: Duration = Duration::from_secs(3);

/// Close code for a host that is not in the members file.
const NOT_A_MEMBER: u32 = 1;

struct Daemon {
    endpoint: Endpoint,
    members: Members,
}

/// Runs until the process is told to stop.
pub async fn run(home: &Home, members: Members) -> Result<()> {
    let key = home.key()?;
    let id = key.public();
    let address = members
        .address(&id)
        .with_context(|| format!("this host, {id}, is not in the members file"))?;
    let mut terminate = signal(SignalKind::terminate())?;
    let endpoint = bind(key, address).await?;
    let socket = home.listen().await?;
    println!("ready {id} {address}");

    let daemon = Arc::new(Daemon { endpoint, members });
    let result = tokio::select! {
        () = daemon.clone().serve_members() => Ok(()),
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
        .alpns(vec![ALPN.to_vec()])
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
    async fn serve_members(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let daemon = self.clone();
            tokio::spawn(async move {
                match timeout(PATIENCE, daemon.answer(incoming)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => eprintln!("band: {e:#}"),
                    Err(_) => eprintln!("band: dropped a connection that stalled"),
                }
            });
        }
    }

    async fn answer(&self, incoming: Incoming) -> Result<()> {
        let connection = incoming.await?;
        let peer = connection.remote_id();
        if self.members.address(&peer).is_none() {
            connection.close(NOT_A_MEMBER.into(), b"not a member");
            bail!("refused {peer}: not a member");
        }
        let (mut send, mut receive) = connection.accept_bi().await?;
        let mut message = [0; PING.len()];
        receive.read_exact(&mut message).await?;
        ensure!(message == PING, "{peer} sent something other than a ping");
        send.write_all(&PONG).await?;
        send.finish()?;
        // Dropping the connection could discard a pong still in flight, so
        // wait for the pinger to hang up.
        connection.closed().await;
        Ok(())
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

    async fn command(self: Arc<Self>, stream: UnixStream) -> Result<()> {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        match lines.next_line().await?.as_deref() {
            Some("ping") => {}
            Some(other) => bail!("unknown command {other:?}"),
            None => return Ok(()),
        }

        let mut round = JoinSet::new();
        let mut answered = 0;
        for (id, address) in self.members.iter() {
            if id == self.endpoint.id() {
                answered += 1;
                write
                    .write_all(format!("pong {id} this host\n").as_bytes())
                    .await?;
                continue;
            }
            let daemon = self.clone();
            round.spawn(async move {
                let result = timeout(PATIENCE, daemon.ping(id, address))
                    .await
                    .unwrap_or_else(|_| bail!("no answer within {PATIENCE:?}"));
                (id, result)
            });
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
        let total = self.members.iter().len();
        write
            .write_all(format!("done {answered} {total}\n").as_bytes())
            .await?;
        Ok(())
    }

    /// Returns the round trip on an open connection, without the handshake.
    async fn ping(&self, id: EndpointId, address: SocketAddr) -> Result<Duration> {
        let peer = EndpointAddr::new(id).with_ip_addr(address);
        let connection = self.endpoint.connect(peer, ALPN).await?;
        let start = Instant::now();
        let (mut send, mut receive) = connection.open_bi().await?;
        send.write_all(&PING).await?;
        send.finish()?;
        let mut message = [0; PONG.len()];
        receive.read_exact(&mut message).await?;
        let took = start.elapsed();
        ensure!(message == PONG, "answered with something other than a pong");
        connection.close(0u32.into(), b"done");
        Ok(took)
    }
}
