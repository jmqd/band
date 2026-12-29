//! What someone on the network can do to a running daemon without being a
//! member, or by being one that lies.

mod common;

use std::{collections::BTreeMap, fs, net::SocketAddr, sync::Arc, time::Duration};

use band::sync;
use common::{Host, hosts, line_about, members, stderr, stdout};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Builder, presets},
};
use rustls::crypto::aws_lc_rs;
use tempfile::TempDir;
use tokio::{net::UdpSocket, time::timeout};

/// An endpoint that speaks to the daemon's level of cryptography.
fn endpoint(key: SecretKey) -> Builder {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024];

    Endpoint::builder(presets::Empty)
        .crypto_provider(Arc::new(provider))
        .relay_mode(RelayMode::Disabled)
        .secret_key(key)
}

#[tokio::test]
async fn words_from_the_network_cannot_pass_for_the_daemons_own() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _running = hosts[0].run(&members);

    // The second host hangs up on everyone, with words that would end the
    // answer to a ping if the daemon repeated them as they are.
    let seed: [u8; 32] = fs::read(hosts[1].home.join("ed25519.key")).unwrap()[..]
        .try_into()
        .unwrap();
    let address: SocketAddr = hosts[1].address().parse().unwrap();
    let liar = endpoint(SecretKey::from_bytes(&seed))
        .alpns(vec![b"band/ping/0".to_vec(), sync::ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr(address)
        .unwrap()
        .bind()
        .await
        .unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = liar.accept().await {
            if let Ok(connection) = incoming.await {
                connection.close(0u32.into(), b"x\ndone 2 of 2 members answered\n");
            }
        }
    });

    let ping = tokio::task::spawn_blocking(move || {
        let ping = hosts[0].ask("ping", &[]);
        assert!(line_about(&stdout(&ping), &hosts[1]).starts_with("lost "));
        ping
    });
    let ping = ping.await.unwrap();
    assert!(!ping.status.success(), "{ping:?}");
    assert!(
        stderr(&ping).contains("1 of 2 members answered"),
        "{ping:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_forged_callers_must_prove_their_addresses() {
    const FLOOD: usize = 400;
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _running = hosts.each_ref().map(|host| host.run(&members));

    // Gather the first packet of many connections by having them call a
    // socket that never answers.
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nobody =
        EndpointAddr::new(SecretKey::generate().public()).with_ip_addr(sink.local_addr().unwrap());
    let caller = endpoint(SecretKey::generate()).bind().await.unwrap();

    for _ in 0..FLOOD {
        let (caller, nobody) = (caller.clone(), nobody.clone());
        tokio::spawn(async move { drop(caller.connect(nobody, sync::ALPN).await) });
    }

    let mut first_packets = BTreeMap::new();
    let mut packet = [0; 2048];

    while first_packets.len() < FLOOD {
        let len = timeout(Duration::from_secs(20), sink.recv(&mut packet))
            .await
            .expect("the calls keep coming")
            .unwrap();
        // The ID that the caller chose for this connection follows the flags,
        // the version and its own length.
        let id = packet[6..6 + usize::from(packet[5])].to_vec();
        first_packets.entry(id).or_insert(packet[..len].to_vec());
    }

    let flooder = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for packet in first_packets.values() {
        flooder.send_to(packet, hosts[1].address()).await.unwrap();
    }

    let mut retries = 0;

    while let Ok(received) = timeout(Duration::from_secs(1), flooder.recv(&mut packet)).await {
        received.unwrap();
        // The type of a long-header packet in version 1; 3 is Retry.
        retries += usize::from(packet[0] >> 4 == 0b1111);
    }

    assert!(retries > 0, "every forged caller was let in");

    let ping = tokio::task::spawn_blocking(move || hosts[0].ask("ping", &[]));
    let ping = ping.await.unwrap();
    assert!(ping.status.success(), "{ping:?}");
}
