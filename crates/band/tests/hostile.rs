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

/// Under a flood, a host lets in only members, and only once they show that
/// they get what is sent to their address.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_keeps_strangers_out_and_members_in() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [caller, flooded, absent] = &hosts;
    let _running = [caller.run(&members), flooded.run(&members)];
    let packets = first_packets(400).await;

    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(retries(&stranger, &packets[..200], flooded).await, 0);
    // The third host is down, and someone else speaks from its address.
    let forger = UdpSocket::bind(absent.address()).await.unwrap();
    assert!(retries(&forger, &packets[200..], flooded).await > 0);

    let ping = caller.ask("ping", &[]);
    let answer = stdout(&ping);
    assert!(
        line_about(&answer, flooded).starts_with("pong "),
        "{ping:?}"
    );
}

/// Returns the first packet of each of `count` connections, which go to a
/// socket that never answers.
async fn first_packets(count: usize) -> Vec<Vec<u8>> {
    let sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a free UDP port");
    let nobody = EndpointAddr::new(SecretKey::generate().public())
        .with_ip_addr(sink.local_addr().expect("a bound address"));
    let caller = endpoint(SecretKey::generate())
        .bind()
        .await
        .expect("the caller starts");

    for _ in 0..count {
        let (caller, nobody) = (caller.clone(), nobody.clone());
        tokio::spawn(async move { drop(caller.connect(nobody, sync::ALPN).await) });
    }

    let mut packets = BTreeMap::new();
    let mut packet = [0; 2048];

    while packets.len() < count {
        let len = timeout(Duration::from_secs(20), sink.recv(&mut packet))
            .await
            .expect("the calls keep coming")
            .expect("the socket works");
        // The ID that the caller chose for this connection follows the flags,
        // the version and its own length.
        let id = packet[6..6 + usize::from(packet[5])].to_vec();
        packets.entry(id).or_insert(packet[..len].to_vec());
    }

    packets.into_values().collect()
}

/// Sends `packets` to `host`, and returns how many times it asks for proof of
/// the sender's address.
async fn retries(from: &UdpSocket, packets: &[Vec<u8>], host: &Host) -> usize {
    for packet in packets {
        from.send_to(packet, host.address())
            .await
            .expect("the packet is sent");
    }

    let mut retries = 0;
    let mut answer = [0; 2048];

    while let Ok(received) = timeout(Duration::from_millis(500), from.recv(&mut answer)).await {
        received.expect("the socket works");
        // The type of a long-header packet in version 1; 3 is Retry.
        retries += usize::from(answer[0] >> 4 == 0b1111);
    }

    retries
}
