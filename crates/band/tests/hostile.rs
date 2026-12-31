//! What someone on the network can do to a running daemon without being a
//! member, or by being one that lies.

mod common;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use band::sync;
use common::{Host, PATIENCE, Running, endpoint, hosts, line_about, members, stderr, stdout};
use iroh::{EndpointAddr, SecretKey};
use tempfile::TempDir;
use tokio::{net::UdpSocket, time::timeout};

#[tokio::test(flavor = "multi_thread")]
async fn words_from_the_network_cannot_pass_for_the_daemons_own() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let log = Arc::default();
    let _running = Running::start_logged(&mut hosts[0].daemon(&members), &log);

    // The second host hangs up on everyone, with words that would end the
    // answer to a roll call if the daemon repeated them as they are.
    let liar = hosts[1].endpoint().await;
    tokio::spawn(async move {
        while let Some(incoming) = liar.accept().await {
            if let Ok(connection) = incoming.await {
                connection.close(0u32.into(), b"x\ndone 2 of 2 members answered\n");
            }
        }
    });

    let rollcall = tokio::task::spawn_blocking(move || {
        let rollcall = hosts[0].ask("rollcall", &[]);
        assert!(line_about(&stdout(&rollcall), &hosts[1]).contains(" unanswered "));
        rollcall
    });
    let rollcall = rollcall.await.unwrap();
    assert!(!rollcall.status.success(), "{rollcall:?}");
    assert!(
        stderr(&rollcall).contains("1 of 2 members answered"),
        "{rollcall:?}"
    );

    log.until_says("no sync with");
    let lines = log.lines();
    let is_its_own = |line: &String| line.starts_with("band: ");
    assert!(lines.iter().all(is_its_own), "{lines:?}");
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
    send_all(&stranger, &packets[..200], flooded).await;
    // The third host is down, and someone else speaks from its address.
    let forger = UdpSocket::bind(absent.address()).await.unwrap();
    send_all(&forger, &packets[200..], flooded).await;
    let mut answer = [0; 2048];

    loop {
        let answered = timeout(PATIENCE, forger.recv(&mut answer)).await;
        answered.expect("the host answers").unwrap();

        if asks_for_proof(&answer) {
            break;
        }
    }

    // The stranger came first, so whatever the host has to say to it is here.
    while stranger.try_recv(&mut answer).is_ok() {
        assert!(!asks_for_proof(&answer), "a stranger may knock again");
    }

    let rollcall = caller.ask("rollcall", &[]);
    let answer = stdout(&rollcall);
    assert!(
        line_about(&answer, flooded).contains(" answered "),
        "{rollcall:?}"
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

    // Some calls may give up before their first packet is seen.
    for _ in 0..count + count / 2 {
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

async fn send_all(from: &UdpSocket, packets: &[Vec<u8>], to: &Host) {
    for packet in packets {
        let sent = from.send_to(packet, to.address()).await;
        sent.expect("the packet is sent");
    }
}

/// Whether a host wants the sender to show that it gets what is sent to its
/// address. That is the type of a long-header packet in version 1; 3 is Retry.
fn asks_for_proof(packet: &[u8]) -> bool {
    packet[0] >> 4 == 0b1111
}
