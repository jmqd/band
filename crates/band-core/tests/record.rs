//! What a signed record promises to a host that receives one from a stranger.

use std::sync::{Arc, LazyLock};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use band_core::{
    announcer::Announcer,
    clock::WallTime,
    identity::{HostId, WorkingKey},
    payload::Payload,
    record::{Announcement, EnvelopeError, Record, RecordError},
    registry::Registry,
};
use proptest::{collection::vec, prelude::*, sample::Index};

const SEED: [u8; 32] = [7; 32];

static KEY: LazyLock<Arc<WorkingKey>> = LazyLock::new(|| Arc::new(WorkingKey::from_seed(&SEED)));

fn payload() -> impl Strategy<Value = Payload> {
    vec(any::<u8>(), 0..=Payload::MAX_LEN).prop_map(|bytes| Payload::new(bytes).expect("it fits"))
}

fn sign(now: u64, payload: Payload) -> Announcement {
    let nothing = Registry::new([KEY.id()]);
    Announcer::new(KEY.clone()).sign(&nothing, WallTime::from_millis(now), payload)
}

fn announcement() -> impl Strategy<Value = Announcement> {
    (any::<u64>(), payload()).prop_map(|(now, payload)| sign(now, payload))
}

proptest! {
    #[test]
    fn an_announcement_arrives_as_its_author_signed_it(now: u64, payload in payload()) {
        let sent = sign(now, payload.clone());
        let received = Announcement::decode(sent.as_bytes().to_vec()).unwrap();

        prop_assert_eq!(received.author(), KEY.id());
        prop_assert_eq!(received.time(), sent.time());
        prop_assert_eq!(received.version(), sent.version());
        prop_assert_eq!(received.payload(), &payload);
        prop_assert_eq!(received.as_bytes(), sent.as_bytes());
    }

    #[test]
    fn a_record_with_any_bit_changed_is_refused(
        sent in announcement(),
        at: Index,
        bit in 0..8u32,
    ) {
        let mut bytes = sent.as_bytes().to_vec();
        let at = at.index(bytes.len());
        bytes[at] ^= 1u8 << bit;
        prop_assert!(Record::decode(bytes).is_err());
    }

    #[test]
    fn a_record_cut_short_or_added_to_is_refused(
        sent in announcement(),
        cut: Index,
        extra in vec(any::<u8>(), 1..64),
    ) {
        let bytes = sent.as_bytes();
        prop_assert!(Record::decode(bytes[..cut.index(bytes.len())].to_vec()).is_err());
        prop_assert!(Record::decode([bytes, &extra].concat()).is_err());
    }

    #[test]
    fn a_host_id_survives_being_printed_and_read(seed: [u8; 32]) {
        let id = WorkingKey::from_seed(&seed).id();
        prop_assert_eq!(id.to_string().parse::<HostId>().unwrap(), id);
    }
}

/// Signs any content at all, as a member with its own software could.
fn sign_anything(format: &str, content: &[u8]) -> Vec<u8> {
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &SEED).expect("a seed");
    let time = 1u64.to_be_bytes();
    let public_key = pair.public_key().as_ref();
    let signed = [format.as_bytes(), public_key, &time, content].concat();
    let mut signature = vec![0; 4627];
    pair.sign(&signed, &mut signature).expect("it fits");
    [signed, signature].concat()
}

#[test]
fn a_genuine_signature_does_not_excuse_what_it_signs() {
    let announce = |len| {
        Record::decode(sign_anything(
            "band/announcement/0 ML-DSA-87\n",
            &vec![0; len],
        ))
    };
    let longest = announce(Payload::MAX_LEN).unwrap();
    assert_eq!(longest.as_bytes().len(), Record::MAX_LEN);
    let too_long = announce(Payload::MAX_LEN + 1).unwrap_err();
    assert!(matches!(too_long, RecordError::Payload(_)), "{too_long:?}");

    let open = |millis: u32, rest: &[u8]| {
        let opening = [&[9; 32][..], &millis.to_be_bytes(), rest].concat();
        Record::decode(sign_anything("band/session/1 ML-DSA-87\n", &opening))
    };

    for millis in [100, 3_600_000] {
        assert!(matches!(open(millis, &[]), Ok(Record::Session(_))));
    }

    for millis in [0, 99, 3_600_001, u32::MAX] {
        let refused = open(millis, &[]).unwrap_err();
        assert!(matches!(refused, RecordError::Interval(_)), "{refused:?}");
    }

    assert_eq!(open(1000, &[0]).unwrap_err(), RecordError::Opening);
}

#[test]
fn a_session_is_no_announcement() {
    let session = include_bytes!("session-1.bin");
    let refused = Announcement::decode(&session[..]).unwrap_err();
    assert_eq!(refused, RecordError::NotAnAnnouncement);
}

#[test]
fn a_record_in_an_unknown_format_is_told_apart_from_a_forged_one() {
    let mut bytes = sign_anything("band/announcement/0 ML-DSA-87\n", b"up");
    bytes[18] += 1;
    let refused = Record::decode(bytes).unwrap_err();
    assert_eq!(refused, RecordError::Envelope(EnvelopeError::Format));
}

#[test]
fn a_malformed_host_id_is_refused() {
    let id = KEY.id().to_string();

    for bad in [
        "",
        &id[1..],
        &id[2..],
        &format!("{id}00"),
        &id.replace(|_| true, "g"),
    ] {
        assert!(bad.parse::<HostId>().is_err(), "{bad:?}");
    }
}
