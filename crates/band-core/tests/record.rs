//! What a signed record promises to a host that receives one from a stranger.

use std::sync::LazyLock;

use band_core::{DecodeError, HostId, Record, SigningKey};
use proptest::{collection::vec, prelude::*, sample::Index};

static KEY: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::from_seed(&[7; 32]));

fn value() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..=Record::MAX_VALUE_LEN)
}

proptest! {
    #[test]
    fn a_record_arrives_as_its_author_signed_it(seq: u64, value in value()) {
        let sent = KEY.sign(seq, &value).unwrap();
        let received = Record::decode(sent.as_bytes()).unwrap();

        prop_assert_eq!(received.author(), KEY.id());
        prop_assert_eq!(received.version(), sent.version());
        prop_assert_eq!(received.version().seq(), seq);
        prop_assert_eq!(received.value(), value);
        prop_assert_eq!(received.as_bytes(), sent.as_bytes());
    }

    #[test]
    fn a_record_with_any_bit_changed_is_refused(
        seq: u64,
        value in value(),
        at: Index,
        bit in 0..8u32,
    ) {
        let mut bytes = KEY.sign(seq, &value).unwrap().as_bytes().to_vec();
        let at = at.index(bytes.len());
        bytes[at] ^= 1u8 << bit;
        prop_assert!(Record::decode(&bytes).is_err());
    }

    #[test]
    fn a_record_cut_short_or_added_to_is_refused(
        value in value(),
        cut: Index,
        extra in vec(any::<u8>(), 1..64),
    ) {
        let bytes = KEY.sign(1, &value).unwrap().as_bytes().to_vec();
        prop_assert!(Record::decode(&bytes[..cut.index(bytes.len())]).is_err());
        prop_assert!(Record::decode(&[bytes, extra].concat()).is_err());
    }

    #[test]
    fn arbitrary_bytes_are_refused(bytes in vec(any::<u8>(), 0..2 * Record::MAX_LEN)) {
        prop_assert!(Record::decode(&bytes).is_err());
    }

    #[test]
    fn a_host_id_survives_being_printed_and_read(seed: [u8; 32]) {
        let id = SigningKey::from_seed(&seed).id();
        prop_assert_eq!(id.to_string().parse::<HostId>().unwrap(), id);
    }
}

#[test]
fn a_value_over_the_limit_cannot_be_signed() {
    let longest = [0; Record::MAX_VALUE_LEN];
    assert_eq!(
        KEY.sign(1, &longest).unwrap().as_bytes().len(),
        Record::MAX_LEN
    );
    assert!(KEY.sign(1, &[0; Record::MAX_VALUE_LEN + 1]).is_err());
}

#[test]
fn a_record_in_an_unknown_format_is_told_apart_from_a_forged_one() {
    let mut bytes = KEY.sign(1, b"up").unwrap().as_bytes().to_vec();
    bytes[12] += 1;
    assert_eq!(Record::decode(&bytes).unwrap_err(), DecodeError::Format);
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
