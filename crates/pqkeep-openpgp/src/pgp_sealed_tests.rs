//! Limits around the encrypted data of an `OpenPGP` message (#648, found by mutation testing).

use super::pgp_filter::{Kind, Refusal, check};
use super::pgp_filter_tests::{message, pkt};

const MARKER: &[u8] = b"\xCA\x03PGP";
/// Largest part in front of the encrypted data and behind it.
const AROUND: usize = 1024 * 1024;

/// Padding packet of `size` bytes with its header.
fn padding(size: usize) -> Vec<u8> {
    pkt(21, &vec![0; size - 6])
}

fn followed_by(parts: &[&[u8]]) -> Result<(), Refusal> {
    check(
        &[&message(35, 1)[..], &parts.concat()].concat(),
        Kind::Message,
    )
}

#[test]
fn exactly_one_mebibyte_may_follow() {
    const TRAILING: Result<(), Refusal> = Err(Refusal::Malformed("trailing data"));
    assert_eq!(followed_by(&[&padding(AROUND)]), Ok(()));
    assert_eq!(
        followed_by(&[&padding(AROUND - MARKER.len()), MARKER]),
        Ok(())
    );
    assert_eq!(followed_by(&[&padding(AROUND + 1)]), TRAILING);
    assert!(followed_by(&[&padding(AROUND), MARKER]).is_err());
}

#[test]
fn packets_in_front_and_behind_are_counted_together() {
    // 4096 with a recipient and the encrypted data.
    for (front, behind, ok) in [
        (4094, 0, true),
        (4095, 0, false),
        (4000, 94, true),
        (4000, 95, false),
        (0, 4095, false),
    ] {
        let data = [MARKER.repeat(front), message(35, 1), MARKER.repeat(behind)].concat();
        let result = check(&data, Kind::Message);
        assert_eq!(result.is_ok(), ok, "{front} {behind}");
    }
}

#[test]
fn encrypted_data_longer_than_the_file_is_refused() {
    let data = message(35, 1);
    assert_eq!(check(&data, Kind::Message), Ok(()));
    assert_eq!(
        check(&data[..data.len() - 1], Kind::Message),
        Err(Refusal::Malformed("truncated"))
    );
}

/// Unknown packet types below 40 are critical, the others are ignored (RFC 9580, 4.3).
#[test]
fn unknown_packets_are_refused_only_if_critical() {
    for (tag, refusal) in [
        (22, Some("message packet")),
        (39, Some("message packet")),
        (40, None),
        (63, None),
    ] {
        let data = [pkt(tag, &[0; 4]), message(35, 1)].concat();
        let expected = refusal.map_or(Ok(()), |reason| Err(Refusal::Unsupported(reason)));
        assert_eq!(check(&data, Kind::Message), expected, "{tag}");
    }
}
