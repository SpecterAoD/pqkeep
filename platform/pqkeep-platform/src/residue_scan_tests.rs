//! DE: Tests der Treffer-Grenzlogik des Rückstandsscanners. EN: Tests of the residue scanner's hit-boundary logic.

use super::find_starts;

fn inv(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| !b).collect()
}

#[test]
fn hit_spanning_the_batch_boundary_is_found_exactly_once() {
    let needle = [1u8, 2, 3, 4];
    let mut chunk = vec![0u8; 20];
    // DE: Treffer beginnt bei 14 und reicht in die Überlappung (Abschnitt = 16 Bytes).
    chunk[14..18].copy_from_slice(&needle);
    assert_eq!(find_starts(&chunk, 16, &inv(&needle)), vec![14]);
    // DE: Im nächsten Abschnitt (beginnt bei 16) liegt der Treffer vor dessen Anfang und zählt nicht erneut.
    assert_eq!(
        find_starts(&chunk[16..], 16, &inv(&needle)),
        Vec::<usize>::new()
    );
}

#[test]
fn hit_starting_in_the_overlap_belongs_to_the_next_chunk() {
    let needle = [9u8, 8, 7];
    let mut chunk = vec![0u8; 18];
    chunk[16..].copy_from_slice(&needle[..2]);
    assert_eq!(find_starts(&chunk, 16, &inv(&needle)), Vec::<usize>::new());
}
