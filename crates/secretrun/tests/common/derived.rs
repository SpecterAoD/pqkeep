//! What AES-256-GCM keeps in memory besides the key, in the representations of `aes` 0.9, `ghash` 0.6 and `polyval`
//! 0.7 (#636). An independent calculation from FIPS 197 and SP 800-38D; a search for a cipher left behind on purpose
//! shows that it matches the crates. Call it only in the process that is **not** searched: it handles plain values.

// Not every test program uses everything.
#![allow(dead_code, clippy::cast_possible_truncation)]

use super::residue::inverted;

const ROUNDS: usize = 14;
/// Half a round key or field element. The program holds many of them, so a hit by chance is not to be expected.
const PIECE: usize = 8;

type Block = [u8; 16];

/// One representation as inverted search patterns.
pub struct Form {
    pub name: &'static str,
    /// Does a cipher on this CPU keep it for its whole life? The others exist only during a call or not at all.
    pub kept: bool,
    pub parts: Vec<Vec<u8>>,
}

impl Form {
    /// Patterns of `piece` bytes from the plain `values`.
    pub fn new(name: &'static str, kept: bool, values: &[impl AsRef<[u8]>], piece: usize) -> Self {
        assert!(piece >= PIECE);
        let pieces = values.iter().flat_map(|v| v.as_ref().chunks_exact(piece));
        Self {
            name,
            kept,
            parts: pieces.map(inverted).collect(),
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn cpu() -> (bool, bool) {
    let ghash = std::is_x86_feature_detected!("avx") && std::is_x86_feature_detected!("pclmulqdq");
    (std::is_x86_feature_detected!("aes"), ghash)
}

#[cfg(target_arch = "aarch64")]
fn cpu() -> (bool, bool) {
    let aes = std::arch::is_aarch64_feature_detected!("aes");
    (aes, aes)
}

/// Do `aes` and `polyval` use CPU instructions here? The switches are those of the crates.
#[allow(unexpected_cfgs)]
pub fn hardware() -> (bool, bool) {
    let (aes, ghash) = cpu();
    (
        aes && !cfg!(aes_backend = "soft"),
        ghash && !cfg!(polyval_backend = "soft"),
    )
}

/// The representations for `key`. Round keys 0 and 1 are the key itself; other tests search for them.
pub fn aes256_gcm(key: &[u8; 32]) -> Vec<Form> {
    let (aes, ghash) = hardware();
    let keys = round_keys(key);
    let decryption: Vec<Block> = keys[1..ROUNDS].iter().map(inv_mix_columns).collect();
    let sliced: Vec<[u16; 8]> = (0..=ROUNDS).map(|r| bitsliced(&keys[r], r)).collect();
    let stored: Vec<Vec<u8>> = sliced
        .iter()
        .map(|planes| planes.iter().flat_map(|p| p.to_le_bytes()).collect())
        .collect();
    let four_blocks: Vec<Vec<u8>> = sliced
        .iter()
        .map(|planes| planes.iter().flat_map(|p| four_times(*p)).collect())
        .collect();
    let subkey = encrypt(&keys, [0; 16]);
    let (first, powers) = ghash_keys(subkey);
    vec![
        Form::new("round keys 2 to 14", aes, &keys[2..], PIECE),
        Form::new("decryption round keys", aes, &decryption, PIECE),
        Form::new("bitsliced round keys", !aes, &stored, PIECE),
        // Every bit is there four times, so eight bytes would hold only two of the key.
        Form::new("bitsliced for four blocks", false, &four_blocks, 2 * PIECE),
        Form::new("GHASH key", false, &[subkey], PIECE),
        Form::new("GHASH key times x, reversed", true, &[first], PIECE),
        Form::new("GHASH key powers", ghash, &powers, PIECE),
    ]
}

fn double(b: u8) -> u8 {
    (b << 1) ^ ((b >> 7) * 0x1B)
}

fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        product ^= a * (b & 1);
        a = double(a);
        b >>= 1;
    }
    product
}

/// S-box: inverse in the field (`x^254`), then the affine map.
fn substitute(x: u8) -> u8 {
    let inverse = (0..254).fold(1, |power, _| multiply(power, x));
    (1..=4).fold(inverse ^ 0x63, |sum, n| sum ^ inverse.rotate_left(n))
}

fn round_keys(key: &[u8; 32]) -> [Block; ROUNDS + 1] {
    let mut words = [[0u8; 4]; 4 * (ROUNDS + 1)];
    for (word, bytes) in words.iter_mut().zip(key.as_chunks().0) {
        *word = *bytes;
    }
    let mut constant = 1;
    for i in 8..words.len() {
        let mut word = words[i - 1];
        if i % 8 == 0 {
            word.rotate_left(1);
        }
        if i % 4 == 0 {
            word = word.map(substitute);
        }
        if i % 8 == 0 {
            word[0] ^= constant;
            constant = double(constant);
        }
        words[i] = std::array::from_fn(|k| word[k] ^ words[i - 8][k]);
    }
    std::array::from_fn(|round| std::array::from_fn(|k| words[4 * round + k / 4][k % 4]))
}

/// Every column times the circulant matrix with this first row.
fn mix(block: &Block, row: [u8; 4]) -> Block {
    std::array::from_fn(|k| {
        let column = &block[k / 4 * 4..][..4];
        (0..4).fold(0, |sum, i| {
            sum ^ multiply(column[i], row[(4 + i - k % 4) % 4])
        })
    })
}

/// Round key of the equivalent inverse cipher, as the decryption instructions need it.
fn inv_mix_columns(block: &Block) -> Block {
    mix(block, [14, 11, 13, 9])
}

fn encrypt(keys: &[Block; ROUNDS + 1], plain: Block) -> Block {
    let xor = |a: Block, b: &Block| -> Block { std::array::from_fn(|k| a[k] ^ b[k]) };
    let mut state = xor(plain, &keys[0]);
    for (round, key) in keys.iter().enumerate().skip(1) {
        // `SubBytes` and `ShiftRows`.
        state = std::array::from_fn(|k| substitute(state[(k + 4 * (k % 4)) % 16]));
        if round < ROUNDS {
            state = mix(&state, [2, 3, 1, 1]);
        }
        state = xor(state, key);
    }
    state
}

/// Round key of the software implementation: one word per bit of the bytes, the rows shifted back as the skipped
/// `ShiftRows` steps require (none is open in the last round), and the four planes inverted that its S-box leaves
/// inverted.
fn bitsliced(key: &Block, round: usize) -> [u16; 8] {
    let skipped = if round == ROUNDS { 0 } else { round % 4 };
    std::array::from_fn(|plane| {
        let bits = (0..16).fold(0u16, |bits, at| {
            let (row, column) = (at / 4, at % 4);
            let from = (column + 4 - row * skipped % 4) % 4;
            bits | u16::from(key[4 * from + row] >> plane & 1) << at
        });
        let inverted = round > 0 && [0, 1, 5, 6].contains(&plane);
        if inverted { !bits } else { bits }
    })
}

/// Copy of a plane for four blocks at once: every bit four times.
fn four_times(plane: u16) -> [u8; 8] {
    (0..16)
        .fold(0u64, |wide, bit| {
            wide | (u64::from(plane >> bit & 1) * 0xF) << (4 * bit)
        })
        .to_le_bytes()
}

/// `x^128 = x^127 + x^126 + x^121 + 1` in the field of POLYVAL.
const REDUCTION: u128 = 1 << 127 | 1 << 126 | 1 << 121 | 1;

/// Product with the factor `x^-128`, as RFC 8452 defines it.
fn dot(a: u128, b: u128) -> u128 {
    (0..128).fold(0, |sum, bit| {
        let sum = sum ^ (a * (b >> bit & 1));
        if sum & 1 == 1 {
            (sum ^ REDUCTION) >> 1 | 1 << 127
        } else {
            sum >> 1
        }
    })
}

/// The key as `ghash` hands it to `polyval`, then what the version with CPU instructions keeps besides: the powers
/// up to the fourth and for each the value `D` of its reduction.
fn ghash_keys(subkey: Block) -> (Block, Vec<Block>) {
    let reversed = u128::from_be_bytes(subkey);
    let first = (reversed << 1) ^ ((reversed >> 127) * REDUCTION);
    let second = dot(first, first);
    let powers = [first, second, dot(second, first), dot(second, second)];
    let helper = |power: u128| {
        let low = u128::from(power as u64);
        power.rotate_left(64) ^ low << 63 ^ low << 62 ^ low << 57
    };
    let kept = powers[1..].iter().copied();
    let kept = kept.chain(powers.map(helper)).map(u128::to_le_bytes);
    (first.to_le_bytes(), kept.collect())
}
