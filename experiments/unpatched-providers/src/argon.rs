//! Argon2id. B and C use the general API, D the path PQKeep uses today (caller-owned workspaces of the patched crate).
//! There is no failure case with a secret in flight: parameter errors are refused before the password is touched.

use crate::{fill, inverted_eq};
use argon2::{Algorithm, Argon2, Params, Version};
use std::hint::black_box;
use zeroize::Zeroize;

const PASSWORD: (u8, u8) = (0x6B, 29);
const SALT: (u8, u8) = (0x10, 3);
/// Small on purpose: the plain Python reference has to compute every block.
pub const MEMORY_KIB: u32 = 1024;

#[cfg(not(feature = "patched"))]
fn hash(argon: &Argon2<'_>, password: &[u8], salt: &[u8], out: &mut [u8]) -> bool {
    argon.hash_password_into(password, salt, out).is_ok()
}

#[cfg(feature = "patched")]
fn hash(argon: &Argon2<'_>, password: &[u8], salt: &[u8], out: &mut [u8]) -> bool {
    use argon2::{Block, OperationWorkspace, WorkerWorkspace, WorkspaceInputs};
    let mut blocks = vec![Block::default(); argon.params().block_count()];
    let mut work = Box::new(OperationWorkspace::default());
    let mut workers: Vec<WorkerWorkspace> = Vec::new();
    workers.resize_with(argon.params().p_cost() as usize, WorkerWorkspace::default);
    let inputs = WorkspaceInputs {
        password,
        salt,
        associated_data: &[],
    };
    let ok = argon
        .hash_password_into_with_workspace(inputs, out, &mut blocks, &mut work, &mut workers)
        .is_ok();
    blocks.zeroize();
    ok
}

pub fn derive(memory_kib: u32, passes: u32, lanes: u32, out: &mut [u8; 32]) -> bool {
    let mut password = [0u8; 32];
    fill(&mut password, PASSWORD);
    let mut salt = [0u8; 16];
    fill(&mut salt, SALT);
    let params = Params::new(memory_kib, passes, lanes, Some(32)).unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let ok = hash(&argon, &password, &salt, out);
    password.zeroize();
    ok
}

/// Harness only, no provider.
#[inline(never)]
pub fn null(_: &[u8]) -> bool {
    let mut password = [0u8; 32];
    fill(&mut password, PASSWORD);
    black_box(&mut password);
    password.zeroize();
    true
}

/// True if the tag is the externally computed one.
#[inline(never)]
pub fn success<const LANES: u32>(external: &[u8]) -> bool {
    let mut out = [0u8; 32];
    let ok = derive(MEMORY_KIB, 3, LANES, &mut out) && inverted_eq(&out, external);
    out.zeroize();
    ok
}

/// The same with the memory and passes of a profile, one lane.
#[inline(never)]
pub fn large<const MEMORY: u32, const PASSES: u32>(external: &[u8]) -> bool {
    let mut out = [0u8; 32];
    let ok = derive(MEMORY, PASSES, 1, &mut out) && inverted_eq(&out, external);
    out.zeroize();
    ok
}
