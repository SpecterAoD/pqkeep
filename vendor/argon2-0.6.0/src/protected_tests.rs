//! DE: Finaler Argon2-Scratch muss vor Freigabe des Owners leer sein.
//! EN: Final Argon2 scratch must be empty before owner release.

use super::{OperationWorkspace, WorkerWorkspace, WorkspaceInputs};
use crate::{Algorithm, Argon2, Block, Params, Version};
use std::vec;
use std::vec::Vec;

#[test]
fn finalization_clears_block_bytes_and_final_block_before_return() {
    let params = Params::new(32, 1, 1, Some(32)).unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let seed = std::process::id().to_le_bytes();
    let password: Vec<u8> = (0..32).map(|i| seed[i % seed.len()] ^ (i as u8)).collect();
    let salt: Vec<u8> = (0..16).map(|i| seed[i % seed.len()] ^ (i as u8)).collect();
    let mut memory = vec![Block::new(); 32];
    let mut work = OperationWorkspace::default();
    let mut workers = [WorkerWorkspace::default()];
    let mut out = [0u8; 32];
    argon
        .hash_password_into_with_workspace(
            WorkspaceInputs {
                password: &password,
                salt: &salt,
                associated_data: &[],
            },
            &mut out,
            &mut memory,
            &mut work,
            &mut workers,
        )
        .unwrap();
    assert!(out.iter().any(|byte| *byte != 0));
    assert!(work.block_bytes.iter().all(|byte| *byte == 0));
    assert!(work.final_block.as_ref().iter().all(|word| *word == 0));
}

#[test]
fn finalization_error_clears_populated_scratch() {
    let params = Params::new(32, 1, 1, Some(32)).unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut memory = vec![Block::new(); 32];
    memory[31].as_mut()[0] = u64::from(std::process::id()) | 1;
    let mut work = OperationWorkspace::default();
    assert!(work.finalize(&argon, &memory, &mut []).is_err());
    assert!(work.block_bytes.iter().all(|byte| *byte == 0));
    assert!(work.final_block.as_ref().iter().all(|word| *word == 0));
}
