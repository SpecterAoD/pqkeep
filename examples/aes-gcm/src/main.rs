//! Encrypts and decrypts a message with a random key.
#![forbid(unsafe_code)]

use secretrun::SecretBytes;
use secretrun_example_aes_gcm::{open, seal};
use std::error::Error;
use std::fs::File;
use std::io::Read;

fn main() -> Result<(), Box<dyn Error>> {
    // Read straight into locked memory; a key that was elsewhere before leaves its copy there.
    let mut key = SecretBytes::zeroed(32)?;
    let mut nonce = [0u8; 12];
    let mut random = File::open("/dev/urandom")?;
    random.read_exact(key.expose_mut())?;
    random.read_exact(&mut nonce)?;

    let mut message = SecretBytes::from_slice(b"attack at dawn")?;
    let tag = seal(&key, nonce, &mut message)?.ok_or("encryption failed")?;
    println!("encrypted: {:02x?}", message.expose());
    if !open(&key, nonce, &mut message, tag)? {
        return Err("decryption failed".into());
    }
    println!("decrypted: {}", String::from_utf8_lossy(message.expose()));
    Ok(())
}
