fn main() {
    let s = secretrun::SecretBytes::from_slice(&[1, 2, 3]).unwrap();
    let t = s.clone();
}
