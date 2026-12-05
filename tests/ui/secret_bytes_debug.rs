fn main() {
    let s = pqkeep::crypto::SecretBytes::new(vec![1, 2, 3]).unwrap();
    println!("{s:?}");
}
