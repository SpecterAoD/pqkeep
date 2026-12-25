fn main() {
    let s = secretrun::SecretBytes::new(vec![1, 2, 3]).unwrap();
    println!("{s:?}");
}
