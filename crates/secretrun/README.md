# secretrun

Hardening library for [PQKeep](https://github.com/SpecterAoD/pqkeep): locked
buffers for secrets, secret stack and heap region. This is the only place with `unsafe`; every `unsafe` block is
justified (`SAFETY`), the main program stays `forbid(unsafe_code)`. Not a standalone library for
third parties: the API follows PQKeep's needs and may change.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by
you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.

This crate was written with an AI coding assistant (Claude by Anthropic) under the maintainer's direction.
