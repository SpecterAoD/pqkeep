# pqkeep-platform

Narrow synchronous Linux adapters for [PQKeep](https://github.com/SpecterAoD/pqkeep): locked secret
memory, secret stack and heap region. This is the only place with `unsafe`; every `unsafe` block is
justified (`SAFETY`), the main program stays `forbid(unsafe_code)`. Not a standalone library for
third parties: the API follows PQKeep's needs and may change.

License: Apache-2.0 (see `LICENSE`, `NOTICE`).
