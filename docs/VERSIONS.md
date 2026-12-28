# Version rules

Applies to the crates `secretrun`, `pqkeep-container`, `pqkeep-age`, `pqkeep-openpgp`, `pqkeep` (the library) and `pqkeep-cli`
(the program).
How a release is made: [RELEASE.md](RELEASE.md).

1. **Each crate has its own version**, written only in its `Cargo.toml`, following
   [Semantic Versioning](https://semver.org). A crate gets a new version only if it changed.
2. **Before 1.0**, a breaking change raises the minor version (0.1 → 0.2), everything else the patch version. **From 1.0
   on**, a breaking change raises the major version; a higher minimum Rust version alone raises the minor version.
3. **A security fix follows the same rules.** If it breaks something, the number says so. Affected versions are named in
   the advisory and yanked if they are on crates.io.
4. **A version number is no proof of origin.** Check the signature and attestation
   ([README](../README.md#verifying-a-release)).

## What counts as breaking

| Part | Breaking |
|---|---|
| Libraries | removing or changing a public item; new trait bounds; a removed Cargo feature or a changed default |
| Protection | removing or weakening anything the README or [MEMORY_HARDENING.md](MEMORY_HARDENING.md) promises, or a new way to continue with less protection |
| Requirements | higher minimum Rust version, kernel or glibc; a dropped platform; clearly more locked memory for the same call |
| Program | removing or changing a command, option, exit code or JSON field; a key file that the previous version could open is refused |

Not breaking: new items, new variants of `#[non_exhaustive]` types, additional protection that needs nothing new from the
caller, the wording of messages and help, and everything behind the feature `test-support`.

## Key file format

The key file has its own number, `format_version`, currently `1`. It does not follow the crate versions and changes only
with the maintainer's approval. A file with any other number is refused as unsupported and stays unchanged
([format](KEY_CONTAINER.md)).

## Tags

| Released | Tag | Example |
|---|---|---|
| Program | `v<version>` | `v0.3.0-beta.1` |
| Library on crates.io | `<crate>-v<version>` | `secretrun-v0.1.0` |

All tags are signed. Published tags are never moved or deleted. `v*` tags start the release
workflow, library tags the crates.io workflow.

## Which versions are in a program?

`pqkeep --version` shows the version of the program. The SBOM of each release file lists the version of every crate
inside, the five above included.
