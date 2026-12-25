# Patched copies of other crates

Only two crates are patched; everything else comes unchanged from crates.io and runs inside
[`secretrun`](../crates/secretrun/README.md) where it handles secrets.

| Package | Upstream | Why a patch |
|---|---|---|
| `age` 0.13.0 | [str4d/rage](https://github.com/str4d/rage), MIT OR Apache-2.0 | see [AGE.md](../docs/AGE.md#implementation-notes-478) |
| `age-core` 0.13.0 | the same | the same |

- `upstream-archives.json`: address and SHA-256 of the original archives.
- `upstream-sha256.json`: SHA-256 of every original file.
- `patches-sha256.json`: SHA-256 of every changed or added file.
- `patches/`: the changes as patch files.

`scripts/check_vendor.py` compares the files with these lists, and `scripts/vendor_age_tests.py` runs the upstream tests
against original plus patch. Both run in CI. The original license texts are kept.
