# License texts missing from crates

Some crates declare a license but ship no license text. `scripts/release_deb_licenses.py` takes the text for exactly that crate version from `<name>-<version>/` here; without one the package build fails. A crate's own license files always take precedence.

| Crate | Declared | Source of the text |
|---|---|---|
| cookie-factory 0.3.3 | MIT | Unchanged `LICENSES/MIT.txt` from the upstream repository at the published commit `d36b805dbd7dd65f2df947235c5bcc573afe2c76` |
| io_tee 0.1.1 | MIT OR Apache-2.0 | Upstream has no license file either; used under Apache-2.0, unchanged standard text (same as `LICENSE`) |
