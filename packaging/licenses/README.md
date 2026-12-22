# License texts missing from crates / In Crates fehlende Lizenztexte

EN: Some crates declare a license but ship no license text. `scripts/release_deb_licenses.py` takes the text for exactly that crate version from `<name>-<version>/` here; without one the package build fails. A crate's own license files always take precedence.

DE: Manche Crates nennen eine Lizenz, liefern aber keinen Text mit. `scripts/release_deb_licenses.py` nimmt den Text für genau diese Crate-Version aus `<name>-<version>/` hier; fehlt er, scheitert der Paketbau. Eigene Lizenzdateien eines Crates haben immer Vorrang.

| Crate | Declared / Angabe | Source of the text / Herkunft des Textes |
|---|---|---|
| cookie-factory 0.3.3 | MIT | Unchanged `LICENSES/MIT.txt` from the upstream repository at the published commit `d36b805dbd7dd65f2df947235c5bcc573afe2c76` / unverändert aus dem Upstream-Repository am veröffentlichten Commit |
| io_tee 0.1.1 | MIT OR Apache-2.0 | Upstream has no license file either; used under Apache-2.0, unchanged standard text (same as `LICENSE`) / auch upstream ohne Lizenzdatei; genutzt unter Apache-2.0, unveränderter Standardtext (gleich `LICENSE`) |
