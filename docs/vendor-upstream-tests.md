# Vollständige Upstream-Tests für Vendor-Patches

Issue #413 verlangt für jede der 21 gepatchten Crates einen Testlauf mit den
Testquellen und Testdaten des jeweiligen Upstream-Repositories. Die
veröffentlichten `.crate`-Archive allein reichen dafür nicht aus: Cargo lässt
beim Veröffentlichen unter anderem Testziele und externe Testvektoren weg.

Die CI-Matrix in `.github/workflows/vendor-upstream.yml` führt jede Crate als
eigenen Job aus. `vendor_upstream_archives.json` pinnt die SHA-256-Werte der
veröffentlichten Archive; `vendor_upstream_revisions.json` pinnt Repository,
Commit und Crate-Pfad. `stage_vendor_upstream.py` prüft die Originaldateien und
legt die geprüften pqkeep-Patches darüber. `test_vendor_upstream.py` holt den
vollständigen Upstream-Stand einschließlich Submodulen, prüft dessen
Quelldateien gegen die Archiv-Herkunft, ergänzt die ursprünglichen Tests und
Entwicklungsabhängigkeiten und startet `cargo test`. Fehlende Testdaten oder
abweichende Dateien lassen den Job fehlschlagen. Für Hyper wird das vom
Upstream auf Stable unterstützte Profil `--features full` verwendet; die
übrigen Crates laufen mit `--all-features`.

Einzelne Crate lokal nachstellen (ein neues, leeres Zielverzeichnis wählen):

```bash
python3 scripts/stage_vendor_upstream.py /tmp/pqkeep-vendor-upstream
python3 scripts/test_vendor_upstream.py /tmp/pqkeep-vendor-upstream ml-kem-0.3.4
```

Die Prüfung läuft auf Linux. Plattformabhängige Windows-Pfade werden weiterhin
von der bestehenden projektweiten Windows-CI gebaut; dieser Job misst die
vollständigen Upstream-Testziele auf Linux.
