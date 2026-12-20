# Issue #478: hybrides age-Dateiprofil – Umsetzungsnotizen

Nutzerdoku: [AGE.md](../user/AGE.md). Diese Notiz hält die Provider-Entscheidungen fest.

- **Provider:** age 0.13.0 / age-core 0.13.0 von crates.io (Archiv-SHA-256 fest in
  `vendor/upstream-archives.json`). Die Vendor-Kopien sind Originalbytes plus je ein dokumentierter Patch
  (`vendor/patches/issue-478/*.patch`), geprüft per `scripts/check_vendor.py`. `scripts/vendor_age_tests.py`
  baut Original + Patch in der CI nach, prüft die Gleichheit mit der Vendor-Kopie und führt die
  vollständige Upstream-Testsuite samt C2SP-Testkit aus (Regel 12).
- **Patch-Inhalte:** Stream-Puffer an Ort und Stelle; kein i18n (stabile Meldungs-IDs, kein fluent);
  scrypt- und P-256-Tag-Empfänger hinter abgeschalteten Features, hpke ohne `nistp` (keine
  NIST-Kurven); cookie-factory ohne async; Kopf-Schreibfehler behalten die E/A-Art;
  `pq::Identity::from_seed`/`write_seed` und `pq::Recipient::from_bytes`/`to_bytes` für den Container.
  Normale Abhängigkeiten: 124 vorher, 145 nachher (204 mit ungepatchtem Provider).
- **Schlüssel:** `KeyAlgorithm::AgeHybrid` (`AGE-MLKEM768X25519`) speichert den 32-Byte-X-Wing-Seed
  im bestehenden Container; der öffentliche Schlüssel ist der 1216-Byte-X-Wing-Schlüssel. Keine
  Klartext-Identitätsdateien.
- **Upstream-Tests:** Die Vendor-Kopie enthält keine Testmodule (`scripts/age_strip_tests.py`); deren
  feste Vektoren und veröffentlichte Testschlüssel wären sonst Code-Scanning-Funde. Die CI führt die
  vollständige Upstream-Testsuite auf Original + Funktionspatch aus und verlangt, dass das Entfernen der
  Testmodule Byte für Byte die Vendor-Kopie ergibt. Nur der SSH-Parser (PEM-Kopfzeilen, Modul
  abgeschaltet) steht in `.gitleaks.toml`.
- **Offen:** Go-age-Interop in der CI, Mutationsbereich für `age_io.rs`/`age_key.rs`, unabhängiges Review.
