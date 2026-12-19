# Issue #478: hybrides age-Dateiprofil

`pqkeep age encrypt QUELLE --recipient AGE1... --out DATEI` und
`pqkeep age decrypt QUELLE --identity SCHLUESSELDATEI --out DATEI` verwenden
den age-Empfänger `mlkem768x25519`. Sie verarbeiten einzelne reguläre
Dateien. Das ist ein getrenntes age-Format; bestehende `.pqkf`-Formate und
Schlüssel-IDs bleiben unverändert.

Der Adapter akzeptiert nur `age::pq::Recipient` und `age::pq::Identity`,
begrenzt Empfänger auf 64 und Schlüsseldateien auf 4 KiB und verlangt private
Dateirechte für Schlüssel. Quelldateien werden geöffnet, ohne finalen
Symlinks zu folgen. Die bestehende `TempOutput`-Ausgabe veröffentlicht ohne
Überschreiben erst nach Abschluss des age-Streams, authentifiziertem EOF beim
Entschlüsseln und Synchronisierung. Kryptografie läuft auf einem gesperrten
512-KiB-Stack und in einem gesperrten 4-MiB-`SecretAlloc`-Heap-Bereich;
scheitert die Einrichtung, wird die Operation verweigert.

Abhängigkeiten: lokale Quellkopien von age/age-core 0.13.0 und i18n-config
0.4.8 mit den drei Quell-Diffs in `vendor/patches/issue-478/`
(`age-stream.patch`, `age-core-sysrng.patch`, `i18n-config-toml.patch`).
Die Quellen von age und age-core enthalten die Apache-2.0-/MIT-Lizenztexte
von Upstream; i18n-config behält seine MIT-Lizenz. Der i18n-config-Patch
ersetzt das nicht mehr gewartete `basic-toml` durch `toml`. Die Cargo-Patches
vereinheitlichen den ML-KEM-/Keccak-/SHA3-Graphen und die
base64ct-/HKDF-/HMAC-Instanzen des Produkts.

Die vendorten age-Testvektoren und reinen Testmodule mit festen Vektoren oder
veröffentlichten Beispiel-Privatschlüsseln sind nicht Teil des Produkt-Branches.
Der vollständige Upstream-Testbestand wurde vor der Integration in der
isolierten Probe geprüft;
die Produkttests für Interoperabilität, I/O-Fehler und Speicherreste liegen im
Repository.

Dieses Profil enthält keine Schlüsselerzeugung, Armor-Eingabe,
Ordnerarchive, asynchrones Streaming oder neue native `.pqkf`-Suite. Die
4-MiB-Grenze wurde bisher nur für synchrones Vorwärts-Streaming in der
isolierten Probe gemessen. ARM64, Produktrückstandsmessung, Fehler-/Race-
Verhalten und externes Review sind weiterhin Abnahmebedingungen vor Release.
