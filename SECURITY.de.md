# Security policy

[English](SECURITY.md) | **Deutsch**

**Sicherheitslücken bitte nicht als öffentliches Issue melden**, sondern über **[Report a vulnerability](https://github.com/SpecterAoD/pqkeep/security/advisories/new)**
(Security → Report a vulnerability in diesem Repository, private Meldung). Veröffentlichte
Hinweise: <https://github.com/SpecterAoD/pqkeep/security/advisories>. Hilfreich: betroffene Version/Commit,
Plattform (Distribution, Kernel, Architektur), Schritte zur Reproduktion (ohne echte Geheimnisse), Einschätzung der Auswirkung.

Ziele (keine Garantie, ein Maintainer in der Freizeit): Eingangsbestätigung innerhalb von 7 Tagen,
erste Bewertung innerhalb von 30 Tagen, Behebung und abgestimmte Veröffentlichung innerhalb von 90
Tagen, bei kritischen Lücken früher. Meldende werden auf Wunsch genannt.

Im Rahmen: Krypto-Fehlanwendung, Schwächen im Container- oder `.pqkf`-Format, Parser-Fehler,
Passphrase-Verarbeitung, Anmeldung und Grenzen der REST-API, Ausbruch aus der Sandbox,
Lieferkette dieses Repositorys. Außerhalb: kompromittierter Rechner, Hardware-Seitenkanäle,
Lücken in fremden Crates ohne PQKeep-spezifische Auswirkung, Befunde nur mit abgeschaltetem Schutz
(z. B. `--no-sandbox`).

Vor 1.0 wird nur die jeweils neueste Version unterstützt. Kein externes Audit; Bibliotheken nicht
FIPS-140-validiert. Beim Löschen gibt es keine vollständige Garantie: `zeroize` erfasst Kopien außerhalb
verwalteter Puffer nicht zuverlässig. Erforderliche Speichersperren müssen vor der sensiblen
Verarbeitung gelingen; es gibt keinen ungesperrten Rückfall.
