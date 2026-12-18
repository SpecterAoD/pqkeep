# Code signing policy

[English](CODE_SIGNING_POLICY.md) | **Deutsch**

**Stand (18.12.2026):** PQKeep unterstützt nur Linux; Windows ist bis nach 1.0 eingefroren
([ADR Linux-Server first](docs/de/development/ADR_LINUX_SERVER_FIRST.md)). Linux-Release-Artefakte sind
über GitHub-Build-Attestation, Sigstore-Signatur und Prüfsummen abgesichert; eine
Authenticode-Signatur gibt es nicht. Die Bewerbung bei der [SignPath Foundation](https://signpath.org)
(erste Ablehnung am 08.11.2026 mangels Sichtbarkeit) ruht mit Windows. Kommen Windows-Releases
zurück und wird eine Bewerbung angenommen, tragen sie den oben genannten Hinweis (englischer Wortlaut
von SignPath).

- Signiert werden nur Binaries, die GitHub Actions aus diesem öffentlichen Repository baut; nur
  eigene Binaries, keine fremden.
- Jede Signatur wird manuell freigegeben; Zugangsdaten liegen nur im geschützten Environment
  `release` mit Pflicht-Review.
- Rollen: Committer, Reviewer und Freigeber ist [SpecterAoD](https://github.com/SpecterAoD).
  Beiträge Dritter werden vor dem Merge geprüft. Alle Beteiligten nutzen Multi-Faktor-
  Authentifizierung bei GitHub und SignPath.
- Datenschutz: Das Programm überträgt keine Informationen an andere Systeme, außer auf
  ausdrücklichen Wunsch der Person, die es nutzt, installiert oder betreibt. Keine Telemetrie.
- Lizenz: Apache License 2.0, kein proprietärer Code.
