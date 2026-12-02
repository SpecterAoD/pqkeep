# Code signing policy

[English](CODE_SIGNING_POLICY.md) | **Deutsch**

**Stand (08.11.2026):** Die erste Bewerbung bei der [SignPath Foundation](https://signpath.org) wurde
vorerst abgelehnt, weil das Projekt noch zu wenig Sichtbarkeit hat; eine erneute Bewerbung folgt
später. Bis zu einer Zusage werden Release-Binaries **unsigniert** veröffentlicht und über
GitHub-Build-Attestation, Sigstore-Signatur und Prüfsummen abgesichert. Nach der Zusage tragen
Windows-Releases den oben genannten Hinweis (englischer Wortlaut von SignPath).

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
