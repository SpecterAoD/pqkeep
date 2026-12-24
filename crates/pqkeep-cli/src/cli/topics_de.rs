//! DE: Hilfethemen auf Deutsch. EN: Help topics in German.

/// DE: (Name, Text). EN: (name, text).
pub const TOPICS: [(&str, &str); 6] = [
    (
        "passphrase",
        "PASSPHRASE\n\n\
Regeln für neue Passphrasen:\n\
  - mindestens 16, höchstens 1024 Zeichen (Unicode-Zeichen nach NFKC, nicht Bytes)\n\
  - Klein- und Großbuchstabe, Ziffer, Sonderzeichen (Leer- und Satzzeichen zählen)\n\
  - keine Wiederholungen (aaaa), Folgen (1234, abcd) oder Tastaturreihen (qwertz)\n\
  - häufige Passwörter/Wörter dürfen höchstens ein Drittel ausmachen\n\
  - geschätzte Stärke mindestens 128 Bit (post-quanten-tauglich; mit --min-bits bis 256)\n\n\
Eingabe nur verdeckt im Terminal oder über --passphrase-stdin, nie als Argument.\n\
Am sichersten: pqkeep passphrase (32 Zeichen; Länge wählbar: pqkeep passphrase 40).\n\n\
Beispiel:\n  pqkeep passphrase --length 32 --no-ambiguous",
    ),
    (
        "algorithms",
        "ALGORITHMEN\n\n\
  age        mlkem768x25519 (ML-KEM-768 mit X25519)\n\
  OpenPGP    ML-KEM-768+X25519 und ML-DSA-65+Ed25519 (RFC 9980)\n\
  Container  AES-256-GCM; Argon2id leitet den Schlüssel aus der Passphrase ab (256 MiB\n\
             bzw. 1 GiB)\n\n\
Private Schlüssel werden als kompakter Seed gespeichert. Die Bibliotheken sind nicht\n\
FIPS-140-validiert und nicht extern auditiert.\n\n\
Beispiel:\n  pqkeep age keygen --name \"Max Muster\" --out max.key.json",
    ),
    (
        "container",
        "CONTAINER (SCHLÜSSELDATEI)\n\n\
JSON-Datei mit Algorithmus, Fingerabdruck, Erstellungszeit, Metadaten, öffentlichem\n\
Schlüssel und dem mit Passphrase verschlüsselten privaten Teil.\n\
ACHTUNG: Metadaten (Name, Organisation …) sind NICHT verschlüsselt, nur gegen\n\
Änderung geschützt. Rechte 0600.\n\
\n\
Beispiel:\n  pqkeep inspect max.key.json",
    ),
    (
        "files",
        "DATEIEN\n\n\
pqkeep age und pqkeep pgp verschlüsseln eine Datei für einen oder mehrere Empfänger;\n\
pqkeep pgp signiert und prüft auch (abgetrennte Signatur).\n\
Beim Verschlüsseln und Entschlüsseln wird nichts überschrieben und bei Fehlern nichts\n\
veröffentlicht. Sichtbar bleibt die ungefähre Größe. Zeitstempel und Rechte werden nicht\n\
übernommen. Originale werden nicht gelöscht.\n\n\
Beispiel:\n  pqkeep age encrypt bericht.pdf --recipient age1pq1… -o bericht.age\n  pqkeep age decrypt bericht.age --key max.key.json -o bericht.pdf",
    ),
    (
        "security",
        "SICHERHEIT UND GRENZEN\n\n\
  - Speicherseiten mit Geheimnissen werden gesperrt (kein Swap), Core Dumps\n\
    abgeschaltet. Unvollständige Sperre führt zum Fehler; Nullen hat Compiler-/OS-Grenzen.\n\
  - Schutz gilt gegen Diebstahl von Dateien, nicht gegen Schadsoftware auf dem Rechner.\n\
  - Empfohlen: Festplattenverschlüsselung, verschlüsselter Swap, kein Ruhezustand.\n\
  - Fingerabdruck öffentlicher Schlüssel immer auf einem zweiten Weg abgleichen.\n\
  - Nicht als root ausführen.\n\n\
Beispiel:\n  pqkeep --verbose inspect max.key.json",
    ),
    (
        "verify",
        "RELEASES PRÜFEN\n\n\
Jedes Release (auch Betas) wird signiert und mit Prüfsummen veröffentlicht.\n\
  sha256sum -c SHA256SUMS\n\
  gh attestation verify <datei> --repo SpecterAoD/pqkeep\n\
  cosign verify-blob … (siehe README)\n\
\n\
Beispiel:\n  sha256sum -c SHA256SUMS",
    ),
];
