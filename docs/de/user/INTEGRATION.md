# Kontextmenü im Dateimanager

[English](../../en/user/INTEGRATION.md) | **Deutsch**

Rechtsklick auf eine Datei oder einen Ordner → **„Mit PQKeep verschlüsseln“**, Rechtsklick auf eine
`.pqkf`-Datei → **„Mit PQKeep entschlüsseln“**. Unterstützt unter Linux: **Nemo** (Cinnamon/Linux
Mint), **Nautilus** (GNOME), **Dolphin** (KDE) und **Thunar** (Xfce, siehe [Thunar](#thunar-xfce));
unter Windows der **Explorer** (siehe [Windows](#windows)).

## Einrichten und entfernen

```
pqkeep integrate install      # für gefundene Dateimanager einrichten (--all: für alle)
pqkeep integrate status       # was ist eingerichtet?
pqkeep integrate uninstall    # alles wieder entfernen
```

- Nur für den **aktuellen Benutzer**, ohne Administratorrechte. Geschrieben wird nur unter
  `~/.local/share` (bzw. `$XDG_DATA_HOME`): `nemo/actions/`, `nautilus/scripts/`,
  `kio/servicemenus/` und die Liste `pqkeep/integration.json`.
- **Vollständig rückgängig zu machen:** Die Liste merkt sich jede geschriebene Datei mit Prüfsumme;
  `uninstall` entfernt nur **unveränderte eigene** Dateien. Fremde oder von Ihnen geänderte Dateien
  werden nie überschrieben oder gelöscht.
- Eingetragen wird der **absolute Pfad** dieses Programms. Nach dem Verschieben `install` erneut
  ausführen (`status` meldet ein verschobenes Programm). Abgelehnt werden temporäre Orte, für andere
  beschreibbare Pfade und Pfade mit `" ' \` $ \ %`. Empfehlung: `~/.local/bin/pqkeep`.
- Fehlt der Eintrag danach, den Dateimanager neu starten (z. B. `nemo -q` oder `thunar -q`).
- `integrate` läuft in der Sandbox und darf nur in die genannten Ordner schreiben.

## Thunar (Xfce)

Thunar kennt keine Aktionsdateien, sondern **eine** Datei für alle „Benutzerdefinierten Aktionen“:
`~/.config/Thunar/uca.xml` (bzw. `$XDG_CONFIG_HOME/Thunar/uca.xml`). Darin stehen auch Ihre eigenen
Aktionen. `integrate` geht deshalb besonders vorsichtig vor:

- Eingetragen werden zwei Aktionen mit festen Kennungen `pqkeep-encrypt` (Dateien und Ordner) und
  `pqkeep-decrypt` (nur `*.pqkf`), jeweils für Mehrfachauswahl (`%F`), im Fenster- oder Terminal-Modus
  (bevorzugt `xfce4-terminal -x`). Name, Befehl und Beschreibung werden XML-maskiert.
- **Fremde Aktionen bleiben Byte für Byte erhalten.** Geändert werden nur die beiden eigenen Blöcke;
  die Liste `pqkeep/integration.json` (Version 2) merkt sich je Block eine Prüfsumme. Haben Sie einen
  eigenen Block in Thunar bearbeitet oder trägt eine fremde Aktion dieselbe Kennung, bleibt er stehen
  („Nicht angefasst“).
- **Strenge Prüfung statt Raten:** Akzeptiert wird nur der Aufbau, den Thunar selbst schreibt (ein
  `<actions>`-Rahmen, nicht verschachtelte `<action>`-Blöcke, keine Kommentare, DOCTYPE oder CDATA,
  höchstens 1 MiB, UTF-8). Sonst ändert `integrate` nichts und meldet das. Abhilfe: in Thunar unter
  *Bearbeiten → Benutzerdefinierte Aktionen* einmal etwas ändern und speichern – Thunar schreibt die
  Datei dann im erwarteten Aufbau.
- **Sicherung:** Vor jedem Schreiben in eine vorhandene Datei entsteht daneben
  `uca.xml.pqkeep-bak_JJJJ-MM-TT_HHMMZ` (UTC, erkennbar am `Z`; bei mehreren in derselben Minute mit `-2`, `-3` …). Rechte der Datei bleiben erhalten.
- Fehlt die Datei, dient wie bei Thunar die Vorgabe des Systems (`/etc/xdg/Thunar/uca.xml`, z. B.
  „Terminal hier öffnen“) als Ausgangspunkt – sonst gingen diese Einträge verloren.
- `uninstall` entfernt nur die beiden unveränderten eigenen Blöcke; die Datei selbst bleibt.
- **Thunar neu starten** (`thunar -q`), damit die Einträge erscheinen. Wichtig: Wer im laufenden,
  alten Thunar Aktionen bearbeitet, überschreibt `uca.xml` mit dessen Stand; dann fehlen die
  PQKeep-Einträge (fremde gehen nicht verloren) – einfach `install` erneut ausführen.

## Windows

```
pqkeep integrate install      # Einträge im Explorer einrichten
pqkeep integrate status
pqkeep integrate uninstall
```

- Nur unter `HKCU\Software\Classes` (aktueller Benutzer, **ohne Administratorrechte**):
  `*\shell\PQKeep.Encrypt` (alle Dateien), `Directory\shell\PQKeep.Encrypt` (Ordner) und
  `SystemFileAssociations\.pqkf\shell\PQKeep.Decrypt`. Befehl jeweils
  `"<pfad>\pqkeep.exe" context encrypt|decrypt -- "%1"` als `REG_SZ` (keine Variablen-Erweiterung).
- Rechtsklick-Einträge nur für **eine** Datei (`MultiSelectModel=Single`): Der Explorer würde klassische
  Einträge bei Mehrfachauswahl je Datei einzeln starten. Für **mehrere Dateien** richtet `install`
  zusätzlich **„Senden an → PQKeep“** ein (siehe [Mehrere Dateien](#mehrere-dateien)).
- **Vollständig rückgängig:** Die Liste `%APPDATA%\PQKeep\integration.json` merkt sich jeden Eintrag
  mit Prüfsumme über alle Werte und Unterschlüssel. `uninstall` entfernt nur unveränderte eigene
  Einträge und danach leer gewordene Elternschlüssel; fremde oder geänderte bleiben stehen.
- Programmpfad: absolut mit Laufwerksbuchstabe, kein Netzlaufwerk, nicht im Temp-Ordner, keine
  Zeichen `"` `%`. Empfehlung: `%LOCALAPPDATA%\Programs\PQKeep\pqkeep.exe`.
- **Windows 11** zeigt klassische Einträge erst unter **„Weitere Optionen anzeigen“** (Umschalt+F10).
  Ins neue, verkürzte Menü kommen nur Programme mit signiertem MSIX-Paket – das ist nicht vorgesehen.
- **Fenster statt Konsole:** Liegt `pqkeepw.exe` neben `pqkeep.exe` (im Release-Paket enthalten), zeigt
  der Eintrag auf `"<pfad>\pqkeepw.exe" encrypt|decrypt -- "%1"`. Dieses kleine Startprogramm (ohne
  Konsole, nur sichere Standard-API) startet `pqkeep.exe context --dialog …` ohne Konsolenfenster;
  die Fenster kommen von PowerShell mit Windows Forms (Skript fest im Programm, als
  `-EncodedCommand`, alle Texte als Literale, PowerShell aus `%SystemRoot%\System32`, nicht über `PATH`).
  `install --terminal` richtet stattdessen den Konsolen-Weg ein; `status` zeigt den Modus.
- Ist PowerShell eingeschränkt (Constrained Language Mode, AppLocker) oder fehlt Windows Forms, meldet
  `context --dialog` Exit-Code 6 und `pqkeepw.exe` öffnet ein Konsolenfenster mit dem gewohnten Ablauf
  (unten). Alle Unterprozesse laufen ohne eigenes Konsolenfenster (`CREATE_NO_WINDOW`).
  Unter Windows gibt es **keine Sandbox** (`docs/de/user/SANDBOX.md`).
- Getestet in der Windows-CI gegen die echte Registry (eigener Test-Zweig); eine Prüfung im echten
  Explorer durch den Maintainer steht noch aus.

## Fenster statt Terminal (Linux)

Ist **zenity** (GNOME/Cinnamon) oder **kdialog** (KDE) installiert, richtet `integrate install` die
Einträge im **Fenster-Modus** ein (`pqkeep context --dialog …`, kein Terminal); `status` zeigt den
Modus. `pqkeep integrate install --terminal` erzwingt den Terminal-Weg.

- Kleine Systemfenster: Modus wählen, Schlüsseldatei auswählen, Fingerabdruck bestätigen,
  Passphrase eingeben (neue Passphrase zweimal), Ergebnis bzw. Fehler; bei Fehlern (z. B. zu schwache
  oder ungleiche Passphrase) „Erneut versuchen?“. Abbrechen startet nichts. Wurden Einträge übersprungen
  (z. B. Symlinks), erscheint statt „Fertig“ ein **Warnfenster** mit der Liste.
- **Die Passphrase durchläuft `pqkeep context` nie:** Das Passwortfenster schreibt per Pipe direkt
  in stdin des Kindprozesses (`--passphrase-stdin`, volle Sandbox), nie als Argument oder
  Umgebungsvariable. Die doppelte Eingabe vergleicht der Kindprozess selbst (bei zenity), kdialog
  vergleicht in seinem eigenen Fenster.
- Grenze: zenity (GTK) bzw. kdialog (Qt) halten die Passphrase kurz in ihrem eigenen Speicher; dort
  kann PQKeep sie nicht nullen. Ohne grafische Sitzung oder ohne Werkzeug meldet `context --dialog`
  einen Fehler – dann `integrate install --terminal` verwenden.
- Bekannte Grenze: Dateinamen mit Steuerzeichen (z. B. Zeilenumbruch) oder `\ : < > " | ? *` lehnt
  die Verschlüsselung grundsätzlich ab (Archiv-Regeln, `FILE_FORMAT.md`); die Meldung erscheint im
  Fenster.
- Windows: siehe [Windows](#windows) (`pqkeepw.exe`, PowerShell); dort hält PowerShell/.NET die
  Passphrase kurz ungenullt im eigenen Speicher.

## Ablauf beim Rechtsklick

Es öffnet sich ein Terminal- bzw. Konsolenfenster (Fenster-Modus: siehe oben) mit `pqkeep context`:

- **Verschlüsseln:** Auswahl „Mit Passphrase“, „Für Empfänger“ oder „Mit Passphrase und
  Faktordatei“ (zweiter Faktor, siehe [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)). Beim Empfänger wird nach
  dessen öffentlicher Schlüsseldatei gefragt (Pfad eintippen oder ins Fenster ziehen) und der
  **Fingerabdruck zur Bestätigung** angezeigt; danach „Weiteren Empfänger hinzufügen?“ (Standard
  Nein) – bis zu 64 Empfänger, jeder mit eigenem Fingerabdruck. Mehrere Empfänger erzeugen Format v2.
  Eine eigene Passphrase zusätzlich zu Empfängern gibt es nur im Menü und auf der Kommandozeile
  (`--with-passphrase`). Danach optional **„Als Absender signieren?“** (#287): eigenen
  ML-DSA-87-Schlüssel wählen (ggf. dessen Faktordatei) und dessen Passphrase eingeben – Format v3,
  siehe [V3_SIGNED.md](../reference/V3_SIGNED.md).
- **Entschlüsseln:** Der Modus wird aus der Datei erkannt; bei Empfänger-Dateien wird nach der
  eigenen Schlüsseldatei gefragt, nach der Faktordatei nur, wenn die Datei oder die Schlüsseldatei
  sie verlangt. Weitergegeben wird nur ihr Pfad. Signierte Dateien werden immer geprüft; die
  Fertig-Meldung nennt den **geprüften Absender** (Fingerabdruck). Beim Verschlüsseln fragt das
  Kontextmenü nach der Schutzart **„Privatsphäre hoch?“** (#315/#316, Standard Nein): dann bekommt die
  `.pqkf` einen zufälligen Namen, die Größe wird verborgen, beim Signieren auch der Absender. Bei
  ML-KEM-1024-Empfängern folgt eine Rückfrage zu den **experimentellen anonymen Empfängern**
  (Vorauswahl: behalten; „Nein“ wählt sie ab). Dateien mit zufälligem Namen
  (#315) werden unter ihrem Originalnamen aus dem Archiv neben der Quelle entschlüsselt
  (`--original-name --rename`); die Fertig-Meldung nennt dann die Quelle.
- Das Ergebnis landet neben der Quelle. Ist der Name belegt, wird ein freier Name gewählt
  (`bericht (2).txt`, verschlüsselt `bericht (2).txt.pqkf` – die Endung bleibt beim
  Entschlüsseln erhalten); überschrieben wird nie.
- Die Passphrase wird verdeckt im Terminal eingegeben – in einem eigenen Prozess mit voller Sandbox,
  wie im Menü. Unter Linux gibt es dafür auch kleine Fenster (siehe oben).

## Mehrere Dateien

- **Linux:** Nemo (`Selection=notnone`), Nautilus, Dolphin und Thunar (`%F`) übergeben alle markierten Einträge
  – jeder Pfad ein eigenes Argument nach `--`.
- **Windows:** **„Senden an → PQKeep“** (Verknüpfung `%APPDATA%\Microsoft\Windows\SendTo\PQKeep.lnk`, über
  PowerShell angelegt, mit Prüfsumme im Manifest, `uninstall` entfernt sie nur unverändert). Aktion
  `auto`: sind alle Dateien `.pqkf`, wird entschlüsselt, sonst verschlüsselt.
- Beim Verschlüsseln fragt PQKeep: **jede Datei einzeln** oder **alles in einen Container**. Der
  Container-Name ist vorgeschlagen (`<Ordnername>.pqkf`, sonst `Auswahl (N Einträge).pqkf`) und **frei
  änderbar**; er wird neben der Auswahl gespeichert (freier Name, nie überschrieben).
- Passphrase bzw. Empfänger nur **einmal**; die Arbeit macht **ein** Kindprozess mit voller Sandbox
  (`encrypt --each --rename`, `encrypt --out`, `decrypt --rename`).
- **Fortschritt je Datei** („Datei 3 von 10“ mit Balken) beim einzelnen Verschlüsseln und beim
  Entschlüsseln mehrerer Dateien; der Kindprozess meldet dazu über ein verstecktes Flag nur
  Nummer/Anzahl und den Namen fertiger Ziele, nie Geheimnisse. Ein Container ist ein Vorgang
  (pulsierender Balken). kdialog (KDE) hat kein Fortschrittsfenster und damit auch kein Abbrechen.
- **Ergebnis:** Zusammenfassung (`Erledigt: 3 / 3`); bei bis zu 20 Dateien jede einzeln („OK: …“),
  fehlgeschlagene Dateien immer mit Grund.
- **Abbrechen** im Fortschrittsfenster (zenity, PowerShell; kdialog hat keins) beendet die Arbeit:
  fertige Dateien bleiben, angefangene werden entfernt. Entfernt wird nur, was dieser Vorgang angelegt
  hat: Der Kindprozess bekommt eine zufällige Kennung (`--temp-tag`), die in jedem Temporärnamen steht
  (`.<ziel>.tmp-<kennung>…`) – parallele Vorgänge mit gleichem Ziel bleiben unberührt.
- **Reste früherer Abbrüche (Absturz, Stromausfall):** Nach einem erfolgreichen Vorgang fragt ein
  Fenster (Vorauswahl „Nein“), ob gefundene Reste (`.<ziel>.tmp-…`, älter als zehn Minuten, eigene
  Dateien, bei Ordnern auch alle Einträge darin) entfernt werden sollen. Ohne Zustimmung bleibt alles.
- „Erneut versuchen“ nur, solange noch nichts geschrieben wurde (zu schwache oder ungleiche Passphrase).
- Höchstens 1000 Einträge pro Aufruf; mehr ergibt eine Meldung im Fenster (kein stiller Abbruch).
- **Windows „Senden an“:** Die Befehlszeile ist auf ca. 32.000 Zeichen begrenzt – je nach Pfadlänge
  sind das einige Hundert Dateien. Darüber startet der Explorer PQKeep nicht (keine Meldung von
  PQKeep möglich). Dann besser den übergeordneten Ordner wählen.

## Sicherheit

- Dateinamen aus dem Dateimanager werden nie über eine Shell zusammengesetzt, sondern nach `--` als je
  ein Argument übergeben. Getestet mit Namen
  voller Sonderzeichen (`'`, `"`, `;`, `$()`, Backticks, Zeilenumbruch, führendes `--`).
- Der Hilfsprozess `pqkeep context` verarbeitet keine Geheimnisse; Verschlüsseln und Entschlüsseln
  laufen als Kindprozess mit voller Sandbox (`docs/de/user/SANDBOX.md`).
- Grenzen: Nautilus und Dolphin sind über Tests der erzeugten Dateien abgedeckt, nicht im laufenden
  Dateimanager; Thunar zusätzlich über das Zusammenführen mit fremden Aktionen und einen Handtest; für Nemo ist zusätzlich eine Prüfung im echten Dateimanager durch den Maintainer vorgesehen. Wer das Programm
  ersetzen kann (Schreibrecht auf Datei oder Ordner), kann auch das Kontextmenü übernehmen – daher die
  Prüfung des Programmpfads.

---
