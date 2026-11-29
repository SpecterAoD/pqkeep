# Own child lifecycle / Lebensdauer eigener Kindprozesse

DE: R7/P5 im gemeinsamen PR355. Passworthelfer, Empfaenger und Fortschrittsfenster
bekommen unmittelbar nach erfolgreichem spawn einen OwnedChild. Der Guard bleibt
bei fallibler Vorbereitung, Pipe-Entnahme, zweitem Helferstart, Statusfehlern und
Unwind verantwortlich. Drop schliesst eigene Pipe-Enden, beendet ein noch nicht
eingesammeltes eigenes Kind und wartet es ab. Ein bereits eingesammeltes Kind
wird nicht erneut beendet. Der Root bleibt unsafe-frei; eine unten begruendete
Plattform-FFI-Abfrage, keine neuen Pakete, keine Host-/Rechte-/Registry-Aenderung
oder fremde Prozessaktion.
EN: Prepare the fallible random tag before starting either password helper.
Returning a plain std::process::Child no longer silently abandons a live helper
when receiver spawn fails. The same owner protects receiver errors and progress
window cleanup; a failed progress status query is cancellation, not success.

DE: Passworthelfer werden mit laufender Empfaengerpruefung abgewartet. Beendet
sich der Empfaenger vorher, bleibt kein unbenutzbares Passwortfenster stehen.
Pro Passwortfenster gelten15 Minuten; nach Ablauf ein sichtbarer Timeoutfehler,
beide eigenen Prozesse werden eingesammelt. Normaler Erfolg und Benutzerabbruch
bleiben unterscheidbar; zwei Passwortfenster verwenden weiterhin dieselbe Pipe.
EN: Poll helper and receiver status every20ms; query failures propagate and retain
cleanup ownership. Each password window has a15-minute input deadline. A timeout
is an error, never a fabricated successful operation. No password enters argv,
the parent process or diagnostic text as part of this change. Generic dialog
output uses the same child/reader ownership with a15-minute input deadline;
the Windows backend probe/shortcut script has a30-second deadline. Whitespace
in selected paths and the existing first-output-line rule remain unchanged.

DE: Native22a49b8-Abnahme fand eine echte Race Condition: Der Empfaenger kann
eine schwache Passphrase ablehnen, waehrend der erfolgreiche Helfer noch lebt.
Empfaengerende ist deshalb ein eigener Zustand, kein Benutzerabbruch. Der
Helfer wird eingesammelt, dann wird das tatsaechliche Empfaengerergebnis samt
Warnungen/Exitcode ausgewertet. Auch im Zwei-Passwort-Ablauf keine zweite
Eingabe nach Empfaengerende. Kein Sleep zum Verdecken der Race Condition.
EN: Retain the failed Ubuntu-latest log and original expectations. The actual
weak-password retry integration now deliberately keeps the helper alive after
writing its answer; rejection must still offer retry, wrong passwords must not.
The own-child unit test separately verifies PeerExited preserves real exit2.
Fresh corrected-head native acceptance is required;22a49b8 is not a full pass.

## Reader termination / Beenden der Leser

DE: Eigene Worker stoppen den einzigen Pipe-Leser auch bei Fehler oder Unwind
und joinen ihn vor Rueckgabe. Linux pollt ohne Modusaenderung; Windows fragt
ohne Nutzdatenpuffer nur die Verfuegbarkeit an seinem eigenen Lesehandle ab.
Nach Kindende darf jeder Reader hoechstens weitere fuenf Sekunden auf EOF
warten. Ein geerbtes offenes Schreibende fuehrt zu einem Fehler, nicht zu
endlosem Join oder erfolgreicher Teilausgabe. IO-/Threadfehler ersetzen keine
Ausgabe durch einen erfundenen leeren Erfolg. Abbruch stoppt beide Leser.
EN: Real anonymous pipes cover payload/EOF, a retained cloned writer, reader
cancellation, two readers during unwind, IO failure and worker panic. Actual
dialog output tests exceed pipe capacity with128KiB of public fixture bytes,
preserve spaces and exercise spawn failure and child timeout. Non-Linux/non-
Windows legacy backends have no new readiness guarantee and are not counted.

DE: Die einzige neue unsafe-Grenze ist PeekNamedPipe im Plattformcrate. Der
geliehene Handle bleibt live; kein Nutzdatenpuffer, keine privaten Records,
nur ein initialisierter ausgerichteter u32-Ausgabezaehler. Nullpointer sind
laut API fuer die unbenutzten Ausgaben erlaubt. Fehler bleiben Fehler;
ERROR_BROKEN_PIPE erlaubt dem folgenden Read nur, EOF zu beobachten.
EN: Microsoft warns that synchronous handles can block with concurrent IO.
This adapter is used only by the sole owner/reader of an own anonymous pipe;
no other read/peek runs on that handle. Native Windows tests are required;
this is not claimed as a general asynchronous IO guarantee.

## Actual observations / Tatsaechliche Beobachtungen

DE: Eigene echte Kindprozesse bestaetigen ihren Start ueber eine Pipe. Sie
beenden sich bei stdin-EOF ausdruecklich nicht: Cleanup muss sie terminieren.
Tests beobachten begrenzt stderr-EOF; Linux prueft danach waitpid == ECHILD
statt nur einen Guard-Typnamen oder PID-Abwesenheit zu behaupten. Erfolg und
Exit2, fehlende Pipe, real fehlgeschlagener Empfaengerstart, zwei Kinder beim
Unwind, fruehes Empfaengerende und echtes Timeout werden geprueft.
EN: Fixtures cap their own lifetime; parent readiness/EOF observations use30-second
deadlines. The ignored child entry point is executed by parent tests and is not
counted as a passing standalone test. Native Windows and final integrated-head
acceptance must be reported separately from Linux execution and cross-lint.

## Remaining joint obligations / Verbleibende gemeinsame Pflichten

DE/EN: This ownership change alone does not verify external GUI widget memory,
provide a protected native password helper, establish a startup handshake or
protect context output buffers. The bounded reader control is implemented,
but ordinary context/output String/Vec retention remains an M5 obligation and
is not relabeled protected transport. OS kill/wait syscall failure is not represented as a verified
termination capability. Full P2-P5/M3/M5/M7 and joint R7/R8 acceptance remain open;
no partial Main merge or completion claim.

Source / Quelle:
https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe
