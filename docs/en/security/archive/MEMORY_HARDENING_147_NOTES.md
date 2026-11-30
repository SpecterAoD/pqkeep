# Memory hardening: #147 work notes

Work notes for the secret-lifetime audit (#147), moved here unchanged (German and English
paragraphs interleaved) from the memory-hardening reference so that page stays short. Reference:
[MEMORY_HARDENING.md](../../reference/MEMORY_HARDENING.md).

## Argon2-Descriptor / Argon2 descriptor (#147)

DE: Der bestehende gesperrte Blockpayload liegt nun in SecretWorkspace<Block>.
Auch sein innerer Vec-Descriptor ist vor Allokation stabil gesperrt, anschließend
die volle Blockkapazität vor privatem Schreiben. Sperrfehler bleiben Fehler;
keine kleineren Parameter oder reduzierte Parallelität. Konkreter Drop löscht
Blockwerte und volle frühere Allokation vor Unlock. Laufzeitprüfungen lesen nur
lebende Owner; keine Freigabe-/Crashlöschgarantie aus post-free-Speicherlesen.
EN: Existing locked Argon2 Block storage now uses the nested workspace owner.
Lock its descriptor before allocation and its full capacity before private writes.
Preserve fail-closed locking, KDF parameters and parallelism, wiping before unlock.
Provider Block copies, prehash/Blake2/Rayon worker stacks and other R6/R7/R8
boundaries remain OPEN. See [plan](ARGON_WORKSPACE_OWNER_PLAN.md).

## Parser protection metadata / Parser-Schutzmetadaten (#147)

DE: ScratchLock hält den tatsächlichen LockedRange in SecretState, bevor dessen
Seitenadressen direkt eingetragen werden. Keine private Record-Kopie als
Konstruktorargument; Metadatenfehler verweigern die Payload-Akquisition. Bestehende
Scratch-Wipe-/Unlock-/Free-Reihenfolge bleibt erhalten.
EN: Stable locked range metadata precedes in-place population; preserve actual
payload locking and wipe-before-unlock. No new unsafe, provider or policy change.
DE: Der nachfolgende Parserowner ergänzt den Record-Schritt um den Parserzustand.
EN: Parser ownership below extends this record-only step. Shared registry and
compiler transit remain OPEN. [Plan](PARSER_PROTECTION_OWNER_PLAN.md).

## Concrete parser owner / Konkreter Parserowner (#147 R8)

DE: Öffentlich leeren SliceRead-Parser zuerst in SecretState sperren, dann den
eingebetteten Scratch-Descriptor an Ort und Stelle reservieren und Payload mit
dem bestehenden ScratchLock sperren. Erst danach private Quelle direkt binden.
EN: Stable prelocked parser/source/index/depth metadata and scratch descriptor;
one-shot synchronous parsing, strict preparation failures and unchanged ordinary
serde APIs. The existing concrete destructor wipes full scratch before unlock,
then SecretState wipes the whole parser allocation before metadata unlock.
DE: Private Zeile/Spalte vor Speicherung verwerfen, nicht nachträglich löschen.
EN: Private error positions are discarded before retention, ordinary diagnostics
and classification preserved. Native success/error/unwind/denial and public
differential tests required. Other owners, R6/R7 and compiler/scalar/stack transit
remain OPEN. [Plan](PARSER_STATE_OWNER_PLAN.md).

## ML-KEM encapsulation output / Kapselungsausgabe (#147 R6)

DE: Entkapselung schreibt über DecapsulateInto direkt in vorab gesperrte SecretBytes;
Root erhält kein privates SharedKey-Array zurück. Kapselung sperrt Ergebnis32,
G-Ausgabe64, SHA3-512-Zustand und frische OS-Entropie32 vor Verarbeitung. Finalisieren
über mutable Leihsicht vermeidet konsumierende private Hashzustandsübertragung.
EN: Borrowed output and prelocked hash owners remove private caller return arrays.
Keep constant-time implicit rejection and all three parameter sets unchanged.
The current work branch additionally borrows complete operation workspaces as
described below; native acceptance of that new path remains pending.
See the [encapsulation plan](KEM_ENCAPSULATION_OWNER_PLAN.md).

## KEM private payload retention / Private KEM-Payloads (#147 R6 work)

DE: Root erzeugt nur öffentlichen Anfangszustand und sperrt äußeren Owner sowie
alle drei festen privaten Payloads (expandierter PKE-Schlüssel, d, z). Vor dem
Seed-Einstieg wird zusätzlich die vollständige feste KeyGenerationWorkspace
stabil gesperrt. Keine Box-Ersetzung/Reallokation während privater Initialisierung.
Die geliehenen Sampling-/NTT-/Produktflächen und noch privaten Zwischensummen,
PRF-/G-Ausgaben sowie SHA3-/SHAKE-/Readerzustände liegen vollständig darin.
EN: Root prelocks retained key payloads and the inline key-generation workspace
before private input. Borrowed NTT and multiplication outputs share original loops;
only completed public key values leave the workspace by value. Key and workspace
are wiped while locked, then guards released and allocations freed. Partial lock
failure refuses private entry; error and unwind inside initialization are tested.

## R6: borrowed lattice codec / geliehener Gitter-Codec

DE: ByteEncode/ByteDecode schreiben in geliehene Ziele; alte APIs verwenden dieselben
Schleifen. Keine privaten 16-Byte-Konvertierungsarrays oder zusätzliches CBD-
Dekodierpolynom. Tests prüfen alle verwendeten KEM-/DSA-Bitbreiten gegen unabhängige
Einzelbits, Randmarkierungen, 12-Bit-Reduktion und stabile gesperrte Ziele.
EN: Preserve packing/reduction and complete codec compatibility without private
conversion arrays. Existing upstream ownership APIs remain available for callers
outside the protected Root path; they are not a protected fallback.

## R6: hash permutation and XOF / Hash-Permutation und XOF

DE: Root aktiviert protected-workspace für die gepinnten SHA3-/SHAKE-Provider.
Fünf Keccak-Scratch-Lanes liegen inline im vorab gesperrten Hash/Reader; die
bestehende portable Permutationsschleife erhält sie geliehen. Sponge-Bytezugriffe
benötigen keine privaten Bytearrays oder unsicheren Pointer-Casts. SHAKE leiht das
Reader-Ziel statt einen privaten State1600/Reader zurückzugeben. Explizite Löschung
und Drop löschen auch den Scratch. KEM-Keygen verwendet diese vollständige Fläche.
EN: Protected mode preserves the existing portable permutation, padding, byte order
and rate boundaries. It deliberately avoids the ARM intrinsic backend's additional
private arrays and may lose ARM SHA3 acceleration. Ordinary builds without this
opt-in retain backend selection. Report measured performance separately from
correctness; no custom algorithm, assembly or weakened gate is introduced.

DE: Unabhängige Python/hashlib/OpenSSL-Vektoren prüfen SHA3-256/512 und SHAKE128/256
an Rate-Grenzen, geteilte Eingabe/Ausgabe, leere Leseaufrufe und Reader-Neustart.
Native Abnahme dieses Arbeitsstands bleibt erforderlich. Die nachfolgend
beschriebenen KEM-Operationsflächen sind implementiert; DSA-, AES/GCM- und
Argon2-Providerpfade bleiben offen.
EN: Full R6 remains OPEN. Known remaining provider buffers are not compiler limits.
Compiler/register/scalar copies, shared registry metadata and full R7 process/helper
boundaries remain separately classified. See [hash plan](HASH_WORKSPACE_PLAN.md)
and the [full R6 matrix](PROVIDER_IN_PLACE_PLAN.md).

## R6: private KEM operations / Private KEM-Operationen

DE: Root verwendet ausschließlich EncapsulateWithWorkspace/DecapsulateWithWorkspace.
Feste Inline-Flächen enthalten Sampling-/Fehler-/Nachrichtenvektoren, NTT-/Produkt-/
Inverse-NTT-/Kompressionswerte, PRF/G/J-Ausgaben, Hash/Reader/Scratch und das private
Vergleichs-Chiffrat. Dieses intern neu berechnete Chiffrat wird nicht als öffentliche
Kapselungsausgabe umklassifiziert. Empfangene Chiffrate und öffentliche Matrizen sind
getrennte öffentliche Operanden. Keine private Ciphertext-/Polynom-Rückgabe im Root-Pfad.
EN: Prelock every required workspace before private processing. Share original
forward/inverse NTT, dot product, sampling and packing loops; byte-encode vectors
directly into disjoint borrowed ciphertext parts, rejecting bad geometry before
writes. Preserve constant-time selection of the ordinary and rejection candidates.

DE: Root bereitet Kapselungs-PKE-Flächen vor frischer OS-Entropie vor. Entkapselung
prüft die öffentliche Chiffratlänge und sperrt Operationsflächen vor privater Keygen.
Fehler propagieren; kein Legacy-Fallback. Alle drei Parametersätze werden an
Erfolg/manipulierten Chiffraten gegen Legacy und unabhängige KATs geprüft; feste
Adressen/Sperren/Randmarkierungen, Wipe unter Sperre bei Fehler/Unwind und tatsächliche
öffentliche KEM-Verweigerung unter reduziertem Limit im isolierten Linux-Kind prüfen.
EN: Local implementation is not final native acceptance. R6 remains OPEN for
DSA/AES/Argon2 and remaining matrix proofs. Preserve public PQKeep APIs and formats.
See [operation plan](KEM_OPERATION_WORKSPACE_PLAN.md).
