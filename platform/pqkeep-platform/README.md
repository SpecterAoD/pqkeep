# pqkeep-platform

DE: Schmale, synchrone Plattform-Adapter für [PQKeep](https://github.com/SpecterAoD/pqkeep). Hier –
und nur hier – liegt die nötige FFI zu Windows (Konsole, Fehlerberichte, Dateiidentität,
Umbenennen und Löschen per Handle, geschützte Ordner). Jeder `unsafe`-Block ist begründet
(`SAFETY`); das Hauptprogramm bleibt `forbid(unsafe_code)`. Keine eigenständige Bibliothek für
Dritte: Die API folgt den Bedürfnissen von PQKeep und kann sich ändern.

EN: Narrow synchronous platform adapters for [PQKeep](https://github.com/SpecterAoD/pqkeep). This is
the only place for the required Windows FFI (console, error reporting, file identity, rename and
delete via handle, protected directories). Every `unsafe` block is justified (`SAFETY`); the main
program stays `forbid(unsafe_code)`. Not a standalone library for third parties: the API follows
PQKeep's needs and may change.

License: Apache-2.0 (see `LICENSE`, `NOTICE`).
