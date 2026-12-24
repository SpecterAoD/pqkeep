#!/usr/bin/env python3
"""Verpackt ein Release-Binary reproduzierbar / packages a release binary reproducibly.

DE: Erzeugt `pqkeep-<version>-<ziel>.tar.gz` (nur Linux, ADR Linux-Server first) mit Binary, LICENSE,
    NOTICE, README.md und den Lizenztexten der eingebetteten Wortlisten (LICENSES-wordlists.md). Feste Reihenfolge, feste Zeitstempel (SOURCE_DATE_EPOCH), keine
    Benutzer-/Gruppennamen – gleiche Eingaben ergeben ein bitgleiches Archiv.
EN: Creates `pqkeep-<version>-<target>.tar.gz` (Linux only, ADR Linux server first) with binary, LICENSE,
    NOTICE, README.md and the licence texts of the embedded word lists (LICENSES-wordlists.md). Fixed order, fixed timestamps (SOURCE_DATE_EPOCH), no user/group
    names – equal inputs give a bit-identical archive.

Aufruf / usage:
    python3 scripts/release_package.py <binary> <version> <target> <out-dir> [--dry-run]
    --dry-run  DE: nur Archivname und Inhalt anzeigen / EN: only show archive name and content
"""

import gzip
import io
import os
import sys
import tarfile

# DE: (Name im Archiv, Pfad im Repo). Die Wortlisten sind ins Binary eingebettet; ihre Lizenzen
#     (MIT, BSD-3-Clause, CC BY 4.0) verlangen die Weitergabe der Lizenztexte.
# EN: (name in archive, path in repo). The word lists are embedded in the binary; their licences
#     (MIT, BSD-3-Clause, CC BY 4.0) require distributing the licence texts.
EXTRA_FILES = [
    ("LICENSE", "LICENSE"),
    ("NOTICE", "NOTICE"),
    ("README.md", "README.md"),
    ("LICENSES-wordlists.md", "crates/pqkeep-cli/data/wordlists/LICENSES.md"),
    # DE: Vorlagen für das memlock-Limit (#480), nur zum Einrichten von Hand.
    # EN: Templates for the memlock limit (#480), for manual setup only.
    ("memlock-limits.conf", "packaging/linux/memlock-limits.conf"),
    ("memlock-systemd.conf", "packaging/linux/memlock-systemd.conf"),
]


def epoch() -> int:
    """DE/EN: SOURCE_DATE_EPOCH oder 0 / SOURCE_DATE_EPOCH or 0."""
    return int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def archive_name(version: str, target: str) -> str:
    """DE/EN: Dateiname des Archivs; nur Linux-Ziele / archive file name; Linux targets only."""
    if not target.endswith("-unknown-linux-gnu"):
        raise ValueError(f"Nur Linux-Ziele / Linux targets only: {target}")
    return f"pqkeep-{version}-{target}.tar.gz"


def binaries(binary: str, target: str) -> list:
    """DE/EN: Programme des Pakets / package programs (nur `pqkeep`, ADR Linux server first)."""
    del target
    return [binary]


def members(binary: str, root: str, target: str = "") -> list:
    """DE/EN: (Name im Archiv, Pfad, Modus) in fester Reihenfolge / in fixed order."""
    items = [(os.path.basename(b), b, 0o755) for b in binaries(binary, target)]
    items += [(name, os.path.join(root, src), 0o644) for name, src in EXTRA_FILES]
    return sorted(items)


def write_tar_gz(path: str, prefix: str, items: list, mtime: int) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, src, mode in items:
            data = open(src, "rb").read()
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size, info.mtime, info.mode = len(data), mtime, mode
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    with open(path, "wb") as out:
        # DE: Kein Dateiname/Zeitstempel im gzip-Kopf. EN: No file name/timestamp in gzip header.
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=mtime, compresslevel=9) as gz:
            gz.write(raw.getvalue())


def main(argv: list) -> int:
    dry = "--dry-run" in argv
    args = [a for a in argv if a != "--dry-run"]
    if len(args) != 4:
        print(__doc__)
        return 2
    binary, version, target, out_dir = args
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        name = archive_name(version, target)
        items = members(binary, root, target)
    except (FileNotFoundError, ValueError) as err:
        print(err)
        return 2
    print(f"{name}: " + ", ".join(i[0] for i in items))
    if dry:
        return 0
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name)
    write_tar_gz(path, name.removesuffix(".tar.gz"), items, epoch())
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
