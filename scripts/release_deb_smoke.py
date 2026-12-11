#!/usr/bin/env python3
"""Installationstest ausschließlich in einem kurzlebigen GitHub-Actions-Container.

Installiert und entfernt ein bereits geprüftes Paket. Niemals auf dem Arbeitsrechner
aufrufen. Nutzerdateien werden nur in einem eigens angelegten temporären HOME erzeugt.
"""

import argparse
import hashlib
import os
from pathlib import Path
import pwd
import stat
import subprocess
import tempfile

from release_deb_check import CAP, TARGETS, check_package
import release_sandbox


def command(*args: str) -> None:
    """Fehler abbrechen lassen; nur feste Programme, keine Shell-Auswertung."""
    subprocess.run(args, check=True)


def snapshot(home: Path) -> dict:
    """Dateiinhalte, Eigentümer und Rechte vergleichen, keine Geheimnisse ausgeben."""
    result = {}
    for p in sorted(home.rglob("*")):
        s = p.lstat()
        if p.is_symlink():
            raise ValueError("Unerwarteter Link im Test-HOME")
        result[p.relative_to(home).as_posix()] = (
            stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid,
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
    return result


def sandbox_extra(home: Path, binary: str) -> list[str]:
    """DE: Sandbox-Modus als Testbenutzer bestimmen (#411). EN: Sandbox mode as the test user."""
    def call(extra: list[str]) -> tuple[int, str]:
        res = subprocess.run(["runuser", "-u", "nobody", "--", "env", f"HOME={home}", binary,
                              "--lang", "en", *extra, "passphrase"], text=True, cwd=home,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        return res.returncode, res.stderr
    return release_sandbox.extra_args(call)


def user_command(home: Path, *args: str, stdin: str = "") -> str:
    """CLI als Testbenutzer; stdout nur im Speicher halten, niemals Passphrasen protokollieren."""
    return subprocess.run(["runuser", "-u", "nobody", "--", "env", f"HOME={home}",
                    f"XDG_CONFIG_HOME={home / '.config'}", *args],
                   input=stdin, text=True, stdout=subprocess.PIPE, check=True, cwd=home).stdout


def include_options(data: dict[str, bytes]) -> list[str]:
    """Paketdateien samt Eltern einschließen: Slim-Images filtern auch Manpage-Verzeichnisse."""
    paths = set(data) | {str(p) for name in data for p in Path(name).parents if str(p) != "."}
    return [option for name in sorted(paths)
            for option in ("-o", f"Dpkg::Options::=--path-include=/{name}")]


def check_installed(data: dict[str, bytes]) -> None:
    """dpkg-Prüfsummen sowie Inhalt, Eigentümer und Rechte jeder installierten Paketdatei."""
    verification = subprocess.check_output(["dpkg", "--verify", "pqkeep"], text=True)
    if verification.strip():
        raise ValueError("dpkg meldet abweichende installierte Dateien:\n" + verification)
    for name, content in data.items():
        path = Path("/") / name
        s = path.lstat()
        expected_mode = 0o755 if name == "usr/bin/pqkeep" else 0o644
        if (path.is_symlink() or (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) != (0, 0, expected_mode)
                or path.read_bytes() != content):
            raise ValueError(f"Installierter Inhalt oder Rechte abweichend: {name}")
    # DE/EN: postinst setzt nur CAP_IPC_LOCK (#325) / postinst sets CAP_IPC_LOCK only (#325).
    caps = subprocess.check_output(["getcap", "/usr/bin/pqkeep"], text=True).split()[1:]
    # DE/EN: Ältere libcap schreiben „= cap_ipc_lock+p“ / older libcap prints "= cap_ipc_lock+p".
    if caps not in ([CAP], ["=", "cap_ipc_lock+p"]):
        raise ValueError(f"Unerwartete Capabilities auf /usr/bin/pqkeep: {caps}")


LOW_LIMIT = "--memlock=8388608:8388608"


def bounding_has_ipc_lock() -> bool:
    """Darf dieser Container CAP_IPC_LOCK überhaupt vergeben? (Docker-Standard: nein)."""
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("CapBnd:"):
            return bool(int(line.split()[1], 16) & (1 << 14))
    return False


def low_limit(work: Path, source: Path, phrase: str) -> None:
    """8-MiB-Limit wie auf dem Desktop (#325): ohne Capability sicherer Abbruch mit Abhilfe; das
    installierte Programm startet immer (kein EPERM) und verschlüsselt, wo CAP_IPC_LOCK erlaubt ist."""
    scratch = work / "low-limit"
    scratch.mkdir(mode=0o700)
    nobody = pwd.getpwnam("nobody")
    (scratch / "a.txt").write_bytes(b"low limit")
    for path in (scratch, scratch / "a.txt"):
        os.chown(path, nobody.pw_uid, nobody.pw_gid)
    extra = sandbox_extra(work, str(source))
    for binary, ok in ((str(source), False), ("/usr/bin/pqkeep", bounding_has_ipc_lock())):
        result = subprocess.run(
            ["prlimit", LOW_LIMIT, "runuser", "-u", "nobody", "--", binary, *extra, "encrypt",
             "--passphrase-stdin", "--out", str(scratch / f"{ok}.pqkf"), "--", str(scratch / "a.txt")],
            input=phrase, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=scratch)
        hint = result.returncode == 1 and "cap_ipc_lock+p" in result.stderr
        if (result.returncode == 0) != ok or (not ok and not hint):
            raise ValueError(f"8-MiB-Limit: {binary} Exit {result.returncode}: {result.stderr.strip()}")
    print(f"8-MiB-Limit bestanden (CAP_IPC_LOCK im Container verfügbar: {bounding_has_ipc_lock()})")


def guard(arch: str) -> None:
    """Nur im kurzlebigen GitHub-Testcontainer mit passender nativer Architektur fortfahren."""
    if os.environ.get("GITHUB_ACTIONS") != "true" or not Path("/.dockerenv").is_file() or os.geteuid() != 0:
        raise SystemExit("Nur im ausdrücklich vorgesehenen GitHub-Testcontainer ausführen")
    if subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip() != arch:
        raise SystemExit("Keine native passende Paketarchitektur")


def exercise(package: Path, arch: str, work: Path) -> None:
    """Schlüssel vor Installation anlegen, danach alle Nutzerdateien unverändert verlangen."""
    data = check_package(package, arch)
    source = work / "pqkeep-before-install"
    source.write_bytes(data["usr/bin/pqkeep"])
    source.chmod(0o755)
    home = work / "home"
    home.mkdir(mode=0o700)
    nobody = pwd.getpwnam("nobody")
    os.chown(home, nobody.pw_uid, nobody.pw_gid)
    note = home / "existing-notes.txt"
    note.write_bytes(os.urandom(128))
    note.chmod(0o600)
    os.chown(note, nobody.pw_uid, nobody.pw_gid)
    extra = sandbox_extra(home, str(source))
    phrase = user_command(home, str(source), *extra, "passphrase").strip() + "\n"
    user_command(home, str(source), *extra, "generate", "--name", "Debian install test",
                 "--out", str(home / "key.json"), "--passphrase-stdin", stdin=phrase)
    user_command(home, str(source), *extra, "export", str(home / "key.json"),
                 "--out", str(home / "key.pub.json"))
    before = snapshot(home)
    # Minimale Container filtern Dokumentation aus; jede PQKeep-Datei mitprüfen.
    command("apt-get", "install", "--yes", "--no-install-recommends", *include_options(data), str(package))
    command("dpkg-query", "-W", "-f=${Package} ${Version} ${Architecture} ${Status}\n", "pqkeep")
    check_installed(data)
    smoke = Path(__file__).resolve().with_name("release_smoke.py")
    user_command(home, "python3", str(smoke), "/usr/bin/pqkeep")
    low_limit(work, source, phrase)
    if snapshot(home) != before:
        raise ValueError("Installation oder Nutzung hat bestehende Nutzerdateien verändert")
    command("apt-get", "remove", "--yes", "--purge", "pqkeep")
    if any((Path("/") / name).exists() for name in data):
        raise ValueError("Paketdateien nach Entfernung vorhanden")
    if snapshot(home) != before:
        raise ValueError("Entfernung hat Nutzerdateien oder Schlüssel verändert")
    print("Installation, Abhängigkeiten, Rechte, echter Smoke und Entfernung bestanden; Schlüssel unverändert.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--arch", choices=TARGETS.values(), required=True)
    args = parser.parse_args()
    guard(args.arch)
    if subprocess.run(["dpkg-query", "-W", "pqkeep"], capture_output=True).returncode == 0:
        raise SystemExit("Testsystem enthält bereits PQKeep")
    command("uname", "-a")
    command("getconf", "PAGESIZE")
    command("getconf", "GNU_LIBC_VERSION")
    with tempfile.TemporaryDirectory(prefix="pqkeep-debian-install-") as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        exercise(args.package.resolve(strict=True), args.arch, work)


if __name__ == "__main__":
    main()
