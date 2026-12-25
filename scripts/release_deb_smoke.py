#!/usr/bin/env python3
"""Installation test, only ever in a short-lived GitHub Actions container.

Installs and removes a package that was already checked. Never run it on a
workstation. User files are created only in a dedicated temporary HOME.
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


def command(*args: str) -> None:
    """Abort on errors; fixed programs only, no shell evaluation."""
    subprocess.run(args, check=True)


def snapshot(home: Path) -> dict:
    """Compare file contents, owners and permissions; print no secrets."""
    result = {}
    for p in sorted(home.rglob("*")):
        s = p.lstat()
        if p.is_symlink():
            raise ValueError("Unexpected link in the test HOME")
        result[p.relative_to(home).as_posix()] = (
            stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid,
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
    return result


def user_command(home: Path, *args: str, stdin: str = "") -> str:
    """CLI as test user; keep stdout in memory only, never log passphrases."""
    return subprocess.run(["runuser", "-u", "nobody", "--", "env", f"HOME={home}",
                    f"XDG_CONFIG_HOME={home / '.config'}", *args],
                   input=stdin, text=True, stdout=subprocess.PIPE, check=True, cwd=home).stdout


def include_options(data: dict[str, bytes]) -> list[str]:
    """Include package files with their parents: slim images filter man page directories too."""
    paths = set(data) | {str(p) for name in data for p in Path(name).parents if str(p) != "."}
    return [option for name in sorted(paths)
            for option in ("-o", f"Dpkg::Options::=--path-include=/{name}")]


def check_installed(data: dict[str, bytes]) -> None:
    """dpkg checksums and content, owner and permissions of every installed package file."""
    verification = subprocess.check_output(["dpkg", "--verify", "pqkeep"], text=True)
    if verification.strip():
        raise ValueError("dpkg reports different installed files:\n" + verification)
    for name, content in data.items():
        path = Path("/") / name
        s = path.lstat()
        expected_mode = 0o755 if name == "usr/bin/pqkeep" else 0o644
        if (path.is_symlink() or (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) != (0, 0, expected_mode)
                or path.read_bytes() != content):
            raise ValueError(f"Installed content or permissions differ: {name}")
    # Postinst sets CAP_IPC_LOCK only (#325).
    caps = subprocess.check_output(["getcap", "/usr/bin/pqkeep"], text=True).split()[1:]
    # Older libcap prints "= cap_ipc_lock+p".
    if caps not in ([CAP], ["=", "cap_ipc_lock+p"]):
        raise ValueError(f"Unexpected capabilities on /usr/bin/pqkeep: {caps}")


LOW_LIMIT = "--memlock=8388608:8388608"


def bounding_has_ipc_lock() -> bool:
    """May this container grant CAP_IPC_LOCK at all? (Docker default: no)."""
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("CapBnd:"):
            return bool(int(line.split()[1], 16) & (1 << 14))
    return False


def low_limit(work: Path, source: Path, phrase: str) -> None:
    """Usual 8 MiB limit (#325): a safe abort with a remedy. Only with the explicit weaker option does the
    installed program create keys, where the container permits its CAP_IPC_LOCK."""
    scratch = work / "low-limit"
    scratch.mkdir(mode=0o700)
    nobody = pwd.getpwnam("nobody")
    os.chown(scratch, nobody.pw_uid, nobody.pw_gid)
    installed, weaker = "/usr/bin/pqkeep", ["--allow-without-secretmem"]
    cases = ((str(source), [], False), (installed, [], False),
             (str(source), weaker, False), (installed, weaker, bounding_has_ipc_lock()))
    for number, (binary, options, ok) in enumerate(cases):
        result = subprocess.run(
            ["prlimit", LOW_LIMIT, "runuser", "-u", "nobody", "--", binary, *options, "age", "keygen",
             "--name", "Low limit", "--passphrase-stdin", "--out", str(scratch / f"{number}.key.json")],
            input=phrase, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=scratch)
        hint = result.returncode == 1 and "LimitMEMLOCK" in result.stderr
        if (result.returncode == 0) != ok or (not ok and not hint):
            raise ValueError(f"8 MiB limit: {binary} {options} exit {result.returncode}: {result.stderr.strip()}")
    print(f"8 MiB limit passed (CAP_IPC_LOCK available in the container: {bounding_has_ipc_lock()})")


def guard(arch: str) -> None:
    """Continue only in the short-lived GitHub test container with the matching native architecture."""
    if os.environ.get("GITHUB_ACTIONS") != "true" or not Path("/.dockerenv").is_file() or os.geteuid() != 0:
        raise SystemExit("Run only in the dedicated GitHub test container")
    if subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip() != arch:
        raise SystemExit("Keine native passende Paketarchitektur")


def exercise(package: Path, arch: str, work: Path) -> None:
    """Create keys before the installation, afterwards require all user files to be unchanged."""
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
    phrase = user_command(home, str(source), "passphrase").strip() + "\n"
    user_command(home, str(source), "age", "keygen", "--name", "Debian install test",
                 "--out", str(home / "key.json"), "--passphrase-stdin", stdin=phrase)
    before = snapshot(home)
    # Minimal containers filter out documentation; check every PQKeep file as well.
    command("apt-get", "install", "--yes", "--no-install-recommends", *include_options(data), str(package))
    command("dpkg-query", "-W", "-f=${Package} ${Version} ${Architecture} ${Status}\n", "pqkeep")
    check_installed(data)
    smoke = Path(__file__).resolve().with_name("release_smoke.py")
    user_command(home, "python3", str(smoke), "/usr/bin/pqkeep")
    low_limit(work, source, phrase)
    if snapshot(home) != before:
        raise ValueError("Installation or use changed existing user files")
    command("apt-get", "remove", "--yes", "--purge", "pqkeep")
    if any((Path("/") / name).exists() for name in data):
        raise ValueError("Package files present after removal")
    if snapshot(home) != before:
        raise ValueError("Removal changed user files or keys")
    print("Installation, dependencies, permissions, real smoke test and removal passed; keys unchanged.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--arch", choices=TARGETS.values(), required=True)
    args = parser.parse_args()
    guard(args.arch)
    if subprocess.run(["dpkg-query", "-W", "pqkeep"], capture_output=True).returncode == 0:
        raise SystemExit("Test system already contains PQKeep")
    command("uname", "-a")
    command("getconf", "PAGESIZE")
    command("getconf", "GNU_LIBC_VERSION")
    with tempfile.TemporaryDirectory(prefix="pqkeep-debian-install-") as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        exercise(args.package.resolve(strict=True), args.arch, work)


if __name__ == "__main__":
    main()
