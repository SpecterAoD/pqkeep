#!/usr/bin/env python3
"""Checks that code of other crates only touches secrets inside `secretrun::run`. Usage: `python3 scripts/check_secret_calls.py`.

A function that uses another crate outside a `run` call must be listed: in INSIDE (only called from within `run`,
which is checked too) or in OUTSIDE (with the reason). The check reads the source text. It does not
follow values: a method call on a value that a listed function received or returned is not seen, nor a
listed function passed on by name. The residue tests cover the result."""
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATES = ("pqkeep-container", "pqkeep-age", "pqkeep-openpgp", "pqkeep-cli")
# Dependencies without cryptography or encoding. Every other one is checked, new ones included.
HARMLESS = {"clap", "clap_complete", "clap_mangen", "dialoguer", "getrandom", "libc", "nix", "rand", "rustix", "secretrun",
            "serde", "tempfile", "thiserror", "unicode-normalization", "zeroize"}
# Calls that run their closure in `secretrun::run`.
RUN = re.compile(r"(?<![\w.])(?:secretrun::run|guarded::run|guarded::protected|protected|locked|age_key::locked)\(")
# Functions that are only called inside `run` (crate, function).
INSIDE = {
    ("pqkeep-age", "encrypt_inner"),
    ("pqkeep-age", "decrypt_inner"),
    ("pqkeep-age", "identity"),
    ("pqkeep-openpgp", "encrypt_inner"),
    ("pqkeep-openpgp", "decrypt_inner"),
    ("pqkeep-openpgp", "derive_public"),
    ("pqkeep-openpgp", "params"),
    ("pqkeep-openpgp", "sign_into"),
    ("pqkeep-openpgp", "signed"),
    ("pqkeep-openpgp", "signed_key"),
}
PATCHED = "patched provider with its own locked and wiped buffers; moves into run together with the patch"
# Functions that may use other crates outside `run`, with the reason. Function `*`: the whole file.
OUTSIDE = {
    ("pqkeep-container/crypto/aead.rs", "cipher"): PATCHED,
    ("pqkeep-container/crypto/aead.rs", "decrypt_in_place"): PATCHED,
    ("pqkeep-container/crypto/aead.rs", "seal_locked"): PATCHED,
    ("pqkeep-container/crypto/kdf.rs", "argon2id"): PATCHED,
    ("pqkeep-container/crypto/kdf.rs", "protected_derive"): PATCHED,
    ("pqkeep-container/envelope/encoding.rs", "*"): "fields of the key file: public or encrypted",
    ("pqkeep-container/envelope/parse.rs", "*"): "fields of the key file: public or encrypted",
    ("pqkeep-container/envelope/keyfile.rs", "fingerprint"): "hash of the public key",
    ("pqkeep-age/age_io.rs", "age_encrypt_file"): "parses recipients (public keys)",
    ("pqkeep-age/age_io.rs", "age_decrypt_file"): "parses the file header before the key is used",
    ("pqkeep-age/age_io.rs", "age_error"): "error type",
    ("pqkeep-age/age_key.rs", "recipient"): "public key",
    ("pqkeep-openpgp/pgp_cert.rs", "*"): "certificates; signing is listed in INSIDE",
    ("pqkeep-openpgp/pgp_key.rs", "fingerprint"): "public key",
    ("pqkeep-openpgp/pgp_validity.rs", "*"): "certificates",
    ("pqkeep-openpgp/pgp_verify.rs", "*"): "certificates and signatures",
    ("pqkeep-cli/cli/inspect_json.rs", "*"): "output of public fields",
    ("pqkeep-cli/cli/json_out.rs", "*"): "output of public fields",
}
STRIP = re.compile(r'//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?\'(?:\\[^\n]*?|[^\\\'\n])\'', re.DOTALL)
CLOSURE = re.compile(r",?\s*(?:move\s+)?\|[^|]*\|")
FUNCTION = re.compile(r"(?P<pub>\bpub\s+)?(?:const\s+|async\s+)*\bfn\s+(?P<name>\w+)")


def closing(text, start):
    """Index after the bracket that closes the one at `start`."""
    depth = 0
    for index in range(start, len(text)):
        depth += (text[index] in "([{") - (text[index] in ")]}")
        if depth == 0:
            return index + 1
    raise ValueError("unbalanced brackets")


def without_runs(text):
    """`text` with the closures given to `run` calls blanked. Other arguments stay: they are evaluated before `run`."""
    while match := RUN.search(text):
        end = closing(text, match.end() - 1) - 1
        kept, start = [], match.end()
        for index in [*commas(text, start, end), end]:
            argument = text[start:index]
            kept.append(re.sub(r"[^,]", " ", argument) if CLOSURE.match(argument) else argument)
            start = index
        text = text[: match.start()] + " " * (match.end() - match.start()) + "".join(kept) + text[end:]
    return text


def commas(text, start, end):
    """Positions of the commas between the arguments in `text[start:end]`."""
    index = start
    while index < end:
        if text[index] in "([{":
            index = closing(text, index)
            continue
        if params := index == start and CLOSURE.match(text, index, end):
            index = params.end()
            continue
        if text[index] == ",":
            yield index
            if params := CLOSURE.match(text, index, end):
                index = params.end()
                continue
        index += 1


def functions(text):
    """Name, `pub` and text (signature and body) of every function."""
    for match in FUNCTION.finditer(text):
        body = re.compile(r"[;{]").search(re.sub(r"\[[^\[\]{}]*\]", lambda m: " " * len(m[0]), text), match.end())
        if body and body[0] == "{":
            yield match["name"], bool(match["pub"]), text[match.start(): closing(text, body.start())]


def imported(text, crates):
    """Names that `use` brings in from `crates`."""
    names = set()
    for path in re.findall(r"\buse\s+([^;]+);", text):
        if re.match(r"(?:::)?(\w+)", path)[1] in crates:
            names |= {m[1] for m in re.finditer(r"(\w+)\s*(?=[,}]|$)", path)} - {"self", "_"}
            names |= set(re.findall(r"(\w+)::\{\s*self", path)) | set(re.findall(r"\*", path))
    return names


def check_file(crate, name, source, crates):
    """Violations in one file and the list entries it uses."""
    text = STRIP.sub(lambda m: " " * len(m[0]), source)
    imports = imported(text, crates)
    words = sorted(imports - {"*"})
    uses = re.compile("|".join([rf"(?<!\w)(?<!\w::)(?:{'|'.join(sorted(crates)) or '$^'})::", *(rf"\b{w}\b" for w in words)]))
    inside = [f for c, f in INSIDE if c == crate]
    calls = re.compile(rf"(?<![\w.])(?<!fn )(?:{'|'.join(inside) or '$^'})\(")
    errors, used = [], set()
    for path in re.findall(r"\buse\s+([^;]+);", text):
        errors += [f"{crate}/{name}: {f} must not be renamed" for f in re.findall(r"(\w+)\s+as\b", path) if f in inside]
    if "*" in imports:
        errors += [f"{crate}/{name}: no glob imports next to other crates"]
    for function, public, body in functions(text):
        body = without_runs(body)
        if (crate, function) in INSIDE:
            used.add((crate, function))
            if public:
                errors.append(f"{crate}/{name}: {function} is only for calls inside run, it must not be pub")
            continue
        if calls.search(body):
            errors.append(f"{crate}/{name}: {function} calls {calls.search(body)[0][:-1]} outside run")
        if uses.search(body):
            entry = next((e for e in ((f"{crate}/{name}", function), (f"{crate}/{name}", "*")) if e in OUTSIDE), None)
            if entry:
                used.add(entry)
            else:
                errors.append(f"{crate}/{name}: {function} uses {uses.search(body)[0]} outside run")
    return errors, used


def check(root):
    """All violations in the repository at `root`."""
    errors, used = [], set()
    for crate in CRATES:
        base = root / "crates" / crate
        manifest = tomllib.loads((base / "Cargo.toml").read_text(encoding="utf-8"))
        tables = [manifest, *manifest.get("target", {}).values()]
        names = {name for table in tables for name in table.get("dependencies", {})} - HARMLESS
        crates = {name.replace("-", "_") for name in names if not name.startswith("pqkeep")}
        for path in sorted((base / "src").rglob("*.rs")):
            name = str(path.relative_to(base / "src"))
            if name.endswith("_tests.rs") or name.startswith("test_support"):
                continue
            found = check_file(crate, name, path.read_text(encoding="utf-8"), crates)
            errors += found[0]
            used |= found[1]
    return errors + [f"{'/'.join(e)}: listed but not needed" for e in sorted((set(INSIDE) | set(OUTSIDE)) - used)]


if __name__ == "__main__":
    found = check(ROOT)
    for error in found:
        print(f"ERROR: {error}")
    if found:
        sys.exit(1)
    print("OK: other crates run inside run or as listed")
