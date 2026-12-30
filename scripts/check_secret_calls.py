#!/usr/bin/env python3
"""Checks that code of other crates only touches secrets inside `secretrun::run`. Usage: `python3 scripts/check_secret_calls.py`.

A function that uses another crate outside a `run` call must be listed: in INSIDE (only called from within `run`,
which is checked too) or in OUTSIDE (with the reason). The check reads the source text as rustfmt
formats it and is meant to catch mistakes, not code that hides from it. It does not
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
RUN = re.compile(r"(?<![\w.:])(?:secretrun::run|guarded::run|guarded::protected|protected|seal_in_run|locked|crate::age_key::locked)\(")
# Where the names in RUN come from: the only file that may define them, and the end of the path in imports.
WRAPPERS = {
    "secretrun": (None, ["secretrun"]),
    "guarded": ("pqkeep-container/crypto/mod.rs", ["crypto", "guarded"]),
    "protected": ("pqkeep-container/crypto/guarded.rs", ["guarded", "protected"]),
    "seal_in_run": ("pqkeep-container/crypto/aead.rs", ["aead", "seal_in_run"]),
    "locked": ("pqkeep-age/age_key.rs", ["age_key", "locked"]),
}
# Functions that are only called inside `run` (crate, function).
INSIDE = {
    ("pqkeep-age", "encrypt_inner"),
    ("pqkeep-age", "decrypt_inner"),
    ("pqkeep-age", "identity"),
    ("pqkeep-openpgp", "encrypt_inner"),
    ("pqkeep-openpgp", "signature_subpackets"),
    ("pqkeep-openpgp", "decrypt_inner"),
    ("pqkeep-openpgp", "copy_literal"),
    ("pqkeep-openpgp", "decryptor"),
    ("pqkeep-openpgp", "message_key"),
    ("pqkeep-openpgp", "session_key"),
    ("pqkeep-openpgp", "derive_public"),
    ("pqkeep-openpgp", "params"),
    ("pqkeep-openpgp", "algorithms"),
    ("pqkeep-openpgp", "sign_into"),
    ("pqkeep-openpgp", "signed"),
    ("pqkeep-openpgp", "signed_key"),
    ("pqkeep-openpgp", "revocation_certificate"),
    ("pqkeep-openpgp", "signature_config"),
    ("pqkeep-openpgp", "primary_properties"),
    ("pqkeep-openpgp", "expiry"),
}
# Functions that may use other crates outside `run`, with the reason. Function `*`: the whole file.
OUTSIDE = {
    ("pqkeep-container/envelope/encoding.rs", "*"): "fields of the key file: public or encrypted",
    ("pqkeep-container/envelope/parse.rs", "*"): "fields of the key file: public or encrypted",
    ("pqkeep-container/envelope/keyfile.rs", "fingerprint"): "hash of the public key",
    ("pqkeep-age/age_io.rs", "age_encrypt_file"): "parses recipients (public keys)",
    ("pqkeep-age/age_io.rs", "age_decrypt_file"): "parses the file header before the key is used",
    ("pqkeep-age/age_io.rs", "age_error"): "error type",
    ("pqkeep-age/age_key.rs", "recipient"): "public key",
    ("pqkeep-openpgp/pgp_candidate.rs", "*"): "signatures and certificates; the content of a message only through "
                                               "`Signatures` in pgp_inner.rs (below)",
    ("pqkeep-openpgp/pgp_cert.rs", "*"): "certificates; signing is listed in INSIDE",
    ("pqkeep-openpgp/pgp_inner.rs", "*"): "methods of `Signatures`, which only `decrypt_inner` (INSIDE) creates",
    ("pqkeep-openpgp/pgp_key.rs", "fingerprint"): "public key",
    ("pqkeep-openpgp/pgp_io.rs", "validity"): "system time",
    ("pqkeep-openpgp/pgp_revoke.rs", "now_after"): "system time",
    ("pqkeep-openpgp/pgp_seipd.rs", "next_chunk"): "method of `Decryptor`, which only `decryptor` (INSIDE) creates",
    ("pqkeep-openpgp/pgp_seipd.rs", "open"): "method of `Decryptor`, which only `decryptor` (INSIDE) creates",
    ("pqkeep-openpgp/pgp_signer.rs", "*"): "methods of `HedgedSigner`, which only `signed`, `sign_into` and "
                                            "`encrypt_inner` (INSIDE) create",
    ("pqkeep-openpgp/pgp_validity.rs", "*"): "certificates",
    ("pqkeep-openpgp/pgp_verify.rs", "*"): "certificates and signatures",
    ("pqkeep-cli/cli/inspect_json.rs", "*"): "output of public fields",
    ("pqkeep-cli/cli/json_out.rs", "*"): "output of public fields",
}
STRIP = re.compile(r'//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?\'(?:\\[^\n]*?|[^\\\'\n])\'', re.DOTALL)
METHOD = re.compile(r"\(\s*(?:&\s*(?:'\w+\s+)?)?(?:mut\s+)?self\b(?!\s*::)")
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
        if text[index] == "<":
            index = generics_end(text, index, end)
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


def generics_end(text, start, end):
    """Index after the generic arguments that start at `start`, or after the `<` if it is a comparison or shift."""
    if text[start + 1] in " =<":
        return start + 1
    index, depth = start, 0
    while index < end:
        if text[index] in "([{":
            index = closing(text, index)
            continue
        depth += (text[index] == "<") - (text[index] == ">" and text[index - 1] not in "-=")
        index += 1
        if depth == 0:
            return index
    return start + 1


def functions(text):
    """Name, `pub` and text (signature and body) of every function."""
    for match in FUNCTION.finditer(text):
        end = body_end(text, match.end())
        if end:
            yield match["name"], bool(match["pub"]), text[match.start(): end]


def body_end(text, index):
    """End of the function whose name ends at `index`, None for a declaration without a body."""
    while index < len(text) and text[index] != ";":
        if text[index] not in "([{":
            index += 1
            continue
        end = closing(text, index)
        # A constant in a type, `A<{ N }, u8>`, is followed by `,` or `>`, the body never is.
        if text[index] == "{" and not text[end:].lstrip().startswith((",", ">")):
            return end
        index = end
    return None


def other_code(text):
    """Macro definitions and initial values outside functions."""
    for _, _, body in functions(text):
        text = text.replace(body, " ")
    for match in re.finditer(r"\bmacro_rules!\s*(\w+)\s*(?=[({\[])", text):
        yield match[1], text[match.end(): closing(text, match.end())]
    for match in re.finditer(r"\b(?:const|static)\s+(?:mut\s+)?(\w+)\s*:(?!:)", text):
        start = skip_to("=;", text, match.end())
        yield match[1], text[start: skip_to(";", text, start)]


def skip_to(stops, text, index):
    """Position of the next character in `stops` outside brackets, at most the end of the enclosing block."""
    while index < len(text) and text[index] not in stops + ")]}":
        index = closing(text, index) if text[index] in "([{" else index + 1
    return index


def false_wrappers(place, text):
    """Definitions and imports that give a name in RUN another meaning."""
    names = "|".join(WRAPPERS)
    for found in re.findall(rf"\b(?:fn|mod|let|let\s+mut)\s+({names})\b|\b({names})\s*:(?!:)", text):
        name = found[0] or found[1]
        called = any(call[0].startswith((f"{name}(", f"{name}::")) for call in RUN.finditer(text))
        if called and place != WRAPPERS[name][0]:
            yield f"{place}: {name} is defined here, but the check takes it for the protected call"
    for tree in re.findall(r"\buse\s+([^;]+);", text):
        for parts, name in leaves(tree):
            if name in WRAPPERS and parts[-len(WRAPPERS[name][1]):] != WRAPPERS[name][1]:
                yield f"{place}: {name} is imported from elsewhere, but the check takes it for the protected call"


def leaves(tree):
    """Path and local name of every import in the `use` tree `tree`."""
    head, group, _ = tree.partition("{")
    if group:
        start, end = len(head) + 1, closing(tree, len(head)) - 1
        for index in [*commas(tree, start, end), end]:
            if tree[start:index].strip():
                yield from leaves(head + tree[start:index])
            start = index + 1
        return
    path, _, alias = re.sub(r"\s+", " ", tree).partition(" as ")
    parts = [part.strip() for part in path.split("::") if part.strip()]
    if parts[-1] == "self":
        parts.pop()
    yield parts, alias.strip() or parts[-1]


def leads_to(parts, crates, names):
    """Whether the import path `parts` starts in one of `crates` or, also relative to a module, at one of the local `names`."""
    local = next((part for part in parts if part not in ("self", "super", "crate")), "")
    return parts[0] in crates or local in names


def imported(text, crates):
    """Local names for items of `crates`: imports, imports through imported names, and type aliases."""
    uses = [leaf for tree in re.findall(r"\buse\s+([^;]+);", text) for leaf in leaves(tree)]
    aliases = re.findall(r"\btype\s+(\w+)[^=;]*=([^;]+);", text)
    names, before = set(), None
    while names != before:
        before = set(names)
        for parts, name in uses:
            if leads_to(parts, crates, names):
                names.add(name)
        names |= {name for name, target in aliases if provider(crates, names).search(target)}
    return names - {"_"}


def provider(crates, names):
    """Matches a path into one of `crates` or one of the local `names`."""
    roots = "|".join(sorted(crates)) or "$^"
    return re.compile("|".join([rf"(?<!\w)(?<!\w::)(?:{roots})\s*::", *(rf"\b{name}\b" for name in sorted(names - {"*"}))]))


def check_file(crate, name, source, crates):
    """Violations in one file and the list entries it uses."""
    text = STRIP.sub(lambda m: " " * len(m[0]), source)
    imports = imported(text, crates)
    uses = provider(crates, imports)
    inside = [f for c, f in INSIDE if c == crate]
    calls = re.compile(rf"(?<![\w.])(?<!fn )(?:{'|'.join(inside) or '$^'})\s*(?:::\s*<[^()]*>\s*)?\(")
    errors, used = list(false_wrappers(f"{crate}/{name}", text)), set()
    for public, tree in re.findall(r"(\bpub\b(?:\s*\([^)]*\))?\s+)?\buse\s+([^;]+);", text):
        for parts, local in leaves(tree):
            if parts[-1] in inside and local != parts[-1]:
                errors.append(f"{crate}/{name}: {parts[-1]} must not be renamed")
            if public and leads_to(parts, crates, imports):
                errors.append(f"{crate}/{name}: {local} of another crate must not be re-exported")
    for local, target in re.findall(r"\bpub\b(?:\s*\([^)]*\))?\s+type\s+(\w+)[^=;]*=([^;]+);", text):
        if uses.search(target):
            errors.append(f"{crate}/{name}: {local} of another crate must not be re-exported")
    if re.search(r"\bextern\s+crate\b", text):
        errors.append(f"{crate}/{name}: no extern crate")
    if "*" in imports:
        errors += [f"{crate}/{name}: no glob imports next to other crates"]
    for function, public, body in [*functions(text), *((item, False, code) for item, code in other_code(text))]:
        method = METHOD.search(body.partition("{")[0])
        body = without_runs(body)
        if (crate, function) in INSIDE:
            used.add((crate, function))
            if public:
                errors.append(f"{crate}/{name}: {function} is only for calls inside run, it must not be pub")
            if method:
                errors.append(f"{crate}/{name}: {function} is only for calls inside run, a method must not have its name")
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
