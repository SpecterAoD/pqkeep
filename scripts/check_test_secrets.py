#!/usr/bin/env python3
"""Finds hard-coded passphrases and keys in the Rust tests (docs/SPEC.md, section 8a rule 10). Usage: `python3 scripts/check_test_secrets.py`.

Tests generate passphrases and keys at runtime. Where a fixed value is needed, a comment on the same line or directly
above the line with the value says why: `// test-secret: KIND: reason`, with a KIND from `KINDS`. A marker without
a reason or without a value is an error.

Reported is a text, byte string or byte array that is written directly
- into a constant, variable or field whose name or type says passphrase, secret, seed or key,
- into a call that takes a passphrase or key (`SINKS`),
- as standard input into a call of the test helpers `STDIN`.

The check reads source text and is meant to catch mistakes. It does not see: values that arrive through a variable or
constant with another name, a table, a helper function or a calculation; other names; the content of `SecretBytes` in
`secretrun`, where it is a plain buffer; files other than Rust, such as JSON vectors and fuzz seeds."""
import re
import sys
from pathlib import Path

from check_secret_calls import STRIP, closing, commas

ROOT = Path(__file__).resolve().parents[1]
KINDS = {
    "kat": "published test vector",
    "fuzz-seed": "start value of a fuzz target",
    "check-input": "weak, wrong or rated input of a test that checks how the input is judged",
    "pattern": "bytes that protect nothing, for example a search pattern or code that never runs",
}
WITHOUT_TESTS = {"pqkeep"}  # only re-exports other crates
SECRET_WORDS = {"pass", "passphrase", "password", "passwd", "pw", "pwd", "secret", "seed"}
KEY_WORDS = {"key", "privkey"}
SINKS = r"(?:\b(?:passphrase|password|secret|unlock|from_seed|public_from_seed|new_from_slice)|\b\w*Passphrase::(?:new|from)|\b\w*(?:Key|Seed)(?:::<[^()]*>)?::(?:new|from|from_bytes|from_slice|try_from))\("
BUFFER = r"|\bSecretBytes::from_slice\("
STDIN = re.compile(r"\b(?:pqkeep|run)\(")
MARKER = re.compile(r"//\s*test-secret\b(.*)")
REASON = re.compile(rf":\s*(?:{'|'.join(KINDS)}):\s*\S.{{9,}}")

# The patterns below work on source text whose comments are blank and whose texts are filled with `~`.
NUMBER = r"(?:0x[0-9a-fA-F_]+|\d[\d_]*|b'~+')(?:_?u8)?"
TEXT = r'b?r?#*"[~\n]+"'
ARRAY = rf"\[\s*{NUMBER}\s*(?:;[^\]]+|(?:,\s*{NUMBER}\s*)*,?\s*)\]"
VALUE = (rf"\s*(?:[&*(]\s*|vec!\s*|(?:String::from|Zeroizing::new|Box::new|Some|(?:\w+::)*black_box|\w*Passphrase::new|(?:\w+::)*SecretBytes::from_slice)\(\s*)*"
         rf"(?P<value>{TEXT}|{ARRAY})")
BINDING = re.compile(rf"\b(?:let|const|static)\s+(?P<mut>mut\s+)?(?P<name>\w+)\s*(?::(?P<type>[^=;]*(?:;[^=;]*\])?[^=;]*))?=(?!=){VALUE}")
FIELD = re.compile(rf"[{{,]\s*(?P<name>[a-z]\w*)\s*:(?!:){VALUE}")


def words(name):
    """`RawSessionKey` or `PASS_152` as a set of lower-case words."""
    return {word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name or "")}


def named_secret(match, source):
    """Whether the name or type in `match` makes its value a passphrase or key."""
    groups = match.groupdict()
    value = source[match.start("value"): match.end("value")]
    if groups.get("mut") and re.match(r"\[\s*0(_?u8)?\s*;", value):
        return False  # a buffer that is filled later
    found = words(groups["name"]) | words(groups.get("type"))
    # A text named `key` is usually the name of a field or file, unless it is as long as a key.
    is_name = '"' in value and not value.startswith("b") and not re.search(r'"[\w+/=-]{32,}"', value)
    return bool(found & SECRET_WORDS) or (bool(found & KEY_WORDS) and not is_name)


def findings(source, code, in_secretrun):
    """Positions of the hard-coded values."""
    for match in [*BINDING.finditer(code), *FIELD.finditer(code)]:
        if named_secret(match, source):
            yield match.start("value")
    for match in re.finditer(rf"(?:{SINKS if in_secretrun else SINKS + BUFFER}){VALUE}", code):
        yield match.start("value")
    for match in STDIN.finditer(code):
        end = closing(code, match.end() - 1) - 1
        for comma in commas(code, match.end(), end):
            if text := re.compile(rf",\s*(?P<value>{TEXT})\s*(?=[,)])").match(code, comma):
                yield text.start("value")


def blank(match):
    """A comment as spaces, a text as `~` between its quotes; length and line breaks stay."""
    text = match[0]
    if text.startswith("/"):
        return re.sub(r"[^\n]", " ", text)
    quote = '"' if '"' in text.partition("'")[0] else "'"
    start, end = text.index(quote) + 1, text.rindex(quote)
    return text[:start] + re.sub(r"[^\n]", "~", text[start:end]) + text[end:]


def check_file(name, source, in_secretrun=False):
    """Violations in one file."""
    code = STRIP.sub(blank, source)
    lines = code.split("\n")
    errors, allowed = [], {}
    for match in STRIP.finditer(source):
        if not (marker := MARKER.match(match[0])):
            continue
        line = source.count("\n", 0, match.start())
        if not REASON.fullmatch(marker[1].rstrip()):
            errors.append(f"{name}:{line + 1}: marker needs a kind ({', '.join(KINDS)}) and a reason")
        # The line of the marker or, if it has no code, the next one with code.
        target = next((n for n in range(line, len(lines)) if lines[n].strip()), line)
        allowed[target] = line
    used = set()
    for line in sorted({source.count("\n", 0, position) for position in findings(source, code, in_secretrun)}):
        used.add(line)
        if line not in allowed:
            errors.append(f"{name}:{line + 1}: hard-coded passphrase or key; generate it at runtime or mark it")
    return errors + [f"{name}:{allowed[line] + 1}: marker without a hard-coded value" for line in sorted(set(allowed) - used)]


def test_files(folder):
    """The Rust files with test code below `folder`."""
    for path in sorted(folder.rglob("*.rs")):
        parts = path.relative_to(folder).with_suffix("").parts
        if "target" not in parts and (path.stem.endswith("_tests") or {"tests", "test_support", "fuzz_targets"} & set(parts)):
            yield path


def check(root):
    """All violations in the repository at `root`."""
    errors = []
    crates = sorted(path.parent for path in (root / "crates").glob("*/Cargo.toml"))
    if not crates:
        errors.append("crates: no crate found")
    for folder in [*crates, root / "examples", root / "fuzz"]:
        files = list(test_files(folder))
        if files and folder.name in WITHOUT_TESTS:
            errors.append(f"{folder.relative_to(root)}: has test files; remove it from WITHOUT_TESTS")
        if not files and folder.name not in WITHOUT_TESTS:
            errors.append(f"{folder.relative_to(root)}: no test files found")
        for path in files:
            errors += check_file(path.relative_to(root), path.read_text(encoding="utf-8"), folder.name == "secretrun")
    return errors


if __name__ == "__main__":
    found = check(ROOT)
    for error in found:
        print(f"ERROR: {error}")
    if found:
        sys.exit(1)
    print("OK: no hard-coded passphrases or keys in tests")
