#!/usr/bin/env python3
"""Start corpus for the fuzz targets (#153).

`fuzz/seeds/` holds a few valid files as text. Before a fuzz run this script writes them to
`fuzz/corpus/`, OpenPGP data without its armor, together with derived variants: truncated files,
unknown fields and versions, KDF parameters at and beyond the limits.

Usage: python3 scripts/fuzz_corpus.py                      write fuzz/corpus/
       python3 scripts/fuzz_corpus.py new PQKEEP SQ        create new seeds (throw-away keys)
"""
import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
import textwrap

ROOT = Path(__file__).resolve().parent.parent
SEEDS, CORPUS = ROOT / 'fuzz/seeds', ROOT / 'fuzz/corpus'
# Marker and padding packet (RFC 9580, 5.8 and 5.14): ignored around other packets.
MARKER, PADDING = b'\xca\x03PGP', b'\xd5\x04pad!'
ARMOR = {'cert': 'PUBLIC KEY BLOCK', 'message': 'MESSAGE', 'signature': 'SIGNATURE'}
U32 = 2**32 - 1
# Path in the JSON file, value; the limits are those of `crypto/kdf.rs`.
CHANGES = (
    [((), 'format_version', v) for v in (0, 2, U32, 2**64, -1, '1')]
    + [((), 'unknown', 1), (('metadata',), 'unknown', 'x'), (('kdf',), 'unknown', None), (('cipher',), 'unknown', [])]
    + [((), 'algorithm', 'unknown'), ((), 'magic', ''), (('kdf',), 'algorithm', 'scrypt'), (('kdf',), 'version', 16)]
    + [(('kdf',), 'memory_kib', v) for v in (0, 65535, 65536, 1048576, 1048577, U32)]
    + [(('kdf',), 'iterations', v) for v in (0, 2, 3, 10, 11, U32)]
    + [(('kdf',), 'parallelism', v) for v in (0, 1, 16, 17, U32)]
    + [(('kdf',), 'salt', ''), (('cipher',), 'nonce', ''), (('cipher',), 'ciphertext', '')]
)


def dearmored(text: str) -> bytes:
    """Data of an armored file without its checksum line."""
    body = text.split('\n\n', 1)[1].split('-----END', 1)[0]
    return base64.b64decode(''.join(line for line in body.split() if not line.startswith('=')), validate=True)


def armored(kind: str, data: bytes) -> str:
    body = '\n'.join(textwrap.wrap(base64.b64encode(data).decode(), 76))
    return f'-----BEGIN PGP {ARMOR[kind]}-----\n\n{body}\n-----END PGP {ARMOR[kind]}-----\n'


def truncated(data: bytes):
    for size in (0, 1, 2, len(data) // 4, len(data) // 2, len(data) - 1):
        yield f'cut-{size}', data[:size]


def container_variants(data: bytes):
    """Valid file, truncated files, one changed or unknown field each."""
    yield 'valid', data
    yield from truncated(data)
    valid = json.loads(data)
    for number, (path, name, value) in enumerate(CHANGES):
        changed = copy.deepcopy(valid)
        part = changed
        for step in path:
            part = part[step]
        part[name] = value
        yield f'field-{number}', json.dumps(changed).encode()


def last_packet(data: bytes) -> tuple:
    """Start and header length of the last packet (new format, fixed lengths)."""
    at = 0
    while True:
        first = data[at + 1]
        if first < 192:
            head, size = 2, first
        elif first < 224:
            head, size = 3, ((first - 192) << 8) + data[at + 2] + 192
        else:
            head, size = 6, int.from_bytes(data[at + 2:at + 6], 'big')
        if at + head + size >= len(data):
            return at, head
        at += head + size


def openpgp_variants(data: bytes):
    """Valid file, with armor, truncated, without and with a repeated last packet, partial length, ignored packets."""
    yield 'valid', data
    yield 'armor', armored('message', data).encode()
    yield from truncated(data)
    last, head = last_packet(data)
    yield 'without-last', data[:last]
    yield 'repeated-last', data + data[last:]
    yield 'partial', data[:last] + data[last:last + 1] + b'\xe9' + data[last + head:]
    yield 'ignored-around', MARKER + PADDING + data + PADDING + MARKER
    yield 'ignored-before-last', data[:last] + PADDING + MARKER + data[last:]
    yield 'ignored-cut', data + PADDING[:-1]


def write_corpus(corpus: Path = CORPUS) -> int:
    count = 0
    for target, pattern, read, variants in (
            ('keyfile_parse', '*.json', Path.read_bytes, container_variants),
            ('pgp_filter', '*.asc', lambda p: dearmored(p.read_text()), openpgp_variants)):
        seeds = sorted((SEEDS / target).glob(pattern))
        if not seeds:
            raise SystemExit(f'no seeds for {target}')
        (corpus / target).mkdir(parents=True, exist_ok=True)
        for seed in seeds:
            for name, data in variants(read(seed)):
                (corpus / target / f'{seed.stem}-{name}').write_bytes(data)
                count += 1
    return count


def new_seeds(pqkeep: str, sq: str):
    """Own output and output of Sequoia `sq`; no secret key and no passphrase is kept."""
    import pgp_interop_sq as interop
    with tempfile.TemporaryDirectory(prefix='pqkeep-fuzz-seeds-') as tmp:
        t = interop.Tools(str(Path(pqkeep).resolve()), interop.sq_binary(sq), Path(tmp))
        plain = t.work / 'plain'
        plain.write_bytes(b'fuzz seed\n')
        sq_key, sq_cert = t.sq_key()
        pq_key, pq_cert, passphrase = t.pq_key()
        age_key = t.work / 'age.key.json'
        interop.run([t.pqkeep, 'age', 'keygen', '--name', 'Fuzz seed', '--organization', 'Example Org', '--company',
                     'Example Ltd', '--department', 'IT', '--account-type', 'service', '--out', age_key,
                     '--passphrase-stdin'], passphrase + b'\n' + passphrase + b'\n')
        level5_key = t.work / 'level5.key.json'
        interop.run([t.pqkeep, 'pgp', 'keygen', '--level', '5', '--name', 'PQ <pq@example.org>', '--out', level5_key,
                     '--passphrase-stdin'], passphrase + b'\n' + passphrase + b'\n')
        out = {name: t.work / name for name in ('message-pqkeep', 'message-sq', 'signature-pqkeep', 'signature-sq')}
        interop.run([t.pqkeep, 'pgp', 'encrypt', plain, '-r', pq_cert, '-r', sq_cert, '-o', out['message-pqkeep']])
        interop.run([*t.sq, 'encrypt', '--without-signature', '--for-file', pq_cert,
                     '--output', out['message-sq'], plain])
        interop.run([t.pqkeep, 'pgp', 'sign', plain, '-k', pq_key, '-o', out['signature-pqkeep'],
                     '--passphrase-stdin'], passphrase + b'\n')
        interop.run([*t.sq, 'sign', '--signer-file', sq_key, '--signature-file', out['signature-sq'], plain])
        # A signature of another algorithm in front of the own one (#648).
        classic_key, _ = t.sq_key('classic', suite='cv25519', profile='rfc4880')
        classic, both = t.work / 'classic', t.work / 'both'
        interop.run([*t.sq, 'sign', '--signer-file', classic_key, '--signature-file', classic, plain])
        both.write_bytes(t.binary_signature(classic) + t.binary_signature(out['signature-pqkeep']))
        out |= {'signature-classic-pqkeep': both, 'cert-pqkeep': pq_cert, 'cert-sq': sq_cert,
                'cert-sq-revoked': t.revoked_primary(sq_key, sq_cert, 'retired')}
        for name, path in out.items():
            data = path.read_bytes()
            data = data if data[0] & 0x80 else dearmored(data.decode())
            (SEEDS / 'pgp_filter' / f'{name}.asc').write_text(armored(name.split('-')[0], data))
        for name, path in (('age', age_key), ('pgp', pq_key), ('pgp-level5', level5_key)):
            (SEEDS / 'keyfile_parse' / f'{name}.json').write_bytes(path.read_bytes())


def main(argv: list) -> int:
    if len(argv) == 3 and argv[0] == 'new':
        new_seeds(*argv[1:])
    elif argv:
        print(__doc__)
        return 2
    else:
        print(f'{write_corpus()} files in {CORPUS.relative_to(ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
