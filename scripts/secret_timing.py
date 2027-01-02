#!/usr/bin/env python3
"""Do branches or memory addresses depend on secrets? Runs the cases of `timing/` under Valgrind (docs/SECRET_TIMING.md).

Usage: python3 scripts/secret_timing.py PROBE [CASE ...]

PROBE is the release build of `timing/`. Exit code 0: the controls behaved and nothing unexpected was reported;
1: something was reported; 2: inconclusive (a control failed, or a case did not finish or lost track of the secret)."""
import re
import subprocess
import sys
from collections import Counter

REPORT = re.compile(r'(Conditional jump|Use of uninitialised).*\n((?:==\d+==    (?:at|by) .*\n)+)')
FRAME = re.compile(r'(?:at|by) 0x([0-9A-F]+): (.*)')
CONDITIONAL = re.compile(r'j(?!mp)|b\.|cbn?z|tbn?z')
INSTRUCTION = re.compile(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$')
PANIC = 'branch to a panic'
ANY_PGP = r'run-pgp-.*'
# Reports that are expected: case, call stack (innermost function first, one per line), reason. Both are patterns.
EXPECTED = [
    (r'aes-(gcm|ocb)-open.*|run-container-open.*|run-pgp-decrypt.*',
     r'\A(branch<[^\n]*\n)?[^\n]*(decrypt_in_place|decrypt_inout_detached|aead::open)', 'accepts or refuses after the tag check'),
    (r'aes-kw-unwrap|run-pgp-decrypt.*', r'\Aunwrap_key', 'accepts or refuses after the integrity check'),
    (r'ml-kem-.*|' + ANY_PGP, r'\A([^\n]*\n){0,3}[^\n]*(rej_uniform|sample_ntt)', 'rejection sampling of the public matrix'),
    (r'ml-dsa-.*|' + ANY_PGP, r'\A[^\n]*\n?[^\n]*rej_ntt_poly', 'rejection sampling of the public matrix'),
    (r'ml-dsa-.*|' + ANY_PGP, r'\A([^\n]*\n){0,3}[^\n]*rej_bounded_poly',
     'rejection sampling of the secret vectors from the seed (FIPS 204, algorithm 31)'),
    (r'ml-dsa-.*-sign|' + ANY_PGP, r'\A([^\n]*\n)?[^\n]*sample_in_ball|\AUnknownInlinedFun \(src/sampling\.rs:(6[6-9]|7[0-2])\)',
     'challenge of the signature (FIPS 204, algorithm 29)'),
    (r'ml-dsa-.*-sign|' + ANY_PGP, r'\A[^\n]*try_raw_sign_mu', 'rejection loop of the signature (FIPS 204, algorithm 7)'),
    (r'ml-dsa-.*-sign|' + ANY_PGP, r'(?s)\A(?!.*try_raw_sign_mu)[^\n]*(src/encode\.rs:61|bit_pack<[^\n]*src/hint\.rs)', 'encoding of the finished signature'),
    (r'run-pgp-sign.*', r'src/write/encoder\.rs', 'base64 of the finished signature'),
    (r'run-pgp-decrypt.*', r'\Asession_key \(pgp_seipd\.rs:69\)', 'fingerprint of the public key'),
    (r'run-pgp-decrypt.*', r'\Ax25519_kem_decaps', 'refuses an all-zero X25519 result (RFC 7748, section 6.1)'),
    (r'run-pgp-decrypt.*', r'(?s)\A(?!.*decrypt_in_place).*pgp_literal\.rs', 'packet format and lengths of the decrypted message'),
    (r'argon2id|run-kdf', r'fill_blocks', 'data-dependent half of Argon2id (RFC 9106)'),
    (r'passphrase-nfkc', r'checks::passphrase', 'passphrase rules, on the own computer only'),
]


def sites(log):
    """Reported instructions: (address, kind, call stack), each stack once."""
    found = {}
    for kind, stack in REPORT.findall(log):
        frames = FRAME.findall(stack)
        names = tuple(name for _, name in frames)
        found[int(frames[0][0], 16), kind.split()[0], names] = None
    return list(found)


class Code:
    """Machine code of the probe, to recognise branches whose other side only panics."""

    def __init__(self, disassembly, anchor):
        self.lines, self.index, self.base = [], {}, None
        for line in disassembly.splitlines():
            if line.endswith(f'<{anchor}>:'):
                self.base = int(line.split()[0], 16)
            if match := INSTRUCTION.match(line):
                self.index[int(match[1], 16)] = len(self.lines)
                self.lines.append((match[2], match[3]))
        if self.base is None:
            raise SystemExit('inconclusive: anchor not found in the probe')

    def _panics(self, position):
        """Straight code from here to a call of a panic function?"""
        for name, operands in self.lines[position:position + 12]:
            if name in ('call', 'bl'):
                return 'panic' in operands or 'unwrap_failed' in operands or 'expect_failed' in operands
            if name in ('jmp', 'b', 'ret') or CONDITIONAL.match(name):
                return False
        return False

    def only_panics(self, address):
        """Conditional jump with a side that ends the program: in a run that finishes it went the same way every time."""
        position = self.index.get(address)
        if position is None or not CONDITIONAL.match(self.lines[position][0]):
            return False
        target = re.search(r'([0-9a-f]+) <', self.lines[position][1])
        target = self.index.get(int(target[1], 16)) if target else None
        return self._panics(position + 1) or (target is not None and self._panics(target))


def judge(case, output, code):
    """Result word and the unexpected reports of a finished case."""
    anchor = re.search(r'^anchor (0x[0-9a-f]+)$', output, re.M)
    if not anchor or f'done {case}' not in output:
        return 'inconclusive (did not finish)', [], Counter()
    offset = int(anchor[1], 16) - code.base
    unexpected, reasons = [], Counter()
    found = sites(output)
    for address, kind, stack in found:
        if kind == 'Conditional' and code.only_panics(address - offset):
            reasons[PANIC] += 1
            continue
        reason = next((why for name, text, why in EXPECTED
                       if re.fullmatch(name, case) and re.search(text, '\n'.join(stack))), None)
        if reason:
            reasons[reason] += 1
        else:
            unexpected.append((address - offset, kind, stack))
    if unexpected:
        return 'reported', unexpected, reasons
    if reasons.keys() - {PANIC}:
        return 'only expected reports', [], reasons
    if not found and not re.search(r'^tracked$', output, re.M):
        return 'inconclusive (secret not tracked)', [], reasons
    return 'not reported under these conditions', [], reasons


def control_failed(case, result):
    """A control that leaks must be reported, a clean one must not."""
    return case.startswith('control-') and (result == 'reported') != case.endswith('-leaks')


def main(arguments):
    if not arguments:
        raise SystemExit(__doc__)
    probe, wanted = arguments[0], arguments[1:]
    names = subprocess.run([probe, 'list'], check=True, capture_output=True, text=True).stdout.split()
    names = [n for n in names if not wanted or n in wanted or n.startswith('control-')]
    disassembly = subprocess.run(['objdump', '-d', '--no-show-raw-insn', probe], check=True, capture_output=True, text=True)
    code, status = Code(disassembly.stdout, 'pqkeep_timing_anchor'), 0
    for case in names:
        command = ['valgrind', '--error-limit=no', '--num-callers=40', probe, 'check', case]
        run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
        result, unexpected, reasons = judge(case, run.stdout, code)
        if run.returncode != 0:
            result = 'inconclusive (failed)'
        failed = control_failed(case, result)
        print(f'{case}: {result}{" - CONTROL FAILED" if failed else ""}')
        for reason, count in reasons.items():
            print(f'    expected: {reason} ({count} places)')
        if not case.startswith('control-'):
            for address, kind, stack in unexpected:
                print(f'    {address:#x} {kind}: {" < ".join(stack[:4])}')
        if failed or result.startswith('inconclusive'):
            status = 2
        elif result == 'reported' and not case.startswith('control-'):
            status = max(status, 1)
    return status


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
