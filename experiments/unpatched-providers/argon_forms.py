"""Argon2id (RFC 9106) in plain Python, only to know secret intermediate values. Test only."""

import pathlib
import struct
import subprocess
import tempfile
from hashlib import blake2b

M64 = (1 << 64) - 1


def h_long(data, n):
    data = struct.pack("<I", n) + data
    if n <= 64:
        return blake2b(data, digest_size=n).digest()
    out, v = b"", blake2b(data).digest()
    while n - len(out) > 64:
        out += v[:32]
        rest = n - len(out)
        v = blake2b(v, digest_size=min(64, rest)).digest()
    return out + v


def gb(v, a, b, c, d):
    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    for r1, r2 in ((32, 24), (16, 63)):
        va = va + vb + 2 * (va & 0xFFFFFFFF) * (vb & 0xFFFFFFFF) & M64
        vd ^= va
        vd = (vd >> r1 | vd << 64 - r1) & M64
        vc = vc + vd + 2 * (vc & 0xFFFFFFFF) * (vd & 0xFFFFFFFF) & M64
        vb ^= vc
        vb = (vb >> r2 | vb << 64 - r2) & M64
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


STEPS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
         (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
ROWS = [list(range(16 * i, 16 * i + 16)) for i in range(8)]
COLS = [[16 * j + 2 * i + k for j in range(8) for k in (0, 1)] for i in range(8)]


def compress(x, y):
    r = [a ^ b for a, b in zip(x, y)]
    q = r[:]
    for idx in ROWS + COLS:
        for a, b, c, d in STEPS:
            gb(q, idx[a], idx[b], idx[c], idx[d])
    return [a ^ b for a, b in zip(r, q)], r


def argon2id(pwd, salt, t, m, p, n, secret=b"", ad=b""):
    field = lambda b: struct.pack("<I", len(b)) + b
    h0 = blake2b(struct.pack("<6I", p, n, m, t, 0x13, 2) + field(pwd) + field(salt) + field(secret) + field(ad)).digest()
    words = lambda b: list(struct.unpack("<128Q", b))
    lane_len = 4 * (m // (4 * p))
    seg = lane_len // 4
    mem = [[None] * lane_len for _ in range(p)]
    for lane in range(p):
        for i in (0, 1):
            mem[lane][i] = words(h_long(h0 + struct.pack("<2I", i, lane), 1024))
    first, last_r = [row[:2] for row in mem], [None] * p
    zero = [0] * 128
    for pas in range(t):
        for sl in range(4):
            for lane in range(p):
                indep = pas == 0 and sl < 2
                inp = [pas, lane, sl, p * lane_len, t, 2] + [0] * 122
                for idx in range(2 if pas == 0 and sl == 0 else 0, seg):
                    if indep and (idx % 128 == 0 or idx == 2 and sl == 0):
                        inp[6] += 1
                        addr = compress(zero, compress(zero, inp)[0])[0]
                    cur = sl * seg + idx
                    prev = mem[lane][cur - 1]
                    rand = addr[idx % 128] if indep else prev[0]
                    ref_lane = lane if pas == 0 and sl == 0 else (rand >> 32) % p
                    done = sl * seg if pas == 0 else lane_len - seg
                    area = done + idx - 1 if ref_lane == lane else done - (idx == 0)
                    x = (rand & 0xFFFFFFFF) ** 2 >> 32
                    start = 0 if pas == 0 or sl == 3 else (sl + 1) * seg
                    ref = (start + area - 1 - (area * x >> 32)) % lane_len
                    new, last_r[lane] = compress(prev, mem[ref_lane][ref])
                    if pas:
                        new = [a ^ b for a, b in zip(new, mem[lane][cur])]
                    mem[lane][cur] = new
    final = zero
    for lane in range(p):
        final = [a ^ b for a, b in zip(final, mem[lane][-1])]
    tag = h_long(struct.pack("<128Q", *final), n)
    return tag, dict(h0=h0, first=first, last=[row[-1] for row in mem], before=[row[-2] for row in mem], last_r=last_r,
                     final=final)


def self_check():
    tag, _ = argon2id(b"\1" * 32, b"\2" * 16, 3, 32, 4, 32, b"\3" * 8, b"\4" * 12)
    assert tag.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"


def compiled(pwd, salt, t, m):
    """The same for large memory and one lane: the fill loop in C (argon_fill.c), checked against the code above."""
    with tempfile.TemporaryDirectory() as work:
        source = pathlib.Path(__file__).with_name("argon_fill.c")
        subprocess.run(["cc", "-O2", "-o", f"{work}/fill", source], check=True)

        def run(t, m):
            field = lambda b: struct.pack("<I", len(b)) + b
            h0 = blake2b(struct.pack("<6I", 1, 32, m, t, 0x13, 2) + field(pwd) + field(salt) + field(b"") * 2).digest()
            first = [h_long(h0 + struct.pack("<2I", i, 0), 1024) for i in (0, 1)]
            done = subprocess.run([f"{work}/fill", str(t), str(m)], input=b"".join(first), stdout=subprocess.PIPE, check=True)
            words = [list(struct.unpack("<128Q", b)) for b in (*first, *(done.stdout[i : i + 1024] for i in (0, 1024, 2048)))]
            tag = h_long(struct.pack("<128Q", *words[2]), 32)
            return tag, dict(h0=h0, first=[words[:2]], last=[words[2]], before=[words[3]], last_r=[words[4]], final=words[2])

        assert run(3, 1024) == argon2id(pwd, salt, 3, 1024, 1, 32)
        return run(t, m)


def forms(pwd, salt, t, m, p):
    self_check()
    tag, v = compiled(pwd, salt, t, m) if m > 1024 else argon2id(pwd, salt, t, m, p, 32)
    block = lambda b: struct.pack("<128Q", *b)
    out = [(f"password@{o}", pwd[o : o + 8]) for o in range(0, 32, 8)]
    out += [(f"tag@{o}", tag[o : o + 8]) for o in range(0, 32, 8)]
    out += [(f"h0@{o}", v["h0"][o : o + 8]) for o in range(0, 64, 8)]
    named = [("final", v["final"])] if p > 1 else []
    for lane in range(p):
        named += [(f"first{lane}.0", v["first"][lane][0]), (f"first{lane}.1", v["first"][lane][1]),
                  (f"last{lane}", v["last"][lane]), (f"before-last{lane}", v["before"][lane]),
                  (f"last-r{lane}", v["last_r"][lane])]
    out += [(f"{name}@{o}", block(b)[o : o + 8]) for name, b in named for o in (0, 512, 1016)]
    return out, tag
