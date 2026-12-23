"""ML-DSA-65 (FIPS 204) in plain Python: key expansion, and the mask of a given deterministic signature. Test only."""

import hashlib

Q, N, KK, L, ETA, TAU = 8380417, 256, 6, 5, 4, 49
GAMMA1 = 1 << 19
ZETA = [pow(1753, int(f"{i:08b}"[::-1], 2), Q) for i in range(N)]


def h(data, n):
    return hashlib.shake_256(data).digest(n)


def ntt(f):
    f, i, size = f[:], 0, 128
    while size:
        for start in range(0, N, 2 * size):
            i += 1
            for j in range(start, start + size):
                t = ZETA[i] * f[j + size] % Q
                f[j + size], f[j] = (f[j] - t) % Q, (f[j] + t) % Q
        size //= 2
    return f


def intt(f):
    f, i, size = f[:], N, 1
    while size < N:
        for start in range(0, N, 2 * size):
            i -= 1
            for j in range(start, start + size):
                t = f[j]
                f[j] = (t + f[j + size]) % Q
                f[j + size] = -ZETA[i] * (t - f[j + size]) % Q
        size *= 2
    return [x * 8347681 % Q for x in f]


def mul(f, g):
    return [a * b % Q for a, b in zip(f, g)]


def add(*polys):
    return [sum(c) % Q for c in zip(*polys)]


def uniform(seed):
    data, out, i = hashlib.shake_128(seed).digest(3000), [], 0
    while len(out) < N:
        x = int.from_bytes(data[i : i + 3], "little") & 0x7FFFFF
        out += [x] if x < Q else []
        i += 3
    return out


def bounded(seed):
    halves = [x for b in h(seed, 1000) for x in (b & 15, b >> 4)]
    return [(ETA - x) % Q for x in halves if x < 9][:N]


def unpack20(data):
    v = int.from_bytes(data, "little")
    return [(GAMMA1 - (v >> 20 * i & 0xFFFFF)) % Q for i in range(N)]


def ball(c_tilde):
    data = h(c_tilde, 2000)
    signs, c, at = int.from_bytes(data[:8], "little"), [0] * N, 8
    for i in range(N - TAU, N):
        while data[at] > i:
            at += 1
        j, at = data[at], at + 1
        c[i], c[j] = c[j], Q - 1 if signs & 1 else 1
        signs >>= 1
    return c


def keygen(xi):
    expanded = h(xi + bytes([KK, L]), 128)
    rho, rho1, key = expanded[:32], expanded[32:96], expanded[96:]
    s = [bounded(rho1 + n.to_bytes(2, "little")) for n in range(L + KK)]
    s1, s2 = s[:L], s[L:]
    s1_hat = [ntt(x) for x in s1]
    a = [[uniform(rho + bytes([j, i])) for j in range(L)] for i in range(KK)]
    t = [add(intt(add(*(mul(x, y) for x, y in zip(row, s1_hat)))), e) for row, e in zip(a, s2)]
    t0 = [[(x + 4095) % 8192 - 4095 for x in f] for f in t]
    t1 = [[(x - low) >> 13 for x, low in zip(f, lows)] for f, lows in zip(t, t0)]
    public = rho + b"".join(sum(x << 10 * i for i, x in enumerate(f)).to_bytes(320, "little") for f in t1)
    return dict(public=public, rho1=rho1, key=key, s1=s1, s2=s2, s1_hat=s1_hat, t0=[[x % Q for x in f] for f in t0])


def poly(f):
    return b"".join(x.to_bytes(4, "little") for x in f)


def forms(xi, message, signature):
    """Patterns and public key. The signature must be the deterministic one with an empty context."""
    k = keygen(xi)
    mu = h(h(k["public"], 64) + b"\0\0" + message, 64)
    rho2 = h(k["key"] + bytes(32) + mu, 64)
    c = ntt(ball(signature[:48]))
    z = [unpack20(signature[48 + 640 * i : 688 + 640 * i]) for i in range(L)]
    cs1 = [intt(mul(c, s)) for s in k["s1_hat"]]
    y = [add(a, [Q - x for x in b]) for a, b in zip(z, cs1)]
    mask = lambda kappa: [unpack20(h(rho2 + (kappa + r).to_bytes(2, "little"), 640)) for r in range(L)]
    assert any(mask(kappa) == y for kappa in range(0, 500, L)), "signature does not match"
    out = []

    def windows(name, data, size, offsets):
        out.extend((f"mldsa-{name}@{o}", data[o : o + size]) for o in offsets)

    for name, data in [("seed", xi), ("rho1", k["rho1"]), ("k", k["key"]), ("rho2", rho2)]:
        windows(name, data, 8, range(0, len(data), 8))
    for i in range(L):
        # Small coefficients: longer windows, otherwise chance hits.
        windows(f"s1{i}", poly(k["s1"][i]), 32, (0, 512))
        windows(f"cs1{i}", poly(cs1[i]), 32, (0, 512))
        windows(f"s1_hat{i}", poly(k["s1_hat"][i]), 8, (0, 512, 1016))
        windows(f"y{i}", poly(y[i]), 8, (0, 512, 1016))
    windows("y_hat0", poly(ntt(y[0])), 8, (0, 512, 1016))
    for i in (0, KK - 1):
        windows(f"s2{i}", poly(k["s2"][i]), 32, (0, 512))
        windows(f"s2_hat{i}", poly(ntt(k["s2"][i])), 8, (0, 512, 1016))
        windows(f"t0{i}", poly(k["t0"][i]), 8, (0, 512))
        windows(f"t0_hat{i}", poly(ntt(k["t0"][i])), 8, (0, 512))
    return out, k["public"]
