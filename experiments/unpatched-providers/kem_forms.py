"""ML-KEM-768 (FIPS 203) in plain Python, only to know every secret intermediate value. Not constant time, test only."""

import hashlib

Q, N, K, DU, DV = 3329, 256, 3, 10, 4


def bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETA = [pow(17, bitrev7(i), Q) for i in range(128)]
GAMMA = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f, i, size = f[:], 1, 128
    while size >= 2:
        for start in range(0, N, 2 * size):
            z, i = ZETA[i], i + 1
            for j in range(start, start + size):
                t = z * f[j + size] % Q
                f[j + size], f[j] = (f[j] - t) % Q, (f[j] + t) % Q
        size //= 2
    return f


def intt(f):
    f, i, size = f[:], 127, 2
    while size <= 128:
        for start in range(0, N, 2 * size):
            z, i = ZETA[i], i - 1
            for j in range(start, start + size):
                t = f[j]
                f[j] = (t + f[j + size]) % Q
                f[j + size] = z * (f[j + size] - t) % Q
        size *= 2
    return [x * 3303 % Q for x in f]


def mul(f, g):
    h = [0] * N
    for i in range(128):
        a, b, c, d = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i], h[2 * i + 1] = (a * c + b * d * GAMMA[i]) % Q, (a * d + b * c) % Q
    return h


def add(*polys):
    return [sum(c) % Q for c in zip(*polys)]


def dot(us, vs):
    return add(*(mul(u, v) for u, v in zip(us, vs)))


def encode(f, d):
    return sum(x << (i * d) for i, x in enumerate(f)).to_bytes(32 * d, "little")


def decode(b, d):
    v = int.from_bytes(b, "little")
    return [v >> (i * d) & (1 << d) - 1 for i in range(N)]


def compress(f, d):
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def decompress(f, d):
    return [(x * Q + (1 << d - 1)) >> d for x in f]


def sample_ntt(seed):
    data, out, i = hashlib.shake_128(seed).digest(3000), [], 0
    while len(out) < N:
        a, b, c = data[i : i + 3]
        out += [x for x in (a + 256 * (b % 16), b // 16 + 16 * c) if x < Q]
        i += 3
    return out[:N]


def prf(s, n):
    return hashlib.shake_256(s + bytes([n])).digest(128)


def cbd(b):
    v = int.from_bytes(b, "little")
    bit = lambda i: v >> i & 1
    return [(bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3)) % Q for i in range(N)]


def g(x):
    h = hashlib.sha3_512(x).digest()
    return h[:32], h[32:]


def keygen(d):
    rho, sigma = g(d + bytes([K]))
    a = [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    s, e = ([cbd(prf(sigma, n + o)) for n in range(K)] for o in (0, K))
    s_hat, e_hat = [ntt(x) for x in s], [ntt(x) for x in e]
    t_hat = [add(dot(row, s_hat), x) for row, x in zip(a, e_hat)]
    ek = b"".join(encode(t, 12) for t in t_hat) + rho
    return dict(a=a, sigma=sigma, s=s, e=e, s_hat=s_hat, e_hat=e_hat, t_hat=t_hat, ek=ek, prf_s=prf(sigma, 0))


def encrypt(key, m, rand):
    r, e1 = ([cbd(prf(rand, n + o)) for n in range(K)] for o in (0, K))
    e2, r_hat = cbd(prf(rand, 2 * K)), [ntt(x) for x in r]
    a_t = [[key["a"][j][i] for j in range(K)] for i in range(K)]
    u = [add(intt(dot(row, r_hat)), x) for row, x in zip(a_t, e1)]
    mu, t_r = decompress(decode(m, 1), 1), intt(dot(key["t_hat"], r_hat))
    v = add(t_r, e2, mu)
    c = b"".join(encode(compress(x, DU), DU) for x in u) + encode(compress(v, DV), DV)
    return c, dict(r=r, e1=e1, e2=e2, r_hat=r_hat, mu=mu, t_r=t_r, v=v, prf_r=prf(rand, 0))


def decrypt(key, c):
    u = [decompress(decode(c[320 * i : 320 * i + 320], DU), DU) for i in range(K)]
    v = decompress(decode(c[960:], DV), DV)
    s_u = intt(dot(key["s_hat"], [ntt(x) for x in u]))
    w = [(a - b) % Q for a, b in zip(v, s_u)]
    return encode(compress(w, 1), 1), s_u, w


def poly(f):
    return b"".join(x.to_bytes(2, "little") for x in f)


def forms(d, z, m):
    """Named secret values, plus (ciphertext, shared key, rejection key for the ciphertext with its last bit 0 flipped)."""
    key = keygen(d)
    shared, rand = g(m + hashlib.sha3_256(key["ek"]).digest())
    c, enc = encrypt(key, m, rand)
    m2, s_u, w = decrypt(key, c)
    assert m2 == m
    bad = c[:-1] + bytes([c[-1] ^ 1])
    assert decrypt(key, bad)[0] == m
    reject, reject_bad = (hashlib.shake_256(z + x).digest(32) for x in (c, bad))
    out = []

    def windows(name, data, size, offsets):
        out.extend((f"{name}@{o}", data[o : o + size]) for o in offsets)

    for name, data in [("seed-d", d), ("seed-z", z), ("sigma", key["sigma"]), ("message", m), ("shared", shared),
                       ("enc-randomness", rand), ("kbar", reject), ("kbar-bad", reject_bad)]:
        windows(name, data, 8, (0, 8, 16, 24))
    for i in range(K):
        windows(f"s_hat{i}", poly(key["s_hat"][i]), 8, (0, 256, 504))
        windows(f"r_hat{i}", poly(enc["r_hat"][i]), 8, (0, 256, 504))
        # Small coefficients: longer windows, otherwise chance hits.
        windows(f"s{i}", poly(key["s"][i]), 32, (0, 256))
        windows(f"r{i}", poly(enc["r"][i]), 32, (0, 256))
    windows("e_hat0", poly(key["e_hat"][0]), 8, (0, 256))
    windows("e0", poly(key["e"][0]), 32, (0, 256))
    windows("e1", poly(enc["e1"][0]), 32, (0, 256))
    windows("e2", poly(enc["e2"]), 32, (0, 256))
    windows("mu", poly(enc["mu"]), 64, (0, 256))
    windows("t*r", poly(enc["t_r"]), 8, (0, 256))
    windows("v", poly(enc["v"]), 8, (0, 256))
    windows("s*u", poly(s_u), 8, (0, 256))
    windows("w", poly(w), 16, (0, 256))
    windows("prf-s", key["prf_s"], 8, (0, 64))
    windows("prf-r", enc["prf_r"], 8, (0, 64))
    return out, c, shared, reject_bad
