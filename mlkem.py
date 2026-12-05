"""ML-KEM (FIPS 203) in pure Python, standard library only.

Educational implementation. Checked against NIST ACVP test vectors, but it is
NOT constant-time and has not been audited. Do not use it to protect real data.

Usage:
    from mlkem import ML_KEM_768
    ek, dk = ML_KEM_768.keygen()
    key, c = ML_KEM_768.encaps(ek)
    assert ML_KEM_768.decaps(dk, c) == key
"""
import hashlib
import hmac
import secrets

Q = 3329
N = 256


def _bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
N_INV = 3303  # 128^-1 mod q


# ---- hash functions (FIPS 203 section 4.1) ----
def _H(s):
    return hashlib.sha3_256(s).digest()


def _J(s):
    return hashlib.shake_256(s).digest(32)


def _G(c):
    d = hashlib.sha3_512(c).digest()
    return d[:32], d[32:]


def _PRF(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ---- encoding and compression (Algorithms 5, 6; section 4.2.1) ----
def _byte_encode(f, d):
    x = 0
    for i, a in enumerate(f):
        x |= a << (d * i)
    return x.to_bytes(32 * d, "little")


def _byte_decode(b, d):
    x = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    m = Q if d == 12 else 1 << d
    return [((x >> (d * i)) & mask) % m for i in range(N)]


def _compress(f, d):
    # round(2^d / q * x) mod 2^d, rounding half up
    return [(((x << (d + 1)) + Q) // (2 * Q)) & ((1 << d) - 1) for x in f]


def _decompress(f, d):
    # round(q / 2^d * y), rounding half up
    return [(Q * y + (1 << (d - 1))) >> d for y in f]


# ---- sampling (Algorithms 7, 8) ----
def _sample_ntt(seed):
    xof = hashlib.shake_128(seed)
    n = 840
    buf = xof.digest(n)
    a, pos = [], 0
    while len(a) < N:
        if pos + 3 > len(buf):  # hashlib cannot squeeze incrementally: re-derive a longer prefix
            n *= 2
            buf = xof.digest(n)
        c0, c1, c2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 & 15)
        d2 = (c1 >> 4) + 16 * c2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def _cbd(b, eta):
    bits = int.from_bytes(b, "little")
    mask = (1 << eta) - 1
    out = []
    for i in range(N):
        x = ((bits >> (2 * i * eta)) & mask).bit_count()
        y = ((bits >> (2 * i * eta + eta)) & mask).bit_count()
        out.append((x - y) % Q)
    return out


# ---- NTT arithmetic (Algorithms 9-12) ----
def _ntt(f):
    f = list(f)
    i, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = z * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _intt(f):
    f = list(f)
    i, length = 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (f[j + length] - t) % Q
        length *= 2
    return [x * N_INV % Q for x in f]


def _mul_ntt(f, g):
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


class MLKEM:
    def __init__(self, name, k, eta1, eta2, du, dv):
        self.name, self.k, self.eta1, self.eta2, self.du, self.dv = name, k, eta1, eta2, du, dv
        self.ek_len = 384 * k + 32
        self.dk_len = 768 * k + 96
        self.ct_len = 32 * (du * k + dv)

    def __repr__(self):
        return self.name

    def _matrix(self, rho):
        return [[_sample_ntt(rho + bytes([j, i])) for j in range(self.k)] for i in range(self.k)]

    # ---- K-PKE (Algorithms 13-15) ----
    def _pke_keygen(self, d):
        k = self.k
        rho, sigma = _G(d + bytes([k]))
        a = self._matrix(rho)
        s = [_cbd(_PRF(self.eta1, sigma, i), self.eta1) for i in range(k)]
        e = [_cbd(_PRF(self.eta1, sigma, k + i), self.eta1) for i in range(k)]
        s_hat = [_ntt(p) for p in s]
        e_hat = [_ntt(p) for p in e]
        t_hat = []
        for i in range(k):
            acc = e_hat[i]
            for j in range(k):
                acc = _add(acc, _mul_ntt(a[i][j], s_hat[j]))
            t_hat.append(acc)
        ek = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
        dk = b"".join(_byte_encode(p, 12) for p in s_hat)
        return ek, dk

    def _pke_encrypt(self, ek, m, r):
        k = self.k
        t_hat = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
        a = self._matrix(ek[384 * k:])
        y = [_cbd(_PRF(self.eta1, r, i), self.eta1) for i in range(k)]
        e1 = [_cbd(_PRF(self.eta2, r, k + i), self.eta2) for i in range(k)]
        e2 = _cbd(_PRF(self.eta2, r, 2 * k), self.eta2)
        y_hat = [_ntt(p) for p in y]
        u = []
        for i in range(k):
            acc = [0] * N
            for j in range(k):
                acc = _add(acc, _mul_ntt(a[j][i], y_hat[j]))  # A transposed
            u.append(_add(_intt(acc), e1[i]))
        mu = _decompress(_byte_decode(m, 1), 1)
        acc = [0] * N
        for i in range(k):
            acc = _add(acc, _mul_ntt(t_hat[i], y_hat[i]))
        v = _add(_add(_intt(acc), e2), mu)
        c1 = b"".join(_byte_encode(_compress(p, self.du), self.du) for p in u)
        c2 = _byte_encode(_compress(v, self.dv), self.dv)
        return c1 + c2

    def _pke_decrypt(self, dk, c):
        k, du, dv = self.k, self.du, self.dv
        u = [_decompress(_byte_decode(c[32 * du * i:32 * du * (i + 1)], du), du) for i in range(k)]
        v = _decompress(_byte_decode(c[32 * du * k:], dv), dv)
        s_hat = [_byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
        acc = [0] * N
        for i in range(k):
            acc = _add(acc, _mul_ntt(s_hat[i], _ntt(u[i])))
        w = _sub(v, _intt(acc))
        return _byte_encode(_compress(w, 1), 1)

    # ---- input checks (FIPS 203 sections 7.2 and 7.3) ----
    def check_ek(self, ek):
        if len(ek) != self.ek_len:
            return False
        for i in range(self.k):
            chunk = ek[384 * i:384 * (i + 1)]
            if _byte_encode(_byte_decode(chunk, 12), 12) != chunk:
                return False
        return True

    def check_dk(self, dk):
        if len(dk) != self.dk_len:
            return False
        k = self.k
        return _H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]

    # ---- ML-KEM internal, deterministic (Algorithms 16-18) ----
    def keygen_internal(self, d, z):
        if len(d) != 32 or len(z) != 32:
            raise ValueError("d and z must be 32 bytes")
        ek, dk_pke = self._pke_keygen(d)
        return ek, dk_pke + ek + _H(ek) + z

    def encaps_internal(self, ek, m):
        if len(m) != 32:
            raise ValueError("m must be 32 bytes")
        if not self.check_ek(ek):
            raise ValueError("invalid encapsulation key")
        key, r = _G(m + _H(ek))
        return key, self._pke_encrypt(ek, m, r)

    def decaps(self, dk, c):
        if len(c) != self.ct_len:
            raise ValueError("ciphertext has the wrong length")
        if not self.check_dk(dk):
            raise ValueError("invalid decapsulation key")
        k = self.k
        dk_pke = dk[:384 * k]
        ek_pke = dk[384 * k:768 * k + 32]
        h = dk[768 * k + 32:768 * k + 64]
        z = dk[768 * k + 64:]
        m = self._pke_decrypt(dk_pke, c)
        key, r = _G(m + h)
        k_bar = _J(z + c)
        if not hmac.compare_digest(c, self._pke_encrypt(ek_pke, m, r)):
            return k_bar  # implicit rejection
        return key

    # ---- public API (Algorithms 19-21) ----
    def keygen(self):
        return self.keygen_internal(secrets.token_bytes(32), secrets.token_bytes(32))

    def encaps(self, ek):
        return self.encaps_internal(ek, secrets.token_bytes(32))


ML_KEM_512 = MLKEM("ML-KEM-512", 2, 3, 2, 10, 4)
ML_KEM_768 = MLKEM("ML-KEM-768", 3, 2, 2, 10, 4)
ML_KEM_1024 = MLKEM("ML-KEM-1024", 4, 2, 2, 11, 5)
PARAMS = {p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


if __name__ == "__main__":
    for p in PARAMS.values():
        ek, dk = p.keygen()
        key, c = p.encaps(ek)
        ok = p.decaps(dk, c) == key
        print(f"{p.name}: ek {len(ek)} B, dk {len(dk)} B, ciphertext {len(c)} B, "
              f"shared key {key.hex()[:16]}..., match={ok}")
