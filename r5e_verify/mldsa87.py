"""Independent pure-Python NIST FIPS 204 ML-DSA-87 signature verification.

Implements Algorithm 3 (ML-DSA.Verify) and Algorithm 8 (ML-DSA.Verify_internal)
from NIST FIPS 204 (August 2024) for parameter set ML-DSA-87 only, using only
the Python standard library (`hashlib`, `hmac`).
"""

from __future__ import annotations

import hashlib
import hmac
from functools import lru_cache

# NIST FIPS 204 Table 1 & Table 2 parameters for ML-DSA-87
Q = 8380417
N = 256
D = 13
TAU = 60
LAMBDA_BYTES = 64  # lambda / 4 for lambda = 256
GAMMA1 = 1 << 19  # 524288
GAMMA2 = (Q - 1) // 32  # 261888
TWO_GAMMA2 = 2 * GAMMA2  # 523776
M_HIGH = (Q - 1) // TWO_GAMMA2  # 16
K = 8
L = 7
ETA = 2
BETA = TAU * ETA  # 120
Z_BOUND = GAMMA1 - BETA  # 524168
OMEGA = 75

PUBLIC_KEY_BYTES = 2592  # 32 + K * 320
SIGNATURE_BYTES = 4627  # LAMBDA_BYTES + L * 640 + OMEGA + K

_ZETA = 1753
_N_INV_MOD_Q = pow(N, -1, Q)  # 8347681


def _bit_rev8(k: int) -> int:
    return int(f"{k:08b}"[::-1], 2)


_ZETAS: tuple[int, ...] = tuple(pow(_ZETA, _bit_rev8(i), Q) for i in range(N))
_NEG_ZETAS: tuple[int, ...] = tuple((-z) % Q for z in _ZETAS)


def _ntt(w: list[int]) -> list[int]:
    """FIPS 204 Algorithm 41: forward Number-Theoretic Transform over Z_q."""
    q = Q
    zetas = _ZETAS
    a = [c % q for c in w]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = zetas[m]
            end = start + length
            for j in range(start, end):
                t = (z * a[j + length]) % q
                a[j + length] = (a[j] - t) % q
                a[j] = (a[j] + t) % q
            start = end + length
        length >>= 1
    return a


def _ntt_inv(w_hat: list[int]) -> list[int]:
    """FIPS 204 Algorithm 42: inverse Number-Theoretic Transform over Z_q."""
    q = Q
    neg_zetas = _NEG_ZETAS
    a = list(w_hat)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = neg_zetas[m]
            end = start + length
            for j in range(start, end):
                t = a[j]
                a[j] = (t + a[j + length]) % q
                a[j + length] = (z * (t - a[j + length])) % q
            start = end + length
        length <<= 1
    f = _N_INV_MOD_Q
    return [(c * f) % q for c in a]


def _pk_decode(pk: bytes) -> tuple[bytes, list[list[int]]]:
    """FIPS 204 Algorithm 23: decode 2592-byte ML-DSA-87 public key into (rho, t1)."""
    rho = pk[:32]
    t1: list[list[int]] = []
    offset = 32
    for _ in range(K):
        poly = [0] * N
        chunk = pk[offset : offset + 320]
        offset += 320
        p = 0
        for b_idx in range(0, 320, 5):
            b0 = chunk[b_idx]
            b1 = chunk[b_idx + 1]
            b2 = chunk[b_idx + 2]
            b3 = chunk[b_idx + 3]
            b4 = chunk[b_idx + 4]
            poly[p] = b0 | ((b1 & 0x03) << 8)
            poly[p + 1] = (b1 >> 2) | ((b2 & 0x0F) << 6)
            poly[p + 2] = (b2 >> 4) | ((b3 & 0x3F) << 4)
            poly[p + 3] = (b3 >> 6) | (b4 << 2)
            p += 4
        t1.append(poly)
    return rho, t1


def _hint_bit_unpack(y: bytes) -> list[list[int]] | None:
    """FIPS 204 Algorithm 21: strict HintBitUnpack; returns None on any malformed encoding."""
    if len(y) != OMEGA + K:
        return None
    h: list[list[int]] = [[0] * N for _ in range(K)]
    index = 0
    for i in range(K):
        limit = y[OMEGA + i]
        if limit < index or limit > OMEGA:
            return None
        first = index
        while index < limit:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, OMEGA):
        if y[i] != 0:
            return None
    return h


def _sig_decode(sigma: bytes) -> tuple[bytes, list[list[int]], list[list[int]]] | None:
    """FIPS 204 Algorithm 27: decode 4627-byte ML-DSA-87 signature into (c_tilde, z, h)."""
    c_tilde = sigma[:LAMBDA_BYTES]
    z: list[list[int]] = []
    offset = LAMBDA_BYTES
    gamma1 = GAMMA1
    for _ in range(L):
        poly = [0] * N
        chunk = sigma[offset : offset + 640]
        offset += 640
        p = 0
        for b_idx in range(0, 640, 5):
            b0 = chunk[b_idx]
            b1 = chunk[b_idx + 1]
            b2 = chunk[b_idx + 2]
            b3 = chunk[b_idx + 3]
            b4 = chunk[b_idx + 4]
            u0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
            u1 = (b2 >> 4) | (b3 << 4) | (b4 << 12)
            poly[p] = gamma1 - u0
            poly[p + 1] = gamma1 - u1
            p += 2
        z.append(poly)
    h = _hint_bit_unpack(sigma[offset:])
    if h is None:
        return None
    return c_tilde, z, h


def _rej_ntt_poly(rho_prime: bytes) -> tuple[int, ...]:
    """FIPS 204 Algorithm 30: RejNTTPoly via SHAKE128."""
    q = Q
    squeeze_len = 840
    while True:
        buf = hashlib.shake_128(rho_prime).digest(squeeze_len)
        coeffs: list[int] = []
        limit = (len(buf) // 3) * 3
        for idx in range(0, limit, 3):
            z = buf[idx] | (buf[idx + 1] << 8) | ((buf[idx + 2] & 0x7F) << 16)
            if z < q:
                coeffs.append(z)
                if len(coeffs) == N:
                    return tuple(coeffs)
        squeeze_len *= 2


@lru_cache(maxsize=32)
def _expand_a(rho: bytes) -> tuple[tuple[tuple[int, ...], ...], ...]:
    """FIPS 204 Algorithm 32: ExpandA(rho) -> K x L matrix in NTT domain."""
    rows: list[tuple[tuple[int, ...], ...]] = []
    for r in range(K):
        row = tuple(_rej_ntt_poly(rho + bytes((s, r))) for s in range(L))
        rows.append(row)
    return tuple(rows)


def _sample_in_ball(c_tilde: bytes) -> list[int]:
    """FIPS 204 Algorithm 29: SampleInBall(c_tilde) for ML-DSA-87 (tau = 60)."""
    squeeze_len = 272
    while True:
        buf = hashlib.shake_256(c_tilde).digest(squeeze_len)
        signs = int.from_bytes(buf[:8], "little")
        c = [0] * N
        pos = 8
        ok = True
        for sign_bit, i in enumerate(range(N - TAU, N)):
            j = 0
            while True:
                if pos >= len(buf):
                    ok = False
                    break
                j = buf[pos]
                pos += 1
                if j <= i:
                    break
            if not ok:
                break
            c[i] = c[j]
            c[j] = Q - 1 if ((signs >> sign_bit) & 1) else 1
        if ok:
            return c
        squeeze_len *= 2


def _use_hint_encode_w1(h: list[list[int]], w_approx: list[list[int]]) -> bytes:
    """FIPS 204 Algorithms 36 (Decompose), 40 (UseHint), and 28 (w1Encode) for ML-DSA-87."""
    q = Q
    q_minus_1 = q - 1
    gamma2 = GAMMA2
    two_gamma2 = TWO_GAMMA2
    m_high = M_HIGH
    out = bytearray(K * 128)
    out_idx = 0
    for i in range(K):
        hi = h[i]
        wi = w_approx[i]
        for j in range(0, N, 2):
            # Coefficient j
            r_plus = wi[j] % q
            r0 = r_plus % two_gamma2
            if r0 > gamma2:
                r0 -= two_gamma2
            if r_plus - r0 == q_minus_1:
                r1 = 0
                r0 -= 1
            else:
                r1 = (r_plus - r0) // two_gamma2
            if hi[j]:
                r1 = (r1 + 1) % m_high if r0 > 0 else (r1 - 1) % m_high
            nib0 = r1

            # Coefficient j + 1
            r_plus = wi[j + 1] % q
            r0 = r_plus % two_gamma2
            if r0 > gamma2:
                r0 -= two_gamma2
            if r_plus - r0 == q_minus_1:
                r1 = 0
                r0 -= 1
            else:
                r1 = (r_plus - r0) // two_gamma2
            if hi[j + 1]:
                r1 = (r1 + 1) % m_high if r0 > 0 else (r1 - 1) % m_high
            out[out_idx] = nib0 | (r1 << 4)
            out_idx += 1
    return bytes(out)


def is_admissible_mldsa87_public_key(pub: bytes) -> bool:
    """Check FIPS 204 ML-DSA-87 public key wire admissibility (exact 2,592 bytes)."""
    return isinstance(pub, (bytes, bytearray)) and len(pub) == PUBLIC_KEY_BYTES


def verify_mldsa87_mu(pk: bytes, mu: bytes, sig: bytes) -> bool:
    """FIPS 204 Algorithm 8 (external-mu step): verify ML-DSA-87 signature against 64-byte mu."""
    if (
        not isinstance(pk, (bytes, bytearray))
        or not isinstance(mu, (bytes, bytearray))
        or not isinstance(sig, (bytes, bytearray))
    ):
        return False
    pk_bytes = bytes(pk)
    mu_bytes = bytes(mu)
    sig_bytes = bytes(sig)
    if (
        len(pk_bytes) != PUBLIC_KEY_BYTES
        or len(mu_bytes) != 64
        or len(sig_bytes) != SIGNATURE_BYTES
    ):
        return False

    decoded_sig = _sig_decode(sig_bytes)
    if decoded_sig is None:
        return False
    c_tilde, z, h = decoded_sig

    # Strict FIPS 204 ||z||_inf < gamma1 - beta check
    z_bound = Z_BOUND
    for poly in z:
        for coeff in poly:
            if coeff >= z_bound or coeff <= -z_bound:
                return False

    rho, t1 = _pk_decode(pk_bytes)
    a_hat = _expand_a(rho)
    c_poly = _sample_in_ball(c_tilde)

    c_hat = _ntt(c_poly)
    z_hat = [_ntt(poly) for poly in z]
    t1_2d_hat = [_ntt([(coeff << D) % Q for coeff in poly]) for poly in t1]

    q = Q
    w_approx: list[list[int]] = []
    for r in range(K):
        a_row = a_hat[r]
        t_row = t1_2d_hat[r]
        w_hat_r = [0] * N
        for j in range(N):
            acc = 0
            for s in range(L):
                acc += a_row[s][j] * z_hat[s][j]
            w_hat_r[j] = (acc - c_hat[j] * t_row[j]) % q
        w_approx.append(_ntt_inv(w_hat_r))

    w1_bytes = _use_hint_encode_w1(h, w_approx)
    c_tilde_prime = hashlib.shake_256(mu_bytes + w1_bytes).digest(LAMBDA_BYTES)
    return hmac.compare_digest(c_tilde, c_tilde_prime)


def verify_mldsa87_internal(pk: bytes, m_prime: bytes, sig: bytes) -> bool:
    """FIPS 204 Algorithm 8: ML-DSA.Verify_internal(pk, M', sigma) for ML-DSA-87."""
    if (
        not isinstance(pk, (bytes, bytearray))
        or not isinstance(m_prime, (bytes, bytearray))
        or not isinstance(sig, (bytes, bytearray))
    ):
        return False
    pk_bytes = bytes(pk)
    if len(pk_bytes) != PUBLIC_KEY_BYTES:
        return False
    tr = hashlib.shake_256(pk_bytes).digest(64)
    mu = hashlib.shake_256(tr + bytes(m_prime)).digest(64)
    return verify_mldsa87_mu(pk_bytes, mu, sig)


def verify_mldsa87(pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """FIPS 204 Algorithm 3: ML-DSA.Verify(pk, M, sigma, ctx) for ML-DSA-87."""
    if (
        not isinstance(pk, (bytes, bytearray))
        or not isinstance(message, (bytes, bytearray))
        or not isinstance(sig, (bytes, bytearray))
        or not isinstance(ctx, (bytes, bytearray))
    ):
        return False
    ctx_bytes = bytes(ctx)
    if len(ctx_bytes) > 255:
        return False
    m_prime = b"\x00" + bytes((len(ctx_bytes),)) + ctx_bytes + bytes(message)
    return verify_mldsa87_internal(pk, m_prime, sig)
