"""Deterministic pure-Python NIST FIPS 204 ML-DSA-87 test keygen & signer.

Test-only helper for constructing deterministic `r5e.suite/cnsa2-v1` bundles
and adversarial cryptographic test vectors without requiring external binaries.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache

from r5e_verify.mldsa87 import (
    BETA,
    GAMMA1,
    GAMMA2,
    LAMBDA_BYTES,
    OMEGA,
    TWO_GAMMA2,
    K,
    L,
    N,
    Q,
    _expand_a,
    _ntt,
    _ntt_inv,
    _sample_in_ball,
)


def _mod_pm_q(x: int) -> int:
    r = x % Q
    if r > (Q - 1) // 2:
        r -= Q
    return r


def _decompose(r: int) -> tuple[int, int]:
    r_plus = r % Q
    r0 = r_plus % TWO_GAMMA2
    if r0 > GAMMA2:
        r0 -= TWO_GAMMA2
    if r_plus - r0 == Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // TWO_GAMMA2, r0


def _power2round(r: int) -> tuple[int, int]:
    r_plus = r % Q
    r0 = r_plus & 0x1FFF
    if r0 > 4096:
        r0 -= 8192
    return (r_plus - r0) >> 13, r0


def _rej_bounded_poly_eta2(seed: bytes) -> list[int]:
    squeeze = 272
    while True:
        buf = hashlib.shake_256(seed).digest(squeeze)
        coeffs: list[int] = []
        for b in buf:
            z0 = b & 0x0F
            z1 = b >> 4
            if z0 < 15:
                coeffs.append(2 - (z0 % 5))
                if len(coeffs) == N:
                    return coeffs
            if z1 < 15:
                coeffs.append(2 - (z1 % 5))
                if len(coeffs) == N:
                    return coeffs
        squeeze *= 2


def _pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    out = bytearray(rho)
    for poly in t1:
        for i in range(0, N, 4):
            a, b, c, d = poly[i], poly[i + 1], poly[i + 2], poly[i + 3]
            out.append(a & 0xFF)
            out.append(((a >> 8) & 0x03) | ((b & 0x3F) << 2))
            out.append(((b >> 6) & 0x0F) | ((c & 0x0F) << 4))
            out.append(((c >> 4) & 0x3F) | ((d & 0x03) << 6))
            out.append((d >> 2) & 0xFF)
    return bytes(out)


def _unpack_y(chunk: bytes) -> list[int]:
    poly = [0] * N
    p = 0
    for i in range(0, 640, 5):
        b0, b1, b2, b3, b4 = chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3], chunk[i + 4]
        u0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
        u1 = (b2 >> 4) | (b3 << 4) | (b4 << 12)
        poly[p] = GAMMA1 - u0
        poly[p + 1] = GAMMA1 - u1
        p += 2
    return poly


def _pack_z(z: list[list[int]]) -> bytes:
    out = bytearray()
    for poly in z:
        for i in range(0, N, 2):
            u0 = GAMMA1 - poly[i]
            u1 = GAMMA1 - poly[i + 1]
            out.append(u0 & 0xFF)
            out.append((u0 >> 8) & 0xFF)
            out.append(((u0 >> 16) & 0x0F) | ((u1 & 0x0F) << 4))
            out.append((u1 >> 4) & 0xFF)
            out.append((u1 >> 12) & 0xFF)
    return bytes(out)


def _encode_w1(w1: list[list[int]]) -> bytes:
    out = bytearray()
    for poly in w1:
        for i in range(0, N, 2):
            out.append(poly[i] | (poly[i + 1] << 4))
    return bytes(out)


def _hint_bit_pack(h: list[list[int]]) -> bytes:
    y = bytearray(OMEGA + K)
    idx = 0
    for i in range(K):
        for j in range(N):
            if h[i][j]:
                y[idx] = j
                idx += 1
        y[OMEGA + i] = idx
    return bytes(y)


@dataclass(frozen=True)
class MlDsa87TestKey:
    pk: bytes
    rho: bytes
    k_key: bytes
    tr: bytes
    s1_hat: tuple[tuple[int, ...], ...]
    s2_hat: tuple[tuple[int, ...], ...]
    t0_hat: tuple[tuple[int, ...], ...]

    @classmethod
    @lru_cache(maxsize=128)
    def from_seed(cls, seed: bytes) -> MlDsa87TestKey:
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        h = hashlib.shake_256(seed + bytes((K, L))).digest(128)
        rho, rho_prime, k_key = h[:32], h[32:96], h[96:128]
        a_hat = _expand_a(rho)
        s1 = [_rej_bounded_poly_eta2(rho_prime + r.to_bytes(2, "little")) for r in range(L)]
        s2 = [_rej_bounded_poly_eta2(rho_prime + (L + r).to_bytes(2, "little")) for r in range(K)]
        s1_hat = [tuple(_ntt(p)) for p in s1]
        s2_hat = [tuple(_ntt(p)) for p in s2]

        t1: list[list[int]] = []
        t0: list[list[int]] = []
        for r in range(K):
            acc = [
                sum(a_hat[r][s][j] * s1_hat[s][j] for s in range(L)) % Q
                for j in range(N)
            ]
            t_r = [(v + s2[r][j]) % Q for j, v in enumerate(_ntt_inv(acc))]
            t1_r: list[int] = []
            t0_r: list[int] = []
            for coeff in t_r:
                hi, lo = _power2round(coeff)
                t1_r.append(hi)
                t0_r.append(lo)
            t1.append(t1_r)
            t0.append(t0_r)

        t0_hat = [tuple(_ntt(p)) for p in t0]
        pk = _pk_encode(rho, t1)
        tr = hashlib.shake_256(pk).digest(64)
        return cls(
            pk=pk,
            rho=rho,
            k_key=k_key,
            tr=tr,
            s1_hat=tuple(s1_hat),
            s2_hat=tuple(s2_hat),
            t0_hat=tuple(t0_hat),
        )

    def sign_mu(self, mu: bytes, rnd: bytes = b"\x00" * 32) -> bytes:
        """Sign a 64-byte external-mu digest (FIPS 204 ML-DSA.Sign_internal core)."""
        if len(mu) != 64 or len(rnd) != 32:
            raise ValueError("mu must be 64 bytes and rnd 32 bytes")
        a_hat = _expand_a(self.rho)
        rho_pp = hashlib.shake_256(self.k_key + rnd + mu).digest(64)
        kappa = 0
        z_bound = GAMMA1 - BETA
        r0_bound = GAMMA2 - BETA

        while True:
            y = [
                _unpack_y(hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(640))
                for r in range(L)
            ]
            kappa += L
            y_hat = [_ntt(p) for p in y]
            w: list[list[int]] = []
            w1: list[list[int]] = []
            for r in range(K):
                acc = [
                    sum(a_hat[r][s][j] * y_hat[s][j] for s in range(L)) % Q
                    for j in range(N)
                ]
                w_r = _ntt_inv(acc)
                w.append(w_r)
                w1.append([_decompose(c)[0] for c in w_r])

            c_tilde = hashlib.shake_256(mu + _encode_w1(w1)).digest(LAMBDA_BYTES)
            c_poly = _sample_in_ball(c_tilde)
            c_hat = _ntt(c_poly)

            z: list[list[int]] = []
            z_ok = True
            for s in range(L):
                cs1_s = _ntt_inv([(c_hat[j] * self.s1_hat[s][j]) % Q for j in range(N)])
                z_s = [y[s][j] + _mod_pm_q(cs1_s[j]) for j in range(N)]
                if any(c >= z_bound or c <= -z_bound for c in z_s):
                    z_ok = False
                    break
                z.append(z_s)
            if not z_ok:
                continue

            w_minus_cs2: list[list[int]] = []
            r0_ok = True
            for r in range(K):
                cs2_r = _ntt_inv([(c_hat[j] * self.s2_hat[r][j]) % Q for j in range(N)])
                diff = [(w[r][j] - cs2_r[j]) % Q for j in range(N)]
                if any(abs(_decompose(c)[1]) >= r0_bound for c in diff):
                    r0_ok = False
                    break
                w_minus_cs2.append(diff)
            if not r0_ok:
                continue

            h: list[list[int]] = []
            ones = 0
            hint_ok = True
            for r in range(K):
                ct0_r = _ntt_inv([(c_hat[j] * self.t0_hat[r][j]) % Q for j in range(N)])
                ct0_pm = [_mod_pm_q(c) for c in ct0_r]
                if any(abs(c) >= GAMMA2 for c in ct0_pm):
                    hint_ok = False
                    break
                h_r = [0] * N
                for j in range(N):
                    r_val = (w_minus_cs2[r][j] + ct0_r[j]) % Q
                    r1_orig = _decompose(r_val)[0]
                    v1_shifted = _decompose(w_minus_cs2[r][j])[0]
                    if r1_orig != v1_shifted:
                        h_r[j] = 1
                        ones += 1
                if ones > OMEGA:
                    hint_ok = False
                    break
                h.append(h_r)
            if not hint_ok:
                continue

            return c_tilde + _pack_z(z) + _hint_bit_pack(h)

    def sign(self, message: bytes, *, ctx: bytes = b"", rnd: bytes = b"\x00" * 32) -> bytes:
        m_prime = b"\x00" + bytes((len(ctx),)) + ctx + message
        mu = hashlib.shake_256(self.tr + m_prime).digest(64)
        return self.sign_mu(mu, rnd=rnd)
