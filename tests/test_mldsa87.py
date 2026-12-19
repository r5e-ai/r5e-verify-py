"""Unit tests for the independent pure-Python FIPS 204 ML-DSA-87 verifier."""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from pathlib import Path
from typing import Any, cast

from r5e_verify.mldsa87 import (
    BETA,
    GAMMA1,
    LAMBDA_BYTES,
    OMEGA,
    PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
    Z_BOUND,
    K,
    L,
    Q,
    _hint_bit_unpack,
    _ntt,
    _ntt_inv,
    is_admissible_mldsa87_public_key,
    verify_mldsa87,
    verify_mldsa87_mu,
)
from tests._mldsa87_test_signer import MlDsa87TestKey

VECTORS_ROOT = Path(
    os.environ.get(
        "R5E_PROVENANCE_VECTORS_DIR",
        str(Path(__file__).resolve().parent.parent.parent / "r5e-spec"),
    )
)


def _encode_z0_first_coeff(sig: bytearray, z_val: int) -> None:
    """Overwrite the first 20-bit coefficient of z[0] with `z_val`."""
    u = GAMMA1 - z_val
    sig[LAMBDA_BYTES] = u & 0xFF
    sig[LAMBDA_BYTES + 1] = (u >> 8) & 0xFF
    sig[LAMBDA_BYTES + 2] = (sig[LAMBDA_BYTES + 2] & 0xF0) | ((u >> 16) & 0x0F)


class MlDsa87VerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.key = MlDsa87TestKey.from_seed(bytes(range(32)))
        cls.msg = b"DSSEv1 45 application/vnd.r5e.provenance-evidence+json;v=2 2 {}"
        cls.sig = cls.key.sign(cls.msg)

    def test_constants_and_ntt_roundtrip(self) -> None:
        self.assertEqual(PUBLIC_KEY_BYTES, 2592)
        self.assertEqual(SIGNATURE_BYTES, 4627)
        self.assertEqual(Z_BOUND, GAMMA1 - BETA)
        for poly in (
            [0] * 256,
            [1] + [0] * 255,
            [Q - 1] * 256,
            [(i * 7919 + 17) % Q for i in range(256)],
        ):
            self.assertEqual(_ntt_inv(_ntt(poly)), poly)

    def test_valid_deterministic_hedged_and_external_mu(self) -> None:
        self.assertTrue(is_admissible_mldsa87_public_key(self.key.pk))
        self.assertTrue(verify_mldsa87(self.key.pk, self.msg, self.sig))

        # Hedged signing produces a different signature that also verifies.
        hedged = self.key.sign(self.msg, rnd=bytes([0x42]) * 32)
        self.assertNotEqual(hedged, self.sig)
        self.assertTrue(verify_mldsa87(self.key.pk, self.msg, hedged))

        # External-mu signing verifies against the original DSSEv1 PAE message M with ctx="".
        tr = hashlib.shake_256(self.key.pk).digest(64)
        mu = hashlib.shake_256(tr + b"\x00\x00" + self.msg).digest(64)
        ext_mu_sig = self.key.sign_mu(mu, rnd=bytes([0x99]) * 32)
        self.assertTrue(verify_mldsa87(self.key.pk, self.msg, ext_mu_sig))

        # Empty message and multi-KB message.
        for payload in (b"", b"X" * 4096):
            s = self.key.sign(payload)
            self.assertTrue(verify_mldsa87(self.key.pk, payload, s))

    def test_context_string_binding(self) -> None:
        sig_ctx = self.key.sign(self.msg, ctx=b"non-empty-ctx")
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, sig_ctx))
        self.assertTrue(verify_mldsa87(self.key.pk, self.msg, sig_ctx, ctx=b"non-empty-ctx"))
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, self.sig, ctx=b"x" * 256))

    def test_wrong_lengths_bit_flips_and_type_safety(self) -> None:
        self.assertFalse(is_admissible_mldsa87_public_key(b""))
        self.assertFalse(is_admissible_mldsa87_public_key(self.key.pk[:-1]))
        self.assertFalse(is_admissible_mldsa87_public_key(self.key.pk + b"\x00"))
        self.assertFalse(verify_mldsa87(self.key.pk[:-1], self.msg, self.sig))
        self.assertFalse(verify_mldsa87(self.key.pk + b"\x00", self.msg, self.sig))
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, self.sig[:-1]))
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, self.sig + b"\x00"))
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg + b"!", self.sig))

        # Single bit flip in c_tilde, z, and pk.
        for pos in (0, 31, LAMBDA_BYTES + 10, LAMBDA_BYTES + L * 640 - 1):
            mut = bytearray(self.sig)
            mut[pos] ^= 0x01
            self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bytes(mut)))

        mut_pk = bytearray(self.key.pk)
        mut_pk[40] ^= 0x01
        self.assertFalse(verify_mldsa87(bytes(mut_pk), self.msg, self.sig))

        # Non-bytes inputs fail closed without raising.
        bad_input = cast(Any, "bad")
        self.assertFalse(verify_mldsa87(bad_input, self.msg, self.sig))
        self.assertFalse(verify_mldsa87(self.key.pk, bad_input, self.sig))
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bad_input))
        self.assertFalse(verify_mldsa87_mu(bad_input, b"\x00" * 64, self.sig))
        self.assertFalse(verify_mldsa87_mu(self.key.pk, b"\x00" * 63, self.sig))
        self.assertFalse(verify_mldsa87_mu(self.key.pk, b"\x00" * 65, self.sig))
        self.assertFalse(verify_mldsa87_mu(self.key.pk, bad_input, self.sig))

    def test_z_infinity_norm_bounds(self) -> None:
        # Strict ||z||_inf < gamma1 - beta: exact +/- Z_BOUND and extremes MUST be rejected.
        for bad_z in (Z_BOUND, -Z_BOUND, GAMMA1, -(GAMMA1 - 1)):
            mut = bytearray(self.sig)
            _encode_z0_first_coeff(mut, bad_z)
            self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bytes(mut)))

    def test_strict_hint_canonicality_negatives(self) -> None:
        hint_off = LAMBDA_BYTES + L * 640

        # 1. Cumulative count exceeding omega (= 75)
        y = bytearray(OMEGA + K)
        y[OMEGA + K - 1] = OMEGA + 1
        self.assertIsNone(_hint_bit_unpack(bytes(y)))
        mut = bytearray(self.sig)
        mut[hint_off:] = y
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bytes(mut)))

        # 2. Non-monotonic cumulative counts (y[omega + 1] < y[omega + 0])
        y = bytearray(OMEGA + K)
        y[0] = 5
        y[OMEGA] = 1
        y[OMEGA + 1] = 0
        self.assertIsNone(_hint_bit_unpack(bytes(y)))

        # 3. Duplicate hint index within one polynomial
        y = bytearray(OMEGA + K)
        y[0] = 7
        y[1] = 7
        for i in range(K):
            y[OMEGA + i] = 2
        self.assertIsNone(_hint_bit_unpack(bytes(y)))
        mut = bytearray(self.sig)
        mut[hint_off:] = y
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bytes(mut)))

        # 4. Unsorted (decreasing) hint indices within one polynomial
        y = bytearray(OMEGA + K)
        y[0] = 10
        y[1] = 3
        for i in range(K):
            y[OMEGA + i] = 2
        self.assertIsNone(_hint_bit_unpack(bytes(y)))
        mut = bytearray(self.sig)
        mut[hint_off:] = y
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bytes(mut)))

        # 5. Non-zero unused trailing padding byte in y[index..omega-1]
        y = bytearray(OMEGA + K)
        y[0] = 4
        y[1] = 1  # unused padding byte MUST be 0
        for i in range(K):
            y[OMEGA + i] = 1
        self.assertIsNone(_hint_bit_unpack(bytes(y)))
        mut = bytearray(self.sig)
        mut[hint_off:] = y
        self.assertFalse(verify_mldsa87(self.key.pk, self.msg, bytes(mut)))

    def test_upstream_nist_acvp_ml_dsa_87_sigver_vectors(self) -> None:
        """Verify all 30 verbatim upstream NIST ACVP ML-DSA-87 sigVer vectors (FIPS 204)."""
        acvp_path = VECTORS_ROOT / "vectors" / "nist-acvp-ml-dsa-87-sigver.json"
        self.assertTrue(acvp_path.is_file(), f"missing {acvp_path}")
        doc = json.loads(acvp_path.read_text("utf-8"))
        self.assertEqual(doc["algorithm"], "ML-DSA")
        self.assertEqual(doc["mode"], "sigVer")
        self.assertEqual(doc["revision"], "FIPS204")
        self.assertEqual(doc["parameterSet"], "ML-DSA-87")
        self.assertEqual(doc["provenance"]["release"], "RELEASE/v1.1.0.44")
        self.assertEqual(
            doc["provenance"]["commit"],
            "c719d09ba78c58c8a2083f0967c23fafb2e088bc",
        )

        total = 0
        expected_pass = 0
        expected_fail = 0
        for group in doc["testGroups"]:
            tg_id = group["tgId"]
            ext_mu = group["externalMu"]
            sig_iface = group["signatureInterface"]
            for tc in group["tests"]:
                tc_id = tc["tcId"]
                total += 1
                expected = bool(tc["testPassed"])
                if expected:
                    expected_pass += 1
                else:
                    expected_fail += 1
                with self.subTest(tgId=tg_id, tcId=tc_id, expected=expected):
                    pk = bytes.fromhex(tc["pk"])
                    sig = bytes.fromhex(tc["signature"])
                    if ext_mu:
                        self.assertEqual(sig_iface, "internal")
                        mu = bytes.fromhex(tc["mu"])
                        actual = verify_mldsa87_mu(pk, mu, sig)
                    else:
                        self.assertEqual(sig_iface, "external")
                        self.assertEqual(group["preHash"], "pure")
                        msg = bytes.fromhex(tc["message"])
                        ctx = bytes.fromhex(tc.get("context", ""))
                        actual = verify_mldsa87(pk, msg, sig, ctx)
                    self.assertEqual(
                        actual,
                        expected,
                        f"ACVP tgId={tg_id} tcId={tc_id} ({tc.get('reason', '')})",
                    )

        self.assertEqual(total, 30)
        self.assertEqual(expected_pass, 6)
        self.assertEqual(expected_fail, 24)

    def test_upstream_wycheproof_ml_dsa_87_verify_vectors(self) -> None:
        """Verify all 42 verbatim upstream C2SP Wycheproof ML-DSA-87 verify vectors."""
        wp_path = VECTORS_ROOT / "vectors" / "wycheproof-ml-dsa-87-verify.json"
        self.assertTrue(wp_path.is_file(), f"missing {wp_path}")
        doc = json.loads(wp_path.read_text("utf-8"))
        self.assertEqual(
            doc["provenance"]["commit"],
            "20b256949ea8f21a11375619b1825027ca0668bd",
        )
        total = 0
        expected_valid = 0
        expected_invalid = 0
        for group in doc["testGroups"]:
            grp_pk = (
                bytes.fromhex(group["publicKey"])
                if isinstance(group.get("publicKey"), str)
                else None
            )
            for tc in group["tests"]:
                tc_id = tc["tcId"]
                total += 1
                expected = tc["result"] == "valid"
                if expected:
                    expected_valid += 1
                else:
                    expected_invalid += 1
                with self.subTest(tcId=tc_id, expected=expected):
                    pk = bytes.fromhex(tc["publicKey"]) if "publicKey" in tc else grp_pk
                    assert pk is not None
                    msg = bytes.fromhex(tc["msg"])
                    sig = bytes.fromhex(tc["sig"])
                    ctx = bytes.fromhex(tc.get("ctx", ""))
                    actual = verify_mldsa87(pk, msg, sig, ctx)
                    self.assertEqual(
                        actual,
                        expected,
                        f"Wycheproof tcId={tc_id} ({tc.get('comment', '')})",
                    )

        self.assertEqual(total, 42)
        self.assertEqual(expected_valid, 14)
        self.assertEqual(expected_invalid, 28)


if __name__ == "__main__":
    unittest.main()
