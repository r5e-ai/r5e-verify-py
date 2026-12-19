"""Comprehensive unit tests for ratified Amendment A12 (`r5e.suite/cnsa2-v1`)."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import re
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from r5e_verify._linear_regex import compile_linear_regex
from r5e_verify.cli import main as cli_main
from r5e_verify.provenance import (
    BADGE_KIND,
    CHAIN_STARTED_KIND,
    CHECKPOINT_KIND,
    CNSA2_V1_SUITE,
    DEFINITION_PUBLISHED_KIND,
    DEPLOYMENT_KIND,
    DSSE_PAYLOAD_TYPE,
    ENDORSEMENT_KIND,
    EPOCH_SEAL_KIND,
    LEGACY_V2_SHA256_SUITE,
    P384_N,
    PROVENANCE_EPOCH_FORMAT,
    PROVENANCE_EXPORT_FORMAT,
    REVOCATION_KIND,
    ROOT_CHANGE_APPROVAL_KIND,
    ROOTS_CHANGED_KIND,
    SUITE_CNSA2_V1,
    ProvenanceInputError,
    bytes_ref,
    canonical_json_bytes,
    compute_key_id,
    dsse_pae,
    evidence_ref,
    is_admissible_public_key,
    merkle_root_for_events,
    report_exit_code,
    validate_body_against_schema,
    validate_wire_schema,
    verify_merkle_inclusion,
    verify_provenance_bundle,
    verify_signature,
)
from tests._mldsa87_test_signer import MlDsa87TestKey

BUNDLED_ROOT = Path(__file__).resolve().parent.parent / "r5e_verify" / "provenance_data"
OBS_KIND = "provenance.r5e.io/v2/Observation"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class MlDsa87Signer:
    def __init__(self, seed_id: int) -> None:
        seed = hashlib.sha256(f"a12-mldsa87-test-seed-{seed_id}".encode("ascii")).digest()
        self.key = MlDsa87TestKey.from_seed(seed)
        self.pub = self.key.pk
        self.alg = "ml-dsa-87"
        kid = compute_key_id("ml-dsa-87", self.pub)
        assert kid is not None
        self.keyid = kid

    def key_entry(self) -> dict[str, Any]:
        return {"keyid": self.keyid, "algorithm": "ml-dsa-87", "bytes": _b64(self.pub)}

    def pub_obj(self) -> dict[str, str]:
        return {"algorithm": "ml-dsa-87", "bytes": _b64(self.pub)}

    def sign(self, message: bytes, *, external_mu: bool = False) -> bytes:
        if external_mu:
            tr = hashlib.shake_256(self.pub).digest(64)
            mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
            return self.key.sign_mu(mu, rnd=bytes([0x33]) * 32)
        return self.key.sign(message)


class Es384Signer:
    def __init__(self, private_value: int) -> None:
        self.alg = "es384"
        self.priv = ec.derive_private_key(private_value, ec.SECP384R1())
        self.pub = self.priv.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        kid = compute_key_id("es384", self.pub)
        assert kid is not None
        self.keyid = kid

    def key_entry(self) -> dict[str, Any]:
        return {"keyid": self.keyid, "algorithm": "es384", "bytes": _b64(self.pub)}

    def pub_obj(self) -> dict[str, str]:
        return {"algorithm": "es384", "bytes": _b64(self.pub)}

    def sign(self, message: bytes, *, high_s: bool = False) -> bytes:
        der = self.priv.sign(message, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der)
        if high_s:
            if s <= P384_N // 2:
                s = P384_N - s
        else:
            if s > P384_N // 2:
                s = P384_N - s
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")


class _DroppedEd25519Signer:
    """Test helper producing `key:ed25519:sha384:...` to test Layer 1 dropped-alg rejection."""

    def __init__(self, seed_byte: int = 1) -> None:
        self.priv = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)
        self.pub = self.priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.alg = "ed25519"
        digest = hashlib.sha384(b"\x07ed25519" + self.pub).hexdigest()
        self.keyid = f"key:ed25519:sha384:{digest}"

    def key_entry(self) -> dict[str, Any]:
        return {"keyid": self.keyid, "algorithm": "ed25519", "bytes": _b64(self.pub)}

    def sign(self, message: bytes) -> bytes:
        return self.priv.sign(message)


class _Cnsa2Builder:
    """Builds self-contained `r5e.suite/cnsa2-v1` bundles using bundled SHA-384 definitions."""

    def __init__(self, deployment: str = "acme") -> None:
        self.deployment = deployment
        self.start_stream = f"urn:r5e:stream:{deployment}:start"
        self.defs_index: dict[str, str] = json.loads(
            (BUNDLED_ROOT / "definitions" / "index.json").read_text("utf-8")
        )
        self.blobs: list[dict[str, Any]] = []
        self.keys: list[dict[str, Any]] = []
        self.records: list[dict[str, Any]] = []
        self.seals: list[str] = []
        self.proofs: list[dict[str, Any]] = []
        self.omissions: list[dict[str, Any]] = []
        self.checkpoints: list[str] = []
        self._key_ids: set[str] = set()
        self._stream_state: dict[str, tuple[int, str | None]] = {}
        self._seal_prev: dict[str, str | None] = {}
        self.policy_ref = self.add_blob(b"cnsa2-policy-v1")
        self.profile_ref: str = ""

    def add_key(self, signer: Any) -> Any:
        if signer.keyid not in self._key_ids:
            self._key_ids.add(signer.keyid)
            self.keys.append(signer.key_entry())
        return signer

    def add_blob(self, raw: bytes) -> str:
        ref = bytes_ref(raw)
        if not any(b["ref"] == ref for b in self.blobs):
            self.blobs.append({"ref": ref, "base64": _b64(raw)})
        return ref

    def add_json_blob(self, obj: dict[str, Any]) -> str:
        return self.add_blob(canonical_json_bytes(obj))

    def finalize_profile(
        self,
        *,
        issuer_keys: list[str],
        sealer_keys: list[str] | None = None,
    ) -> str:
        profile = {
            "format": "r5e.capture-profile/v2",
            "schemas": dict(self.defs_index),
            "authority": {
                "bindings": [
                    {
                        "streamPrefix": "urn:r5e:stream:",
                        "actorPrefixes": ["urn:r5e:actor:"],
                        "issuerKeys": list(dict.fromkeys(issuer_keys)),
                        "sealerKeys": list(dict.fromkeys(sealer_keys or [])),
                    }
                ],
                "checkpointKeys": [],
            },
            "durability": {
                "failureDomain": "local",
                "requiredPayloads": "submitted",
                "onFailure": "refuse",
            },
            "policyRequiredKinds": [],
            "deploymentPolicyRef": self.policy_ref,
        }
        self.profile_ref = self.add_json_blob(profile)
        return self.profile_ref

    def add_record(
        self,
        *,
        kind_path: str,
        signers: list[Any],
        stream: str,
        body: dict[str, Any],
        captured_at: str = "2026-12-03T12:00:00Z",
        actor: str = "urn:r5e:actor:service",
        seq: int | None = None,
        previous: str | None = None,
        external_mu: bool = False,
    ) -> str:
        for s in signers:
            self.add_key(s)
        api_ver, kind = kind_path.rsplit("/", 1)
        if seq is None:
            prev_seq, prev_ref = self._stream_state.get(stream, (0, None))
            seq = prev_seq + 1
            if previous is None:
                previous = prev_ref
        payload: dict[str, Any] = {
            "apiVersion": api_ver,
            "kind": kind,
            "schemaRef": self.defs_index[kind_path],
            "profileRef": self.profile_ref,
            "issuer": signers[0].keyid,
            "actor": actor,
            "stream": stream,
            "seq": seq,
            "previous": previous,
            "capturedAt": captured_at,
            "body": body,
        }
        raw = canonical_json_bytes(payload)
        msg = dsse_pae(DSSE_PAYLOAD_TYPE, raw)
        sigs: list[dict[str, str]] = []
        for s in signers:
            sig_bytes = (
                s.sign(msg, external_mu=external_mu)
                if isinstance(s, MlDsa87Signer)
                else s.sign(msg)
            )
            sigs.append({"keyid": s.keyid, "sig": _b64(sig_bytes)})
        ref = evidence_ref(raw)
        self.records.append(
            {
                "ref": ref,
                "envelope": {
                    "payloadType": DSSE_PAYLOAD_TYPE,
                    "payload": _b64(raw),
                    "signatures": sigs,
                },
            }
        )
        self._stream_state[stream] = (seq, ref)
        return ref

    def add_publication(
        self,
        publisher: MlDsa87Signer,
        captured_at: str = "2026-12-03T10:00:00Z",
    ) -> tuple[str, list[dict[str, str]]]:
        defs_list = [
            {"kind": k, "definition": d} for k, d in sorted(self.defs_index.items())
        ]
        pub_ref = self.add_record(
            kind_path=DEFINITION_PUBLISHED_KIND,
            signers=[publisher],
            stream=f"urn:r5e:stream:{self.deployment}:publications",
            body={"definitions": defs_list},
            captured_at=captured_at,
        )
        return pub_ref, defs_list

    def add_start_genesis(
        self,
        *,
        publisher: MlDsa87Signer,
        bootstrap: MlDsa87Signer,
        roots: list[Any],
        claimed_by: Any,
        threshold: int,
        custodians: list[dict[str, str]] | None = None,
        recovery_keys: list[str] | None = None,
        suite: str | None = SUITE_CNSA2_V1,
        cs_time: str = "2026-12-03T10:01:00Z",
        dep_time: str = "2026-12-03T10:02:00Z",
    ) -> tuple[str, str, str]:
        pub_ref, defs_list = self.add_publication(publisher)
        cs_body: dict[str, Any] = {
            "deployment": self.deployment,
            "bootstrap": bootstrap.keyid,
            "bootstrapKey": bootstrap.pub_obj(),
            "publication": pub_ref,
            "publisher": publisher.keyid,
            "definitions": defs_list,
        }
        if suite is not None:
            cs_body["suite"] = suite
        cs_ref = self.add_record(
            kind_path=CHAIN_STARTED_KIND,
            signers=[bootstrap],
            stream=self.start_stream,
            body=cs_body,
            captured_at=cs_time,
        )
        dep_body: dict[str, Any] = {
            "accepts": cs_ref,
            "bootstrap": bootstrap.keyid,
            "claimedBy": claimed_by.keyid,
            "roots": [
                {"key": r.keyid, "publicKey": r.pub_obj(), "holder": "person"} for r in roots
            ],
            "threshold": threshold,
        }
        if custodians:
            dep_body["custodians"] = custodians
        if recovery_keys:
            dep_body["recoveryKeys"] = recovery_keys
        dep_ref = self.add_record(
            kind_path=DEPLOYMENT_KIND,
            signers=[bootstrap, claimed_by],
            stream=self.start_stream,
            body=dep_body,
            captured_at=dep_time,
        )
        return pub_ref, cs_ref, dep_ref

    def add_epoch_seal(
        self,
        *,
        sealer: MlDsa87Signer,
        sealed_stream: str,
        events: list[str],
        first_seq: int = 1,
        captured_at: str = "2026-12-03T12:05:00Z",
    ) -> str:
        manifest = {"format": PROVENANCE_EPOCH_FORMAT, "events": events}
        manifest_ref = self.add_json_blob(manifest)
        root_digest = merkle_root_for_events(events)
        body: dict[str, Any] = {
            "stream": sealed_stream,
            "firstSeq": first_seq,
            "lastSeq": first_seq + len(events) - 1,
            "root": root_digest,
            "manifestRef": manifest_ref,
        }
        prev_seal = self._seal_prev.get(sealed_stream)
        if prev_seal is not None:
            body["previousSeal"] = prev_seal
        seal_ref = self.add_record(
            kind_path=EPOCH_SEAL_KIND,
            signers=[sealer],
            stream=f"urn:r5e:stream:{self.deployment}:seals",
            body=body,
            captured_at=captured_at,
        )
        self._seal_prev[sealed_stream] = seal_ref
        self.seals.append(seal_ref)
        return seal_ref

    def bundle(self) -> dict[str, Any]:
        return {
            "format": PROVENANCE_EXPORT_FORMAT,
            "scope": {"query": {"kind": "test"}, "at": []},
            "records": self.records,
            "blobs": self.blobs,
            "keys": self.keys,
            "seals": self.seals,
            "checkpoints": self.checkpoints,
            "proofs": self.proofs,
            "publicationProofs": [],
            "omissions": self.omissions,
        }


def _find(rep: dict[str, Any], *, subject: str, check: str) -> dict[str, Any]:
    matches = [
        f for f in rep["findings"] if f["subject"] == subject and f["check"] == check
    ]
    assert len(matches) == 1, f"expected 1 finding for ({subject}, {check}), got {matches}"
    return matches[0]


def _find_all(rep: dict[str, Any], *, subject: str, check: str) -> list[dict[str, Any]]:
    return [f for f in rep["findings"] if f["subject"] == subject and f["check"] == check]


class A12PrimitivesTests(unittest.TestCase):
    def test_default_suite_is_cnsa2_sha384_and_rejects_classical_256(self) -> None:
        self.assertEqual(CNSA2_V1_SUITE.name, SUITE_CNSA2_V1)
        b_ref = bytes_ref(b"abc")
        self.assertTrue(b_ref.startswith("bytes:sha384:"))
        self.assertEqual(len(b_ref), len("bytes:sha384:") + 96)

        e_ref = evidence_ref(b"{}")
        self.assertTrue(e_ref.startswith("evidence:sha384:"))
        self.assertEqual(len(e_ref), len("evidence:sha384:") + 96)

        mldsa = MlDsa87Signer(1)
        es384 = Es384Signer(11)
        ed = _DroppedEd25519Signer(1)
        self.assertTrue(is_admissible_public_key("ml-dsa-87", mldsa.pub))
        self.assertTrue(is_admissible_public_key("es384", es384.pub))
        self.assertFalse(is_admissible_public_key("ed25519", ed.pub))
        self.assertIsNone(compute_key_id("ed25519", ed.pub))
        self.assertFalse(verify_signature("ed25519", ed.pub, ed.sign(b"m"), b"m"))

        # SHA-384 RFC 9162 Merkle root & inclusion proof
        r1 = evidence_ref(b'{"a":1}')
        r2 = evidence_ref(b'{"a":2}')
        root = merkle_root_for_events([r1, r2])
        self.assertTrue(root.startswith("sha384:"))
        self.assertEqual(len(root), len("sha384:") + 96)
        leaf2 = hashlib.sha384(b"\x00" + bytes.fromhex(r2[len("evidence:sha384:") :])).hexdigest()
        self.assertTrue(verify_merkle_inclusion(r1, 0, 2, [f"sha384:{leaf2}"], root))
        self.assertFalse(verify_merkle_inclusion(r1, 0, 2, [f"sha256:{'0' * 64}"], root))


class A12RatifiedRulesTests(unittest.TestCase):
    def _require_sha384_bundled_defs(self) -> None:
        index = json.loads((BUNDLED_ROOT / "definitions" / "index.json").read_text("utf-8"))
        sample = next(iter(index.values()))
        if not sample.startswith("bytes:sha384:"):
            self.skipTest("bundled definitions not yet synced to A12 SHA-384")

    def test_hybrid_genesis_quorum_l0_external_mu_and_delegated_operator_revocation(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(10)
        boot = MlDsa87Signer(11)
        r_pqc = MlDsa87Signer(12)
        r_hw = Es384Signer(13)
        sealer = MlDsa87Signer(14)
        operator = MlDsa87Signer(15)
        gateway = MlDsa87Signer(16)

        for rev_after_seal in (True, False):
            with self.subTest(rev_after_seal=rev_after_seal):
                b = _Cnsa2Builder("dev-rehearsal")
                b.finalize_profile(
                    issuer_keys=[
                        pub.keyid,
                        boot.keyid,
                        r_pqc.keyid,
                        r_hw.keyid,
                        sealer.keyid,
                        operator.keyid,
                        gateway.keyid,
                    ],
                    sealer_keys=[sealer.keyid],
                )
                _, cs_ref, dep_ref = b.add_start_genesis(
                    publisher=pub,
                    bootstrap=boot,
                    roots=[r_pqc, r_hw],
                    claimed_by=r_pqc,
                    threshold=2,
                )
                # L0: roots [quorum] -> S (EpochSeal only)
                l0_s = b.add_record(
                    kind_path=ENDORSEMENT_KIND,
                    signers=[r_pqc, r_hw],
                    stream="urn:r5e:stream:dev-rehearsal:grants",
                    body={
                        "subject": sealer.keyid,
                        "kinds": [EPOCH_SEAL_KIND],
                        "mayEndorse": False,
                        "notBefore": "2026-12-03T10:00:00Z",
                        "notAfter": "2027-12-03T10:00:00Z",
                    },
                    captured_at="2026-12-03T10:05:00Z",
                )
                # L0: roots [quorum] -> O (mayEndorse=True, Observation ONLY, excluding EpochSeal)
                l0_o = b.add_record(
                    kind_path=ENDORSEMENT_KIND,
                    signers=[r_pqc, r_hw],
                    stream="urn:r5e:stream:dev-rehearsal:grants",
                    body={
                        "subject": operator.keyid,
                        "kinds": [OBS_KIND],
                        "mayEndorse": True,
                        "notBefore": "2026-12-03T10:00:00Z",
                        "notAfter": "2027-12-03T10:00:00Z",
                    },
                    captured_at="2026-12-03T10:06:00Z",
                )
                # O -> G (1 ml-dsa-87 sig)
                l1_g = b.add_record(
                    kind_path=ENDORSEMENT_KIND,
                    signers=[operator],
                    stream="urn:r5e:stream:dev-rehearsal:grants",
                    body={
                        "parent": l0_o,
                        "subject": gateway.keyid,
                        "kinds": [OBS_KIND],
                        "mayEndorse": False,
                        "notBefore": "2026-12-03T10:00:00Z",
                        "notAfter": "2027-12-03T10:00:00Z",
                    },
                    captured_at="2026-12-03T10:07:00Z",
                )
                # G signs workload Observation using external-mu ML-DSA-87!
                obs_blob = b.add_blob(b"external-mu cnsa2 payload")
                obs_ref = b.add_record(
                    kind_path=OBS_KIND,
                    signers=[gateway],
                    stream="urn:r5e:stream:dev-rehearsal:work",
                    body={"topic": "cnsa2.external_mu", "contentRefs": [obs_blob]},
                    captured_at="2026-12-03T11:00:00Z",
                    external_mu=True,
                )
                # S seals work stream at s = 11:05:00Z
                seal_ref = b.add_epoch_seal(
                    sealer=sealer,
                    sealed_stream="urn:r5e:stream:dev-rehearsal:work",
                    events=[obs_ref],
                    first_seq=1,
                    captured_at="2026-12-03T11:05:00Z",
                )
                # O revokes O -> G alone with 1 ml-dsa-87 sig at e
                rev_time = "2026-12-03T11:10:00Z" if rev_after_seal else "2026-12-03T10:50:00Z"
                rev_ref = b.add_record(
                    kind_path=REVOCATION_KIND,
                    signers=[operator],
                    stream="urn:r5e:stream:dev-rehearsal:revocations",
                    body={"target": l1_g, "reason": "operator-shutoff"},
                    captured_at=rev_time,
                )

                rep = verify_provenance_bundle(
                    b.bundle(),
                    trusted_chain=dep_ref,
                    trusted_publishers=[f"{pub.keyid}=r5e.io"],
                )
                self.assertEqual(_find(rep, subject=cs_ref, check="suite")["result"], "ok")
                self.assertEqual(_find(rep, subject=dep_ref, check="start")["result"], "ok")
                self.assertEqual(_find(rep, subject=l0_s, check="authority")["result"], "ok")
                self.assertEqual(_find(rep, subject=l0_o, check="authority")["result"], "ok")
                self.assertEqual(_find(rep, subject=rev_ref, check="authority")["result"], "ok")
                # Sealer stays qualifying and epoch stays ok in BOTH e < s and e > s!
                self.assertEqual(_find(rep, subject=seal_ref, check="authority")["result"], "ok")
                self.assertEqual(_find(rep, subject=seal_ref, check="epoch")["result"], "ok")

                obs_auth = _find(rep, subject=obs_ref, check="authority")
                if rev_after_seal:
                    self.assertEqual(obs_auth["result"], "ok")
                    self.assertEqual(rep["summary"]["failed"], 0)
                    self.assertEqual(rep["summary"]["incomplete"], 0)
                else:
                    self.assertEqual(obs_auth["result"], "failed")
                    self.assertEqual(obs_auth["code"], "ended")
                    self.assertEqual(obs_auth["about"], rev_ref)

    def test_missing_and_unsupported_suite_revision_fail_layer1(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(20)
        boot = MlDsa87Signer(21)
        root = MlDsa87Signer(22)
        for suite_val, expected_code, expected_about in (
            (None, "missing_suite_revision", None),
            ("r5e.suite/unknown-v99", "unsupported_suite_revision", "r5e.suite/unknown-v99"),
        ):
            with self.subTest(suite_val=suite_val):
                b = _Cnsa2Builder("suite-test")
                b.finalize_profile(issuer_keys=[pub.keyid, boot.keyid, root.keyid])
                _, cs_ref, dep_ref = b.add_start_genesis(
                    publisher=pub,
                    bootstrap=boot,
                    roots=[root],
                    claimed_by=root,
                    threshold=1,
                    suite=suite_val,
                )
                rep = verify_provenance_bundle(
                    b.bundle(),
                    trusted_chain=dep_ref,
                    trusted_publishers=[f"{pub.keyid}=r5e.io"],
                )
                sf = _find(rep, subject=cs_ref, check="suite")
                self.assertEqual(sf["layer"], 1)
                self.assertEqual(sf["result"], "failed")
                self.assertEqual(sf["code"], expected_code)
                self.assertEqual(sf["about"], expected_about)
                self.assertEqual(_find(rep, subject=cs_ref, check="start")["code"], "invalid_start_record")

    def test_pq_root_quorum_invariant_at_deployment_quorum_and_recovery(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(30)
        boot = MlDsa87Signer(31)
        r_pqc = MlDsa87Signer(32)
        r_hw = Es384Signer(33)
        rec_key = MlDsa87Signer(34)
        cust = MlDsa87Signer(35)

        # 1. Deployment violating count(es384) < threshold (1 es384 with threshold 1)
        b1 = _Cnsa2Builder("pq-inv-dep")
        b1.finalize_profile(issuer_keys=[pub.keyid, boot.keyid, r_pqc.keyid, r_hw.keyid])
        _, _, dep1 = b1.add_start_genesis(
            publisher=pub,
            bootstrap=boot,
            roots=[r_pqc, r_hw],
            claimed_by=r_pqc,
            threshold=1,
        )
        rep1 = verify_provenance_bundle(
            b1.bundle(), trusted_chain=dep1, trusted_publishers=[f"{pub.keyid}=r5e.io"]
        )
        self.assertEqual(
            _find(rep1, subject=dep1, check="start")["code"], "insufficient_pq_root_quorum"
        )

        # 2. Recovery RootsChanged violating count(es384) < threshold
        b2 = _Cnsa2Builder("pq-inv-rec")
        b2.finalize_profile(
            issuer_keys=[pub.keyid, boot.keyid, r_pqc.keyid, r_hw.keyid, rec_key.keyid]
        )
        _, _, dep2 = b2.add_start_genesis(
            publisher=pub,
            bootstrap=boot,
            roots=[r_pqc, r_hw],
            claimed_by=r_pqc,
            threshold=2,
            recovery_keys=[rec_key.keyid],
        )
        rc_rec = b2.add_record(
            kind_path=ROOTS_CHANGED_KIND,
            signers=[rec_key],
            stream=b2.start_stream,
            body={
                "chain": dep2,
                "replaces": dep2,
                "authorization": "recovery",
                "signer": rec_key.keyid,
                "signerKey": rec_key.pub_obj(),
                "roots": [
                    {"key": r_pqc.keyid, "publicKey": r_pqc.pub_obj(), "holder": "person"},
                    {"key": r_hw.keyid, "publicKey": r_hw.pub_obj(), "holder": "person"},
                ],
                "threshold": 1,
            },
            captured_at="2026-12-03T11:00:00Z",
        )
        rep2 = verify_provenance_bundle(
            b2.bundle(), trusted_chain=dep2, trusted_publishers=[f"{pub.keyid}=r5e.io"]
        )
        self.assertEqual(
            _find(rep2, subject=rc_rec, check="start")["code"], "insufficient_pq_root_quorum"
        )

        # 3. Quorum RootsChanged violating count(es384) < threshold
        b3 = _Cnsa2Builder("pq-inv-quorum")
        b3.finalize_profile(
            issuer_keys=[pub.keyid, boot.keyid, r_pqc.keyid, r_hw.keyid, cust.keyid]
        )
        _, _, dep3 = b3.add_start_genesis(
            publisher=pub,
            bootstrap=boot,
            roots=[r_pqc, r_hw],
            claimed_by=r_pqc,
            threshold=2,
            custodians=[{"identity": "urn:r5e:person:alice", "key": cust.keyid}],
        )
        rc_q = b3.add_record(
            kind_path=ROOTS_CHANGED_KIND,
            signers=[r_pqc],
            stream=b3.start_stream,
            body={
                "chain": dep3,
                "replaces": dep3,
                "authorization": "quorum",
                "signer": r_pqc.keyid,
                "signerKey": r_pqc.pub_obj(),
                "roots": [
                    {"key": r_pqc.keyid, "publicKey": r_pqc.pub_obj(), "holder": "person"},
                    {"key": r_hw.keyid, "publicKey": r_hw.pub_obj(), "holder": "person"},
                ],
                "threshold": 1,
            },
            captured_at="2026-12-03T11:00:00Z",
        )
        rep3 = verify_provenance_bundle(
            b3.bundle(), trusted_chain=dep3, trusted_publishers=[f"{pub.keyid}=r5e.io"]
        )
        self.assertEqual(
            _find(rep3, subject=rc_q, check="start")["code"], "insufficient_pq_root_quorum"
        )

    def test_r1_quorum_stray_cosigner_and_threshold_only_supersession(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(40)
        boot = MlDsa87Signer(41)
        r1 = MlDsa87Signer(42)
        r2 = MlDsa87Signer(43)
        c1 = MlDsa87Signer(44)
        sealer = MlDsa87Signer(45)
        worker = MlDsa87Signer(46)
        stranger = MlDsa87Signer(47)

        b = _Cnsa2Builder("thr-change")
        b.finalize_profile(
            issuer_keys=[
                pub.keyid,
                boot.keyid,
                r1.keyid,
                r2.keyid,
                c1.keyid,
                sealer.keyid,
                worker.keyid,
                stranger.keyid,
            ],
            sealer_keys=[sealer.keyid],
        )
        _, _, dep = b.add_start_genesis(
            publisher=pub,
            bootstrap=boot,
            roots=[r1, r2],
            claimed_by=r1,
            threshold=1,
            custodians=[{"identity": "urn:r5e:person:c1", "key": c1.keyid}],
        )
        # Under R_2 (threshold=1): r1 alone issues L0_sealed (sealed < S_3) and L0_unsealed (unsealed < S_3)
        l0_sealer_old = b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[r1],
            stream="urn:r5e:stream:thr-change:grants",
            body={
                "subject": sealer.keyid,
                "kinds": [EPOCH_SEAL_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
            },
            captured_at="2026-12-03T10:10:00Z",
        )
        l0_sealed = b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[r1],
            stream="urn:r5e:stream:thr-change:grants",
            body={
                "subject": worker.keyid,
                "kinds": [OBS_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
            },
            captured_at="2026-12-03T10:11:00Z",
        )
        # Seal grants stream (seq 1..2) BEFORE S_3 (at 10:20:00Z < 11:00:00Z)
        b.add_epoch_seal(
            sealer=sealer,
            sealed_stream="urn:r5e:stream:thr-change:grants",
            events=[l0_sealer_old, l0_sealed],
            first_seq=1,
            captured_at="2026-12-03T10:20:00Z",
        )
        # Unsealed L0 dated BEFORE S_3
        l0_unsealed = b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[r1],
            stream="urn:r5e:stream:thr-change:grants-unsealed",
            body={
                "subject": worker.keyid,
                "kinds": [OBS_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
            },
            captured_at="2026-12-03T10:25:00Z",
        )
        # S_3 at 11:00:00Z: SAME roots [r1, r2], threshold raised 1 -> 2!
        s3 = b.add_record(
            kind_path=ROOTS_CHANGED_KIND,
            signers=[r1],
            stream=b.start_stream,
            body={
                "chain": dep,
                "replaces": dep,
                "authorization": "quorum",
                "signer": r1.keyid,
                "signerKey": r1.pub_obj(),
                "roots": [
                    {"key": r1.keyid, "publicKey": r1.pub_obj(), "holder": "person"},
                    {"key": r2.keyid, "publicKey": r2.pub_obj(), "holder": "person"},
                ],
                "threshold": 2,
                "custodians": [{"identity": "urn:r5e:person:c1", "key": c1.keyid}],
            },
            captured_at="2026-12-03T11:00:00Z",
        )
        b.add_record(
            kind_path=ROOT_CHANGE_APPROVAL_KIND,
            signers=[r1, c1],
            stream="urn:r5e:stream:thr-change:app-1",
            body={
                "change": s3,
                "root": r1.keyid,
                "custodian": "urn:r5e:person:c1",
                "custodianKey": c1.keyid,
                "custodianPublicKey": c1.pub_obj(),
            },
            captured_at="2026-12-03T11:00:01Z",
        )
        # Under R_3 (threshold=2), both r1 & r2 vouch for sealer so pre-change seal qualifies (A6 §4.4)
        b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[r1, r2],
            stream="urn:r5e:stream:thr-change:grants",
            body={
                "subject": sealer.keyid,
                "kinds": [EPOCH_SEAL_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T11:05:00Z",
                "notAfter": "2027-12-03T11:05:00Z",
            },
            captured_at="2026-12-03T11:05:00Z",
        )
        # Under R_3 (threshold=2), L0 with stray non-member co-signer MUST fail with no_standing
        l0_stray = b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[r1, r2, stranger],
            stream="urn:r5e:stream:thr-change:grants",
            body={
                "subject": worker.keyid,
                "kinds": [OBS_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T11:10:00Z",
                "notAfter": "2027-12-03T11:10:00Z",
            },
            captured_at="2026-12-03T11:10:00Z",
        )
        # Under R_3 (threshold=2), direct solo-root revocation dated >= S_3 -> ended (or quorum_not_met if R_2 not matching)
        rev_solo = b.add_record(
            kind_path=REVOCATION_KIND,
            signers=[r1],
            stream="urn:r5e:stream:thr-change:revs",
            body={"target": l0_sealed, "reason": "solo-attempt"},
            captured_at="2026-12-03T11:15:00Z",
        )
        # Under R_3 (threshold=2), direct root revocation with stray co-signer -> no_standing about stranger
        rev_stray = b.add_record(
            kind_path=REVOCATION_KIND,
            signers=[r1, r2, stranger],
            stream="urn:r5e:stream:thr-change:revs",
            body={"target": l0_sealed, "reason": "stray-attempt"},
            captured_at="2026-12-03T11:16:00Z",
        )

        rep = verify_provenance_bundle(
            b.bundle(), trusted_chain=dep, trusted_publishers=[f"{pub.keyid}=r5e.io"]
        )
        self.assertEqual(_find(rep, subject=s3, check="start")["result"], "ok")
        self.assertEqual(_find(rep, subject=l0_sealed, check="authority")["result"], "ok")
        f_unsealed = _find(rep, subject=l0_unsealed, check="authority")
        self.assertEqual(f_unsealed["result"], "incomplete")
        self.assertEqual(f_unsealed["code"], "time_rests_on_the_signer")
        self.assertEqual(f_unsealed["about"], s3)
        f_stray = _find(rep, subject=l0_stray, check="authority")
        self.assertEqual(f_stray["result"], "failed")
        self.assertEqual(f_stray["code"], "no_standing")
        self.assertEqual(f_stray["about"], stranger.keyid)
        f_rev_solo = _find(rep, subject=rev_solo, check="authority")
        self.assertEqual(f_rev_solo["result"], "failed")
        self.assertEqual(f_rev_solo["code"], "ended")
        self.assertEqual(f_rev_solo["about"], s3)
        f_rev_stray = _find(rep, subject=rev_stray, check="authority")
        self.assertEqual(f_rev_stray["result"], "failed")
        self.assertEqual(f_rev_stray["code"], "no_standing")
        self.assertEqual(f_rev_stray["about"], stranger.keyid)

    def test_dropped_alg_es384_wrong_roles_and_cross_suite_citation(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(50)
        es384 = Es384Signer(51)
        ed = _DroppedEd25519Signer(52)
        mldsa = MlDsa87Signer(53)

        b = _Cnsa2Builder("roles-cite")
        b.finalize_profile(
            issuer_keys=[pub.keyid, es384.keyid, ed.keyid, mldsa.keyid],
            sealer_keys=[mldsa.keyid],
        )
        # 1. Dropped ed25519 signing Observation -> Layer 1 unsupported_algorithm, Layer 2 body ok!
        obs_blob = b.add_blob(b"role test payload")
        rec_ed = b.add_record(
            kind_path=OBS_KIND,
            signers=[ed],
            stream="urn:r5e:stream:roles-cite:ed",
            body={"topic": "role.ed25519", "contentRefs": [obs_blob]},
        )
        # 2. es384 signing Observation -> Layer 1 algorithm_not_allowed_for_role
        rec_es_obs = b.add_record(
            kind_path=OBS_KIND,
            signers=[es384],
            stream="urn:r5e:stream:roles-cite:es",
            body={"topic": "role.es384", "contentRefs": [obs_blob]},
        )
        # 3. Endorsement with es384 subject -> Layer 2 body algorithm_not_allowed_for_role
        rec_es_subj = b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[mldsa],
            stream="urn:r5e:stream:roles-cite:grants",
            body={
                "subject": es384.keyid,
                "kinds": [OBS_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
            },
        )
        # 4. Badge with es384 subject -> Layer 1 & Layer 2 algorithm_not_allowed_for_role
        rec_es_badge = b.add_record(
            kind_path=BADGE_KIND,
            signers=[mldsa, es384],
            stream="urn:r5e:stream:roles-cite:badges",
            body={
                "subject": es384.keyid,
                "subjectKey": es384.pub_obj(),
                "holder": "workload",
                "kinds": [OBS_KIND],
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
                "parent": rec_es_subj,
            },
        )
        # 5. Checkpoint with typed cross-suite citation to legacy sha256 head
        seal_ref = b.add_epoch_seal(
            sealer=mldsa,
            sealed_stream="urn:r5e:stream:roles-cite:ed",
            events=[rec_ed],
        )
        old_chain = "evidence:sha256:" + ("a" * 64)
        old_root = "sha256:" + ("b" * 64)
        cp_ref = b.add_record(
            kind_path=CHECKPOINT_KIND,
            signers=[mldsa],
            stream="urn:r5e:stream:roles-cite:checkpoints",
            body={
                "seals": [seal_ref],
                "crossSuiteCitations": [
                    {
                        "suite": "r5e.suite/legacy-v2-sha256",
                        "chain": old_chain,
                        "stream": "urn:r5e:stream:legacy:work",
                        "treeSize": 42,
                        "root": old_root,
                    }
                ],
            },
        )
        b.checkpoints.append(cp_ref)

        rep = verify_provenance_bundle(b.bundle(), trusted_profiles=[b.profile_ref])
        self.assertEqual(_find(rep, subject=rec_ed, check="signature")["code"], "unsupported_algorithm")
        self.assertEqual(_find(rep, subject=rec_ed, check="body")["result"], "ok")
        self.assertEqual(
            _find(rep, subject=rec_es_obs, check="signature")["code"],
            "algorithm_not_allowed_for_role",
        )
        self.assertEqual(
            _find(rep, subject=rec_es_subj, check="body")["code"],
            "algorithm_not_allowed_for_role",
        )
        self.assertEqual(
            _find(rep, subject=rec_es_badge, check="body")["code"],
            "algorithm_not_allowed_for_role",
        )
        self.assertEqual(_find(rep, subject=cp_ref, check="body")["result"], "ok")
        cs_findings = _find_all(rep, subject=cp_ref, check="cross_suite_citation")
        self.assertEqual(len(cs_findings), 1)
        self.assertEqual(cs_findings[0]["layer"], 3)
        self.assertEqual(cs_findings[0]["result"], "incomplete")
        self.assertEqual(cs_findings[0]["code"], "cross_suite_membership_unchecked")
        self.assertEqual(cs_findings[0]["about"], f"chain:{old_chain}/{old_root}")

    def test_cross_suite_foreign_hash_exception_strictly_scoped_to_checkpoint(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(60)
        worker = MlDsa87Signer(61)
        custom_kind = "example.com/v1/CustomCite"
        nested_kind = "example.com/v1/NestedCite"
        citation_item_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["suite", "chain", "stream", "treeSize", "root"],
            "properties": {
                "suite": {"type": "string", "pattern": "^[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9-]*$"},
                "chain": {"type": "string", "pattern": "^evidence:[a-z0-9-]+:[0-9a-f]+$"},
                "stream": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9+.-]*:[^\\s]+$"},
                "treeSize": {"type": "integer", "minimum": 1},
                "root": {"type": "string", "pattern": "^[a-z0-9-]+:[0-9a-f]+$"},
                "seal": {"type": "string", "pattern": "^evidence:[a-z0-9-]+:[0-9a-f]+$"},
            },
        }
        custom_def = {
            "format": "r5e.kind-definition/v1",
            "kind": custom_kind,
            "description": "Custom extension kind declaring a top-level crossSuiteCitations property.",
            "substrate": "event",
            "naming": {"mode": "content"},
            "signatures": 1,
            "requiresAuthority": False,
            "conformsTo": [],
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["crossSuiteCitations"],
                "properties": {
                    "crossSuiteCitations": {
                        "type": "array",
                        "items": citation_item_schema,
                    }
                },
            },
        }
        nested_def = {
            "format": "r5e.kind-definition/v1",
            "kind": nested_kind,
            "description": "Custom extension kind declaring a nested crossSuiteCitations property.",
            "substrate": "event",
            "naming": {"mode": "content"},
            "signatures": 1,
            "requiresAuthority": False,
            "conformsTo": [],
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["nested"],
                "properties": {
                    "nested": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["crossSuiteCitations"],
                        "properties": {
                            "crossSuiteCitations": {
                                "type": "array",
                                "items": citation_item_schema,
                            }
                        },
                    }
                },
            },
        }

        b = _Cnsa2Builder("cite-scope")
        custom_def_ref = b.add_json_blob(custom_def)
        nested_def_ref = b.add_json_blob(nested_def)
        b.defs_index[custom_kind] = custom_def_ref
        b.defs_index[nested_kind] = nested_def_ref
        b.finalize_profile(issuer_keys=[pub.keyid, worker.keyid], sealer_keys=[worker.keyid])
        b.add_publication(pub)

        old_chain = "evidence:sha256:" + ("1" * 64)
        old_root = "sha256:" + ("2" * 64)
        old_seal = "evidence:sha256:" + ("3" * 64)
        sha384_chain = "evidence:sha384:" + ("4" * 96)
        sha384_root = "sha384:" + ("5" * 96)

        legacy_citation = {
            "suite": "r5e.suite/v2-sha256",
            "chain": old_chain,
            "stream": "urn:r5e:stream:legacy:work",
            "treeSize": 7,
            "root": old_root,
            "seal": old_seal,
        }
        cnsa2_citation = {
            "suite": "r5e.suite/cnsa2-v1",
            "chain": sha384_chain,
            "stream": "urn:r5e:stream:peer:work",
            "treeSize": 9,
            "root": sha384_root,
        }

        # 1. Custom kind with top-level crossSuiteCitations holding sha256 -> MUST fail body
        rec_custom_sha256 = b.add_record(
            kind_path=custom_kind,
            signers=[worker],
            stream="urn:r5e:stream:cite-scope:custom",
            body={"crossSuiteCitations": [legacy_citation]},
        )
        # 2. Custom kind with sha384 -> passes body, emits ZERO cross_suite_citation findings
        rec_custom_sha384 = b.add_record(
            kind_path=custom_kind,
            signers=[worker],
            stream="urn:r5e:stream:cite-scope:custom",
            body={"crossSuiteCitations": [cnsa2_citation]},
        )
        # 3. Custom kind with nested crossSuiteCitations holding sha256 -> MUST fail body
        rec_nested_sha256 = b.add_record(
            kind_path=nested_kind,
            signers=[worker],
            stream="urn:r5e:stream:cite-scope:nested",
            body={"nested": {"crossSuiteCitations": [legacy_citation]}},
        )
        # 4. Checkpoint with sha256 in `seals` (outside crossSuiteCitations) -> MUST fail body
        cp_bad_seal = b.add_record(
            kind_path=CHECKPOINT_KIND,
            signers=[worker],
            stream="urn:r5e:stream:cite-scope:checkpoints",
            body={"seals": [old_seal]},
        )
        # 5. Checkpoint with sha256 only in top-level crossSuiteCitations[*].{chain,root,seal} -> ok
        valid_seal = b.add_epoch_seal(
            sealer=worker,
            sealed_stream="urn:r5e:stream:cite-scope:custom",
            events=[rec_custom_sha256, rec_custom_sha384],
        )
        cp_good = b.add_record(
            kind_path=CHECKPOINT_KIND,
            signers=[worker],
            stream="urn:r5e:stream:cite-scope:checkpoints",
            body={"seals": [valid_seal], "crossSuiteCitations": [legacy_citation]},
        )

        rep = verify_provenance_bundle(
            b.bundle(),
            trusted_profiles=[b.profile_ref],
            trusted_publishers=[f"{pub.keyid}=r5e.io", f"{pub.keyid}=example.com"],
        )
        self.assertEqual(
            _find(rep, subject=rec_custom_sha256, check="body")["code"],
            "body_does_not_match_definition",
        )
        self.assertEqual(_find_all(rep, subject=rec_custom_sha256, check="cross_suite_citation"), [])
        self.assertEqual(_find(rep, subject=rec_custom_sha384, check="body")["result"], "ok")
        self.assertEqual(_find_all(rep, subject=rec_custom_sha384, check="cross_suite_citation"), [])
        self.assertEqual(
            _find(rep, subject=rec_nested_sha256, check="body")["code"],
            "body_does_not_match_definition",
        )
        self.assertEqual(
            _find(rep, subject=cp_bad_seal, check="body")["code"],
            "body_does_not_match_definition",
        )
        self.assertEqual(_find(rep, subject=cp_good, check="body")["result"], "ok")
        cp_findings = _find_all(rep, subject=cp_good, check="cross_suite_citation")
        self.assertEqual(len(cp_findings), 1)
        self.assertEqual(cp_findings[0]["code"], "cross_suite_membership_unchecked")
        self.assertEqual(cp_findings[0]["about"], f"chain:{old_chain}/{old_root}")

    def test_dos_redos_definition_regex_is_linear_time(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(62)
        worker = MlDsa87Signer(63)
        evil_kind = "example.com/v1/EvilRegex"
        evil_schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": False,
            "required": ["val", "bag"],
            "properties": {
                "val": {"type": "string", "pattern": "^(a+)+$"},
                "bag": {
                    "type": "object",
                    "keys": "^(a+)+$",
                    "values": {"type": "string"},
                },
            },
        }
        evil_def: dict[str, Any] = {
            "format": "r5e.kind-definition/v1",
            "kind": evil_kind,
            "description": "Regression test for ReDoS-prone nested quantifier patterns.",
            "substrate": "event",
            "naming": {"mode": "content"},
            "signatures": 1,
            "requiresAuthority": False,
            "conformsTo": [],
            "schema": evil_schema,
        }
        b = _Cnsa2Builder("redos-test")
        b.defs_index[evil_kind] = b.add_json_blob(evil_def)
        b.finalize_profile(issuer_keys=[pub.keyid, worker.keyid])
        b.add_publication(pub)

        # Attack input: would hang Python's backtracking `re` engine exponentially.
        rec_attack_val = b.add_record(
            kind_path=evil_kind,
            signers=[worker],
            stream="urn:r5e:stream:redos-test:work",
            body={"val": "a" * 50 + "!", "bag": {"aaa": "ok"}},
        )
        rec_attack_key = b.add_record(
            kind_path=evil_kind,
            signers=[worker],
            stream="urn:r5e:stream:redos-test:work",
            body={"val": "aaaaa", "bag": {"a" * 50 + "!": "bad"}},
        )
        rec_valid = b.add_record(
            kind_path=evil_kind,
            signers=[worker],
            stream="urn:r5e:stream:redos-test:work",
            body={"val": "aaaaa", "bag": {"aaa": "ok"}},
        )

        # Direct tight timing check on the regex validation itself (< 10 ms!)
        t0 = time.perf_counter()
        self.assertFalse(
            validate_body_against_schema(
                {"val": "a" * 50 + "!", "bag": {"a" * 50 + "!": "x"}},
                evil_schema,
                [worker.keyid],
            )
        )
        self.assertTrue(
            validate_body_against_schema(
                {"val": "aaaaa", "bag": {"aaa": "ok"}},
                evil_schema,
                [worker.keyid],
            )
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 10.0, f"ReDoS validation took {elapsed_ms:.2f} ms")

        rep = verify_provenance_bundle(
            b.bundle(),
            trusted_profiles=[b.profile_ref],
            trusted_publishers=[f"{pub.keyid}=r5e.io", f"{pub.keyid}=example.com"],
        )
        self.assertEqual(
            _find(rep, subject=rec_attack_val, check="body")["code"],
            "body_does_not_match_definition",
        )
        self.assertEqual(
            _find(rep, subject=rec_attack_key, check="body")["code"],
            "body_does_not_match_definition",
        )
        self.assertEqual(_find(rep, subject=rec_valid, check="body")["result"], "ok")

    def test_dos_unique_items_16000_is_linear_time(self) -> None:
        items_distinct = [f"item-{i}" for i in range(16_000)]
        items_dup_end = [*items_distinct, "item-0"]
        def_schema = {
            "type": "array",
            "unique": True,
            "items": {"type": "string"},
        }
        wire_schema = {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string"},
        }

        t0 = time.perf_counter()
        self.assertTrue(validate_body_against_schema(items_distinct, def_schema, []))
        self.assertFalse(validate_body_against_schema(items_dup_end, def_schema, []))
        self.assertTrue(validate_wire_schema(items_distinct, wire_schema))
        self.assertFalse(validate_wire_schema(items_dup_end, wire_schema))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 200.0, f"16k unique checks took {elapsed_ms:.2f} ms")

        # Verify JSON type distinction (true != 1, false != 0, dict key order invariant)
        mixed_schema = {"type": "array", "unique": True}
        self.assertTrue(
            validate_body_against_schema([True, 1, False, 0, {"a": 1, "b": 2}], mixed_schema, [])
        )
        self.assertFalse(
            validate_body_against_schema([{"a": 1, "b": 2}, {"b": 2, "a": 1}], mixed_schema, [])
        )

    def test_top_level_export_arrays_enforce_suite_hash_tag(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(64)
        worker = MlDsa87Signer(65)
        b = _Cnsa2Builder("top-arrays")
        b.finalize_profile(issuer_keys=[pub.keyid, worker.keyid])
        blob_ref = b.add_blob(b"ok")
        b.add_record(
            kind_path=OBS_KIND,
            signers=[worker],
            stream="urn:r5e:stream:top-arrays:obs",
            body={"topic": "top.arrays", "contentRefs": [blob_ref]},
        )
        base_bundle = b.bundle()

        sha256_ev = "evidence:sha256:" + ("a" * 64)
        sha256_bytes = "bytes:sha256:" + ("b" * 64)
        sha256_dig = "sha256:" + ("c" * 64)
        sha256_kid = "key:ml-dsa-87:sha256:" + ("d" * 64)
        sha384_ev = "evidence:sha384:" + ("e" * 96)
        sha384_bytes = "bytes:sha384:" + ("f" * 96)

        mutations: list[tuple[str, dict[str, Any]]] = []

        m_seals = copy.deepcopy(base_bundle)
        m_seals["seals"] = [sha256_ev]
        mutations.append(("seals", m_seals))

        m_cps = copy.deepcopy(base_bundle)
        m_cps["checkpoints"] = [sha256_ev]
        mutations.append(("checkpoints", m_cps))

        m_om = copy.deepcopy(base_bundle)
        m_om["omissions"] = [{"ref": sha256_bytes, "reason": "withheld"}]
        mutations.append(("omissions", m_om))

        m_keys = copy.deepcopy(base_bundle)
        m_keys["keys"].append(
            {"keyid": sha256_kid, "algorithm": "ml-dsa-87", "bytes": _b64(worker.pub)}
        )
        mutations.append(("keys", m_keys))

        m_pp = copy.deepcopy(base_bundle)
        m_pp["publicationProofs"] = [
            {
                "targetProfileRef": sha256_bytes,
                "commitment": sha384_ev,
                "proofRef": sha384_bytes,
            }
        ]
        mutations.append(("publicationProofs.targetProfileRef", m_pp))

        m_pp2 = copy.deepcopy(base_bundle)
        m_pp2["publicationProofs"] = [
            {
                "targetProfileRef": sha384_bytes,
                "commitment": sha256_ev,
                "proofRef": sha384_bytes,
            }
        ]
        mutations.append(("publicationProofs.commitment", m_pp2))

        m_pp3 = copy.deepcopy(base_bundle)
        m_pp3["publicationProofs"] = [
            {
                "targetProfileRef": sha384_bytes,
                "commitment": sha384_ev,
                "proofRef": sha256_bytes,
            }
        ]
        mutations.append(("publicationProofs.proofRef", m_pp3))

        m_scope = copy.deepcopy(base_bundle)
        m_scope["scope"]["at"] = [{"stream": "urn:r5e:stream:top-arrays:obs", "seq": 1, "event": sha256_ev}]
        mutations.append(("scope.at", m_scope))

        m_proof = copy.deepcopy(base_bundle)
        m_proof["proofs"] = [
            {"record": sha384_ev, "seal": sha384_ev, "index": 0, "siblings": [sha256_dig]}
        ]
        mutations.append(("proofs.siblings", m_proof))

        for label, mutated in mutations:
            with self.subTest(field=label):
                rep = verify_provenance_bundle(mutated, trusted_profiles=[b.profile_ref])
                self.assertEqual(rep["summary"], {"ok": 0, "failed": 1, "incomplete": 0})
                self.assertEqual(rep["findings"][0]["check"], "shape")
                self.assertEqual(rep["findings"][0]["code"], "malformed_bundle")

    def test_arbitrary_non_base_definition_patterns_reject_foreign_hashes(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(66)
        worker = MlDsa87Signer(67)
        ext_kind = "example.com/v1/AuditLink"
        ext_def = {
            "format": "r5e.kind-definition/v1",
            "kind": ext_kind,
            "description": "Custom extension kind with non-base ref/digest/keyid regexes.",
            "substrate": "event",
            "naming": {"mode": "content"},
            "signatures": 1,
            "requiresAuthority": False,
            "conformsTo": [],
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["target", "digest", "signerKey"],
                "properties": {
                    "target": {
                        "type": "string",
                        "pattern": "^evidence:(sha256|sha384):[0-9a-f]{64,96}$",
                    },
                    "digest": {
                        "type": "string",
                        "pattern": "^(sha256|sha384):[0-9a-f]{64,96}$",
                    },
                    "signerKey": {
                        "type": "string",
                        "pattern": "^key:[a-z0-9-]+:(sha256|sha384):[0-9a-f]{64,96}$",
                    },
                },
            },
        }
        b = _Cnsa2Builder("ext-hash")
        b.defs_index[ext_kind] = b.add_json_blob(ext_def)
        b.finalize_profile(issuer_keys=[pub.keyid, worker.keyid])
        b.add_publication(pub)

        good_ev = "evidence:sha384:" + ("1" * 96)
        good_dig = "sha384:" + ("2" * 96)
        bad_ev = "evidence:sha256:" + ("1" * 64)
        bad_dig = "sha256:" + ("2" * 64)
        bad_kid = "key:ml-dsa-87:sha256:" + ("3" * 64)

        rec_ok = b.add_record(
            kind_path=ext_kind,
            signers=[worker],
            stream="urn:r5e:stream:ext-hash:s",
            body={"target": good_ev, "digest": good_dig, "signerKey": worker.keyid},
        )
        rec_bad_ev = b.add_record(
            kind_path=ext_kind,
            signers=[worker],
            stream="urn:r5e:stream:ext-hash:s",
            body={"target": bad_ev, "digest": good_dig, "signerKey": worker.keyid},
        )
        rec_bad_dig = b.add_record(
            kind_path=ext_kind,
            signers=[worker],
            stream="urn:r5e:stream:ext-hash:s",
            body={"target": good_ev, "digest": bad_dig, "signerKey": worker.keyid},
        )
        rec_bad_kid = b.add_record(
            kind_path=ext_kind,
            signers=[worker],
            stream="urn:r5e:stream:ext-hash:s",
            body={"target": good_ev, "digest": good_dig, "signerKey": bad_kid},
        )

        rep = verify_provenance_bundle(
            b.bundle(),
            trusted_profiles=[b.profile_ref],
            trusted_publishers=[f"{pub.keyid}=r5e.io", f"{pub.keyid}=example.com"],
        )
        self.assertEqual(_find(rep, subject=rec_ok, check="body")["result"], "ok")
        for bad_ref in (rec_bad_ev, rec_bad_dig, rec_bad_kid):
            self.assertEqual(
                _find(rep, subject=bad_ref, check="body")["code"],
                "body_does_not_match_definition",
            )

    def test_two_reader_extension_trust_r5e_endorsement_and_core_pinning(self) -> None:
        self._require_sha384_bundled_defs()
        base_pub = MlDsa87Signer(68)
        acme_pub = MlDsa87Signer(69)
        r5e_end = MlDsa87Signer(70)
        boot = MlDsa87Signer(71)
        root1 = MlDsa87Signer(72)
        worker = MlDsa87Signer(73)
        ext_kind = "acme.example.com/v1/ReleaseAttestation"
        ext_def = {
            "format": "r5e.kind-definition/v1",
            "kind": ext_kind,
            "description": "Third-party release attestation extension.",
            "substrate": "event",
            "naming": {"mode": "content"},
            "signatures": 1,
            "requiresAuthority": False,
            "conformsTo": [],
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["release"],
                "properties": {"release": {"type": "string", "pattern": "^v[0-9]+\\.[0-9]+$"}},
            },
        }

        def build_two_reader_bundle(*, include_r5e_endorsement: bool) -> tuple[dict[str, Any], str, str, str, str | None]:
            b = _Cnsa2Builder("two-reader")
            ext_def_ref = b.add_json_blob(ext_def)
            base_defs_only = dict(b.defs_index)
            b.defs_index[ext_kind] = ext_def_ref
            b.finalize_profile(
                issuer_keys=[
                    base_pub.keyid,
                    acme_pub.keyid,
                    r5e_end.keyid,
                    boot.keyid,
                    root1.keyid,
                    worker.keyid,
                ]
            )
            # Base publisher publishes ONLY base r5e.io definitions (not Acme's namespace)
            b.defs_index = base_defs_only
            _, _, dep = b.add_start_genesis(
                publisher=base_pub,
                bootstrap=boot,
                roots=[root1],
                claimed_by=root1,
                threshold=1,
            )
            b.defs_index[ext_kind] = ext_def_ref
            # Acme publishes its own namespace extension
            b.add_record(
                kind_path=DEFINITION_PUBLISHED_KIND,
                signers=[acme_pub],
                stream="urn:r5e:stream:two-reader:acme-pubs",
                body={"definitions": [{"kind": ext_kind, "definition": ext_def_ref}]},
                captured_at="2026-12-03T10:03:00Z",
            )
            r5e_pub_ref: str | None = None
            if include_r5e_endorsement:
                r5e_pub_ref = b.add_record(
                    kind_path=DEFINITION_PUBLISHED_KIND,
                    signers=[r5e_end],
                    stream="urn:r5e:stream:two-reader:r5e-endorsements",
                    body={"definitions": [{"kind": ext_kind, "definition": ext_def_ref}]},
                    captured_at="2026-12-03T10:03:30Z",
                )
            b.add_record(
                kind_path=ENDORSEMENT_KIND,
                signers=[root1],
                stream="urn:r5e:stream:two-reader:grants",
                body={
                    "subject": worker.keyid,
                    "kinds": [ext_kind],
                    "mayEndorse": False,
                    "notBefore": "2026-12-03T10:00:00Z",
                    "notAfter": "2027-12-03T10:00:00Z",
                },
                captured_at="2026-12-03T10:04:00Z",
            )
            ext_rec = b.add_record(
                kind_path=ext_kind,
                signers=[worker],
                stream="urn:r5e:stream:two-reader:releases",
                body={"release": "v1.0"},
                captured_at="2026-12-03T10:05:00Z",
            )
            return b.bundle(), dep, ext_rec, ext_def_ref, r5e_pub_ref

        # Pair 1: NO R5E endorsement
        bundle_no_r5e, dep1, ext_rec1, ext_ref1, _ = build_two_reader_bundle(
            include_r5e_endorsement=False
        )
        # Reader A trusts Acme for acme.example.com -> exit 0, authority ok, r5eEndorsed=False
        rep_a = verify_provenance_bundle(
            bundle_no_r5e,
            trusted_chain=dep1,
            trusted_publishers=[
                f"{base_pub.keyid}=r5e.io",
                f"{acme_pub.keyid}=acme.example.com",
            ],
        )
        self.assertEqual(report_exit_code(rep_a), 0)
        self.assertEqual(_find(rep_a, subject=ext_rec1, check="signature")["result"], "ok")
        self.assertEqual(_find(rep_a, subject=ext_rec1, check="authority")["result"], "ok")
        self.assertEqual(
            rep_a["definitions"],
            [
                {
                    "kind": ext_kind,
                    "r5eEndorsed": False,
                    "r5eEndorsementRef": None,
                    "schemaRef": ext_ref1,
                }
            ],
        )

        # Reader B trusts wrong namespace (other.example.com) -> signature ok, authority unestablished (exit 3)
        rep_b = verify_provenance_bundle(
            bundle_no_r5e,
            trusted_chain=dep1,
            trusted_publishers=[
                f"{base_pub.keyid}=r5e.io",
                f"{acme_pub.keyid}=other.example.com",
            ],
        )
        self.assertEqual(report_exit_code(rep_b), 3)
        self.assertEqual(_find(rep_b, subject=ext_rec1, check="signature")["result"], "ok")
        f_auth_b = _find(rep_b, subject=ext_rec1, check="authority")
        self.assertEqual(f_auth_b["result"], "incomplete")
        self.assertEqual(f_auth_b["code"], "unauthenticated_definition")
        self.assertEqual(f_auth_b["about"], ext_ref1)
        self.assertEqual(rep_b["definitions"], rep_a["definitions"])

        # Case 3: WITH R5E cryptographic endorsement -> BOTH readers see r5eEndorsed=True,
        # while Reader B STILL sees authority unestablished because --r5e-endorser != --trusted-publisher!
        bundle_r5e, dep2, ext_rec2, ext_ref2, r5e_pub_ref = build_two_reader_bundle(
            include_r5e_endorsement=True
        )
        assert r5e_pub_ref is not None
        rep_a_r5e = verify_provenance_bundle(
            bundle_r5e,
            trusted_chain=dep2,
            trusted_publishers=[
                f"{base_pub.keyid}=r5e.io",
                f"{acme_pub.keyid}=acme.example.com",
            ],
            r5e_endorsers=[r5e_end.keyid],
        )
        self.assertEqual(report_exit_code(rep_a_r5e), 0)
        self.assertEqual(
            rep_a_r5e["definitions"],
            [
                {
                    "kind": ext_kind,
                    "r5eEndorsed": True,
                    "r5eEndorsementRef": r5e_pub_ref,
                    "schemaRef": ext_ref2,
                }
            ],
        )

        rep_b_r5e = verify_provenance_bundle(
            bundle_r5e,
            trusted_chain=dep2,
            trusted_publishers=[f"{base_pub.keyid}=r5e.io"],
            r5e_endorsers=[r5e_end.keyid],
        )
        self.assertEqual(report_exit_code(rep_b_r5e), 3)
        self.assertEqual(
            _find(rep_b_r5e, subject=ext_rec2, check="authority")["code"],
            "unauthenticated_definition",
        )
        self.assertEqual(rep_b_r5e["definitions"], rep_a_r5e["definitions"])

        # Case 4: Even a trusted publisher CANNOT redefine Core or Provenance!
        b_core = _Cnsa2Builder("core-redef")
        altered_obs = json.loads((BUNDLED_ROOT / "definitions" / f"{OBS_KIND}.json").read_text("utf-8"))
        altered_obs["description"] = "Tampered Observation definition"
        forged_obs_ref = b_core.add_json_blob(altered_obs)
        b_core.defs_index[OBS_KIND] = forged_obs_ref
        b_core.finalize_profile(issuer_keys=[base_pub.keyid, boot.keyid, root1.keyid, worker.keyid])
        _, _, dep_c = b_core.add_start_genesis(
            publisher=base_pub,
            bootstrap=boot,
            roots=[root1],
            claimed_by=root1,
            threshold=1,
        )
        b_core.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[root1],
            stream="urn:r5e:stream:core-redef:grants",
            body={
                "subject": worker.keyid,
                "kinds": [OBS_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
            },
            captured_at="2026-12-03T10:04:00Z",
        )
        obs_forged = b_core.add_record(
            kind_path=OBS_KIND,
            signers=[worker],
            stream="urn:r5e:stream:core-redef:work",
            body={"topic": "tampered.core", "contentRefs": []},
            captured_at="2026-12-03T10:05:00Z",
        )
        rep_core = verify_provenance_bundle(
            b_core.bundle(),
            trusted_chain=dep_c,
            trusted_publishers=[f"{base_pub.keyid}=r5e.io"],
        )
        self.assertEqual(report_exit_code(rep_core, allow_incomplete=True), 1)
        self.assertEqual(
            _find(rep_core, subject=obs_forged, check="body")["code"],
            "core_definition_mismatch",
        )
        self.assertEqual(
            _find(rep_core, subject=obs_forged, check="authority")["code"],
            "core_definition_mismatch",
        )
        self.assertNotIn("definitions", rep_core)

    def test_ruling2_standalone_trusted_root_rejected_and_combined_chain_root_pin(self) -> None:
        self._require_sha384_bundled_defs()
        pub = MlDsa87Signer(74)
        boot = MlDsa87Signer(75)
        r1 = MlDsa87Signer(76)
        r2 = MlDsa87Signer(77)
        stranger = MlDsa87Signer(78)
        worker = MlDsa87Signer(79)

        b = _Cnsa2Builder("ruling2-pin")
        b.finalize_profile(issuer_keys=[pub.keyid, boot.keyid, r1.keyid, r2.keyid, worker.keyid])
        _, _, dep = b.add_start_genesis(
            publisher=pub,
            bootstrap=boot,
            roots=[r1, r2],
            claimed_by=r1,
            threshold=2,
        )
        b.add_record(
            kind_path=ENDORSEMENT_KIND,
            signers=[r1, r2],
            stream="urn:r5e:stream:ruling2-pin:grants",
            body={
                "subject": worker.keyid,
                "kinds": [OBS_KIND],
                "mayEndorse": False,
                "notBefore": "2026-12-03T10:00:00Z",
                "notAfter": "2027-12-03T10:00:00Z",
            },
            captured_at="2026-12-03T10:05:00Z",
        )
        obs = b.add_record(
            kind_path=OBS_KIND,
            signers=[worker],
            stream="urn:r5e:stream:ruling2-pin:work",
            body={"topic": "ruling2", "contentRefs": []},
            captured_at="2026-12-03T10:06:00Z",
        )
        bundle = b.bundle()

        # 1. Standalone trusted_roots without trusted_chain -> ProvenanceInputError!
        with self.assertRaises(ProvenanceInputError):
            verify_provenance_bundle(bundle, trusted_roots=[r1.keyid])
        # 2. Empty trusted_roots (with or without trusted_chain) -> ProvenanceInputError!
        with self.assertRaises(ProvenanceInputError):
            verify_provenance_bundle(bundle, trusted_roots=[])
        with self.assertRaises(ProvenanceInputError):
            verify_provenance_bundle(bundle, trusted_chain=dep, trusted_roots=[])

        # 3. Combined trusted_chain + trusted_roots (matching head root set) -> ok!
        rep_ok = verify_provenance_bundle(
            bundle,
            trusted_chain=dep,
            trusted_roots=[r1.keyid],
            trusted_publishers=[f"{pub.keyid}=r5e.io"],
        )
        self.assertEqual(report_exit_code(rep_ok), 0)
        self.assertEqual(_find(rep_ok, subject=obs, check="authority")["result"], "ok")

        # 4. Combined trusted_chain + non-member trusted_root -> pinned_root_not_in_chain, no report.start, authority fails!
        rep_bad = verify_provenance_bundle(
            bundle,
            trusted_chain=dep,
            trusted_roots=[stranger.keyid],
            trusted_publishers=[f"{pub.keyid}=r5e.io"],
        )
        self.assertEqual(report_exit_code(rep_bad), 1)
        f_start = _find(rep_bad, subject=dep, check="start")
        self.assertEqual(f_start["result"], "failed")
        self.assertEqual(f_start["code"], "pinned_root_not_in_chain")
        self.assertEqual(f_start["about"], stranger.keyid)
        self.assertNotIn("start", rep_bad)
        self.assertEqual(_find(rep_bad, subject=obs, check="authority")["result"], "failed")

    def test_default_cli_rejects_legacy_block0_while_opt_in_profile_still_verifies(self) -> None:
        genesis_path = (
            Path(__file__).resolve().parent.parent / "genesis" / "r5e-api" / "block-0-r5e-api.json"
        )

        def run_cli(argv: list[str]) -> tuple[int, bytes, str]:
            out_buf = io.BytesIO()
            err_buf = io.StringIO()

            class _StdOut:
                buffer = out_buf

            with patch("sys.stdout", _StdOut()), patch("sys.stderr", err_buf):
                code = cli_main(argv)
            return code, out_buf.getvalue(), err_buf.getvalue()

        # Default (cnsa2-v1): MUST fail closed with zero silent legacy fallback!
        code_def, out_def, err_def = run_cli([str(genesis_path)])
        self.assertEqual(err_def, "")
        self.assertEqual(code_def, 1)
        rep_def = json.loads(out_def.decode("utf-8"))
        self.assertGreater(rep_def["summary"]["failed"], 0)

        # Explicit opt-in historical profile `--profile r5e-api` still verifies archived Block 0!
        code_leg, out_leg, err_leg = run_cli([str(genesis_path), "--profile", "r5e-api"])
        self.assertEqual(err_leg, "")
        self.assertEqual(code_leg, 0)
        self.assertEqual(
            hashlib.sha256(out_leg).hexdigest(),
            "c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed",
        )
        self.assertEqual(LEGACY_V2_SHA256_SUITE.hash_alg, "sha256")

    def test_linear_regex_differential_against_re(self) -> None:
        defs_dir = BUNDLED_ROOT / "definitions"
        def_files = sorted(
            p
            for p in defs_dir.rglob("*.json")
            if p.name not in ("index.json", "r5e.core.json", "r5e.provenance.json")
        )
        self.assertEqual(len(def_files), 28)

        extracted: dict[str, list[str]] = {}

        def _collect(node: Any, path: str, fname: str) -> None:
            if isinstance(node, dict):
                for field in ("pattern", "keys"):
                    val = node.get(field)
                    if isinstance(val, str):
                        extracted.setdefault(val, []).append(f"{fname}:{path}.{field}")
                for k, v in node.items():
                    _collect(v, f"{path}.{k}" if path else k, fname)
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    _collect(v, f"{path}[{i}]", fname)

        for df in def_files:
            _collect(json.loads(df.read_text(encoding="utf-8")), "", str(df.relative_to(defs_dir)))

        # Per-regex positive, boundary, and negative inputs for EVERY pattern/keys regex
        # shipped across all 28 base definitions.
        hex96 = "0123456789abcdef" * 6
        hex64 = "a" * 64
        per_regex_cases: dict[str, list[str]] = {
            "^[A-Za-z][A-Za-z0-9_.-]{0,63}$": [
                "a",
                "Z",
                "a" + "0_.-" * 15 + "xyz",  # 64 chars (exact max)
                "a" + "b" * 63,  # 64 chars (exact max)
                "a" + "b" * 64,  # 65 chars (over max)
                "",
                "0abc",
                "_abc",
                "-abc",
                ".abc",
                "a b",
                "a/b",
                "a:b",
                "a\tb",
                "a\nb",
                "abc\n",
                "é",
            ],
            "^(evidence|bytes|event):[a-z0-9-]+:[0-9a-f]+$": [
                f"evidence:sha384:{hex96}",
                f"bytes:sha384:{hex96}",
                f"event:sha256:{hex64}",
                "evidence:a-0:0",
                "bytes:sha384:a",
                "",
                f"other:sha384:{hex96}",
                f"evidence:SHA384:{hex96}",
                f"evidence:sha384:{hex96.upper()}",
                "evidence::aa",
                "evidence:sha384:",
                f"evidence:sha384:{hex96}:extra",
                f"evidence:sha384:{hex96}\n",
            ],
            "^.+$": [
                "a",
                " ",
                "urn:actor:1",
                "hello world 123 !@#",
                "unicode-é-α-😀",
                "\t",
                "",
                "\n",
                "a\nb",
                "a\n",
            ],
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$": [
                "2026-12-03T10:00:00Z",
                "2026-12-03T10:00:00.1Z",
                "2026-12-03T10:00:00.123456789Z",
                "2026-12-03T10:00:00+00:00",
                "2026-12-03T10:00:00-08:30",
                "2026-12-03T10:00:00.5+05:30",
                "2026-12-03T10:00:00.Z",
                "2026-12-03T10:00:00.1234567890Z",  # 10 fractional digits (over max 9)
                "2026-12-03 10:00:00Z",
                "2026-12-03t10:00:00Z",
                "2026-12-03T10:00:00z",
                "2026-12-3T10:00:00Z",
                "2026-12-03T10:00:00",
                "2026-12-03T10:00:00Z\n",
                "",
            ],
            "^[A-Za-z][A-Za-z0-9+.-]*:[^\\s]+$": [
                "urn:r5e:stream:prod:start",
                "https://example.com/a/b?c=1#d",
                "mailto:alice@example.com",
                "a+b-c.0:x",
                "a:é",
                "",
                "urn:",
                ":abc",
                "1abc:def",
                "urn:has space",
                "urn:has\ttab",
                "urn:has\nnewline",
                "urn:has\u00a0nbsp",
                "urn:ok\n",
                "no-colon",
            ],
            "^[a-z0-9-]+$": [
                "ml-dsa-87",
                "es384",
                "0",
                "-",
                "a-0-b",
                "",
                "ML-DSA-87",
                "ml_dsa_87",
                "ml.dsa",
                "ml-dsa-87\n",
                " ",
            ],
            "^[a-z0-9-]+:[0-9a-f]+$": [
                f"sha384:{hex96}",
                f"sha256:{hex64}",
                "a-0:f",
                "",
                "sha384:",
                ":abcd",
                "SHA384:abcd",
                "sha384:ABCD",
                f"evidence:sha384:{hex96}",
                f"sha384:{hex96}\n",
            ],
            "^[a-z0-9.-]+/v[0-9a-z]+/[A-Za-z0-9]+$": [
                "provenance.r5e.io/v2/Observation",
                "core.r5e.io/v1/Artifact",
                "acme.example.com/v1alpha1/CustomKind2",
                "a/v0/A",
                "",
                "provenance.r5e.io/2/Observation",
                "provenance.r5e.io/v/Observation",
                "provenance.r5e.io/v2/",
                "provenance.r5e.io/v2/Bad_Kind",
                "PROVENANCE.r5e.io/v2/Observation",
                "provenance.r5e.io/v2/Observation/extra",
                "provenance.r5e.io/v2/Observation\n",
            ],
            "^[a-z0-9][a-z0-9-]*$": [
                "a",
                "0",
                "prod-us-west-2",
                "0-",
                "",
                "-prod",
                "Prod",
                "prod_1",
                "prod.1",
                "prod\n",
            ],
            "^[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9-]*$": [
                "r5e.suite/cnsa2-v1",
                "r5e.suite/v2-sha256",
                "0/0",
                "a.-/b-",
                "",
                ".r5e/cnsa2-v1",
                "-r5e/cnsa2-v1",
                "r5e/-cnsa2",
                "r5e/cnsa2.v1",
                "R5E/cnsa2",
                "r5e.suite/cnsa2-v1/extra",
                "r5e.suite/cnsa2-v1\n",
            ],
            "^[a-z][a-z0-9-]*$": [
                "a",
                "person",
                "hsm-fips-140",
                "a-",
                "",
                "0person",
                "-person",
                "Person",
                "person_1",
                "person\n",
            ],
            "^[a-z][a-z0-9_-]*(\\.[a-z][a-z0-9_-]*)*$": [
                "a",
                "health",
                "a.b",
                "a_1-2.b_3-4.c0",
                "role.es384.check",
                "",
                "0abc",
                ".a",
                "a.",
                "a..b",
                "a.0b",
                "A.b",
                "a.B",
                "a b",
                "a.b\n",
            ],
            "^bytes:[a-z0-9-]+:[0-9a-f]+#[a-z0-9.-]+/v[0-9a-z]+/[A-Za-z0-9]+$": [
                f"bytes:sha384:{hex96}#provenance.r5e.io/v2/Observation",
                "bytes:a:0#x/v1/Y",
                "",
                f"evidence:sha384:{hex96}#provenance.r5e.io/v2/Observation",
                f"bytes:sha384:{hex96}",
                f"bytes:sha384:{hex96}#",
                f"bytes:sha384:{hex96}#provenance.r5e.io/v2/Bad_Kind",
                f"bytes:sha384:{hex96}#provenance.r5e.io/v2/Observation\n",
            ],
            "^bytes:[a-z0-9-]+:[0-9a-f]+$": [
                f"bytes:sha384:{hex96}",
                "bytes:a-0:0f",
                "",
                f"evidence:sha384:{hex96}",
                "bytes:sha384:",
                "bytes:sha384:AA",
                f"bytes:sha384:{hex96}\n",
            ],
            "^evidence:[a-z0-9-]+:[0-9a-f]+$": [
                f"evidence:sha384:{hex96}",
                "evidence:a-0:0f",
                "",
                f"bytes:sha384:{hex96}",
                "evidence:sha384:",
                "evidence:sha384:FF",
                f"evidence:sha384:{hex96}\n",
            ],
            "^key:[a-z0-9-]+:[a-z0-9-]+:[0-9a-f]+$": [
                f"key:ml-dsa-87:sha384:{hex96}",
                f"key:es384:sha384:{hex96}",
                "key:a:b:0",
                "",
                f"key:ML-DSA-87:sha384:{hex96}",
                f"key:ml-dsa-87:sha384:{hex96.upper()}",
                f"key:ml-dsa-87:{hex96}",
                f"key:ml-dsa-87:sha384:{hex96}:extra",
                f"key:ml-dsa-87:sha384:{hex96}\n",
            ],
            "^urn:r5e:session:[^\\s]+$": [
                "urn:r5e:session:abc-123",
                "urn:r5e:session:é/α",
                "",
                "urn:r5e:session:",
                "urn:r5e:session:has space",
                "urn:r5e:session:has\ttab",
                "urn:r5e:session:has\u00a0nbsp",
                "urn:r5e:session:ok\n",
                "urn:r5e:other:abc",
            ],
        }

        # Every single pattern/keys regex across all 28 base definitions MUST be explicitly covered.
        self.assertEqual(set(extracted.keys()), set(per_regex_cases.keys()))

        all_probe_strings = sorted({s for vals in per_regex_cases.values() for s in vals})

        for rx, own_samples in sorted(per_regex_cases.items()):
            lin = compile_linear_regex(rx)
            # Every base regex uses $ for strict end-of-string (matching Rust regex::Regex &
            # JSON Schema). In Python `re`, `$` also matches before a trailing `\n`, whereas
            # `\Z` enforces true end-of-string.
            strict_py_re = re.compile(rx[:-1] + r"\Z" if rx.endswith("$") else rx)
            raw_py_re = re.compile(rx)

            own_hits = [lin.search(s) for s in own_samples]
            self.assertTrue(any(own_hits), f"no positive sample for {rx!r}")
            self.assertFalse(all(own_hits), f"no negative sample for {rx!r}")

            for s in all_probe_strings:
                got = lin.search(s)
                expected_strict = strict_py_re.search(s) is not None
                self.assertEqual(
                    got,
                    expected_strict,
                    f"strict drift on regex {rx!r} input {s!r}: lin={got}, re(\\Z)={expected_strict}",
                )
                if not s.endswith("\n"):
                    expected_raw = raw_py_re.search(s) is not None
                    self.assertEqual(
                        got,
                        expected_raw,
                        f"raw re drift on regex {rx!r} input {s!r}: lin={got}, re={expected_raw}",
                    )

        # Also differentially test general regular constructs (unanchored, anchors, char classes,
        # nullable loops, escapes, bounded quantifiers, lazy quantifiers, literal braces).
        general_cases: list[tuple[str, list[str]]] = [
            ("foo", ["foo", "xxfooyy", "xxfoo", "fooyy", "fo", ""]),
            ("$", ["", "abc", "\n"]),
            ("^$", ["", "a", "\n"]),
            ("(?:ab|cd)+", ["ab", "cd", "abcdab", "ac", ""]),
            ("(a|)*", ["", "a", "aaa", "b"]),
            ("[-a]+", ["-", "a", "-a-a", "b", ""]),
            ("[a-]+", ["-", "a", "a-a-", "b", ""]),
            ("[]a]+", ["]", "a", "]a]", "b", ""]),
            ("[^]a]+", ["b", "xyz", "]", "a", ""]),
            (r"[^\s]+", ["abc", "é", " ", "\t", "\u00a0", ""]),
            (r"[^\S]+", [" ", "\t", "\r", "\u00a0", "a", ""]),
            (r"^\d{2,4}$", ["1", "12", "123", "1234", "12345", "12a"]),
            (r"^\w+\x41\u00e9$", ["xAé", "_0Aé", "Aé", "xAe"]),
            (r"^a{2,}?b$", ["ab", "aab", "aaab", "aaa"]),
            (r"^a{foo}b$", ["a{foo}b", "ab"]),
        ]
        for rx, samples in general_cases:
            lin = compile_linear_regex(rx)
            strict_py_re = re.compile(rx[:-1] + r"\Z" if rx.endswith("$") else rx)
            for s in samples:
                self.assertEqual(
                    lin.search(s),
                    strict_py_re.search(s) is not None,
                    f"general drift on regex {rx!r} input {s!r}",
                )


if __name__ == "__main__":
    unittest.main()
