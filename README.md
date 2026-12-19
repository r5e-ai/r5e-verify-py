# r5e-verify-py

Clean-room offline Python verifier for Provenance v2 export bundles (`r5e.provenance-export/v2`) implementing ratified Amendment A12 (`r5e.suite/cnsa2-v1`).

Written strictly from the Provenance v2 specification, wire JSON schemas, and conformance vectors without reading or consulting any reference implementation. Verification is completely offline: it opens no network connections, runs no policy engine, and consults no wall clock.

## Cryptographic Suite (`r5e.suite/cnsa2-v1`)

The sole default cryptographic suite is **`r5e.suite/cnsa2-v1`**:

- **Hashes & Merkle trees:** SHA-384 (48 bytes / 96 lowercase hex) across content references (`bytes:sha384:`), record references (`evidence:sha384:`), event references (`event:sha384:`), key IDs (`key:<alg>:sha384:`), and RFC 9162 Merkle trees.
- **Signatures:** Independent pure-Python NIST FIPS 204 **`ml-dsa-87`** verifier (`r5e_verify/mldsa87.py`, stdlib `hashlib.shake_256` / `shake_128` + NTT, strict `pk == 2592B`, `sig == 4627B`, `ctx == ""`, hint canonicality, and `||z||_inf < gamma1 - beta` checks) plus **`es384`** (P-384 low-S ECDSA) permitted **only** for declared hardware-backed root keys subject to `1 <= threshold <= 16` and `count(es384 roots) < threshold` at `Deployment` and every `RootsChanged` (`quorum` and `recovery`).
- **Role restrictions & uniform quorum (R1):** `Deployment.body.claimedBy` and all non-root signers/keys MUST be `ml-dsa-87` (`ed25519` and `es256` are rejected). Parentless `Endorsement` (`L0`), direct root-signed `Revocation`, and quorum `RootsChanged` require `>= threshold` distinct root signatures of a matching authenticated root-set revision `R_i` with zero stray co-signers.
- **No silent legacy fallback:** Absent or unrecognized `ChainStarted.body.suite` fails deterministically at Layer 1 (`missing_suite_revision` / `unsupported_suite_revision`).

## Installation

Requires Python 3.10 or newer. **`ml-dsa-87`** verification is pure-Python and uses only the Python standard library (`hashlib`, `hmac`); **`cryptography>=43`** is required for P-384 (**`es384`**) hardware-backed root stopgap signatures (and historical `--profile r5e-api` verification):

```sh
python3 -m pip install --only-binary=:all: 'cryptography>=43'
python3 -m r5e_verify PATH_TO_BUNDLE.json
```

Or install the package entrypoint (`recurse_verify` / `r5e-verify`) into a virtual environment:

```sh
python3 -m pip install .
recurse_verify PATH_TO_BUNDLE.json
```

## Usage

```sh
recurse_verify [provenance] PATH_TO_BUNDLE.json \
  [--profile r5e-api] \
  [--trusted-profile bytes:sha384:...] \
  [--trusted-publisher key:...[=domain,...] | --publisher key:...[=domain,...]] \
  [--r5e-endorser key:...] \
  [--trusted-chain evidence:sha384:... | --chain evidence:sha384:...] [--min-start-seq N] \
  [--trusted-root key:... | --root key:...] \
  [--definitions-dir PATH] \
  [--report FILE] \
  [--allow-incomplete]
```

Default trust is empty: no root, chain, capture profile, or definition publisher is trusted unless explicitly supplied by the reader. Core (`core.r5e.io/*`) and Provenance (`provenance.r5e.io/*`) definitions are always pinned to the active suite's built-in digests; non-base extension definitions are authenticated per reader via namespace-scoped `--trusted-publisher` or `--definitions-dir`, while separate cryptographic R5E endorsement claims are evaluated via `--r5e-endorser` and reported in top-level `definitions`. Under `r5e.suite/cnsa2-v1`, authority trust pins MUST include `--trusted-chain` (optionally combined with `--trusted-root` to additionally pin expected root key IDs in the chain's authenticated head root set); standalone `--trusted-root` without `--trusted-chain` is rejected with exit code `2`.

The verifier writes the `r5e.provenance-verify-report/v2` report as canonical JSON and exits:
- `0` when established (`failed == 0 && incomplete == 0`, or `failed == 0` with `--allow-incomplete`),
- `1` when any check failed (`failed > 0`),
- `2` when arguments or input cannot be read, or
- `3` when sound but incomplete (`failed == 0 && incomplete > 0` without `--allow-incomplete`).

## Historical Pre-A12 Archive Opt-In (`--profile r5e-api`)

[`genesis/r5e-api/`](genesis/r5e-api/) preserves the historical pre-A12 `v2-sha256` founding `r5e-api` Block 0 artifacts. Default verification (`r5e.suite/cnsa2-v1`) rejects pre-A12 bundles with zero silent fallback; verifying the historical archive requires explicitly selecting `--profile r5e-api`:

```sh
python3 -m r5e_verify genesis/r5e-api/block-0-r5e-api.json --profile r5e-api | shasum -a 256
# c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed  -
```

## Running the Test Suite

With [`r5e-spec`](../r5e-spec) checked out beside this repository (or `R5E_PROVENANCE_VECTORS_DIR` pointing to it):

```sh
python3 -m unittest discover -s tests -v
```

## Contributing & License

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Licensed under Apache License 2.0 — see [`LICENSE`](LICENSE).
