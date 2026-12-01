# Shadow verification (experimental, read-only diagnostic)

An external developer tool that:
1. collects real Ethereum evidence for a bounded Hyperlane MerkleTreeHook range;
2. verifies it with the **released, unchanged** `evsigner.hyperlane` verifier;
3. compares each reconstructed `CheckpointWithMessageId` with the checkpoint a validator published.

It never signs and never touches a validator. It is not a service and not part of the v0.1.0 interface. Live
collection runs only when you invoke it explicitly.

## Historical result (run 1, 2026-12-01)

> In one recorded Ethereum mainnet range, all 16 published checkpoints matched the reconstructed values and
> configured signer.

- **Range:** blocks 26535037–26535187, indices 332606–332621. Details: `FINDINGS.md` and
  `results/mainnet_run1_summary.json`.
- **"Configured signer"** means the summary's `expected_signer`, an address chosen by the experimenter. A match shows
  the signature recovers to that address. It does **not** show the address belongs to any validator or ISM set.
- **The anchor** is trusted on provider agreement, not consensus verification.
- **Providers:** one run says nothing about how reliable they are.

### What is needed to reproduce it

| What | How |
|---|---|
| The checking logic, offline | `python3 -m shadow.demo` and `python3 -m pytest shadow/tests` use only material in this repository: the recorded v0.1.0 evidence plus SYNTHETIC log metadata and checkpoints |
| The run-1 numbers themselves | Need the collected evidence, **which is not in this repository**. The validator's checkpoint files have unconfirmed redistribution terms, and the cache is 4.09 MB. The summary lists the SHA-256 of each of the 19 input files. A copy you collect yourself can be checked against those hashes and replayed offline |
| Re-collecting the same range | `shadow.collect` with `configs/mainnet_run1.json`. It **may not succeed**: it needs `eth_getProof` at blocks 26535037 and 26535187, which most endpoints serve only for recent blocks. Run 1 got them from an archive-serving public endpoint. A failed or partial collection is reported as incomplete, not as a result |

## Running a new experiment

```
# 1. fix the configuration first (network; a few read-only requests)
python3 -m shadow.configure --span 150 --validator <address> --out shadow/configs/<name>.json
# 2. collect evidence outside the repository (network; bounded)
python3 -m shadow.collect --config shadow/configs/<name>.json --out ~/.cache/evsigner-shadow/<name>
# 3. verify and compare offline
python3 -m shadow.replay --config shadow/configs/<name>.json --evidence ~/.cache/evsigner-shadow/<name> \
    --summary shadow/results/<name>_summary.json
```

- **`--validator`** is your choice of expected signer. `configure` records the basis: an unauthenticated
  ValidatorAnnounce read that gives the checkpoint location.
- **The anchor** is the `finalized` block on which two providers agree. That is a trust assumption, not consensus
  verification.

## Offline commands (no network)

```
python3 -m shadow.demo                 # exit 0; 3 x VERIFIED_MATCH
python3 -m shadow.demo --tamper        # CHECKPOINT_DISAGREEMENT, UNAVAILABLE, VERIFIED_MATCH (demo exits 0)
python3 -m pytest shadow/tests         # 49 tests; Python socket connections blocked during tests
python3 -m pytest                      # the released suite, unchanged (80 tests)
```

Use the repository's venv (`pip install --require-hashes -r requirements.lock`). Installation downloads packages.

## Outcomes per inserted index

| Outcome | Meaning |
|---|---|
| `VERIFIED_MATCH` | The authenticated reconstruction and the published checkpoint agree on origin, hook, index, root and message ID. The signature is well-formed, low-s, consistent with `serialized_signature`, and recovers (exact Hyperlane digest) to the **configured** expected signer |
| `CHECKPOINT_DISAGREEMENT` | They disagree on a value, including an embedded index that differs from the requested one |
| `SIGNATURE_FAILURE` | The values agree, but the signature is malformed, high-s, inconsistent, or recovers to another address |
| `INVALID_EVIDENCE` | The chain evidence failed verification, so nothing is compared |
| `UNAVAILABLE` | Evidence or a checkpoint file could not be obtained or parsed, or the range has no insertions. **Not evidence of misconduct** |
| `UNSUPPORTED` | The header schema or deployment (codeHash) is outside implemented support |

A range-level failure leaves every per-index count at 0 and sets `range_outcome` and `range_reason`.

## Run status and exit codes

`replay` always writes its summary, with `run_status` and `exit_code` fields. Only a complete match exits 0.

| Exit | `run_status` | When |
|---|---|---|
| 0 | `COMPLETE_MATCH` | The range verified and **every** inserted index is `VERIFIED_MATCH` |
| 1 | `FINDINGS` | The range verified, and at least one `CHECKPOINT_DISAGREEMENT` or `SIGNATURE_FAILURE` (takes precedence over incompleteness) |
| 2 | `INCOMPLETE`, `UNAVAILABLE`, `UNSUPPORTED` | Some or all of the range could not be compared |
| 3 | `INVALID_EVIDENCE`, `INPUT_MISMATCH` | The evidence failed verification, or the evidence files or configuration differ from the collection manifest |

`collect` exits 0 only when headers, proofs, logs and every expected checkpoint file were obtained. Otherwise it
exits 2, and its manifest has `"complete": false`.

## Components

| File | Role | Network |
|---|---|---|
| `configure.py` | Fixes B0, B1, the anchor, the expected signer and the checkpoint location, with the trust basis for each | yes |
| `collect.py` | Batched headers, `eth_getProof` at B0 and B1, `InsertedIntoTree` logs, checkpoint files. Request budget, 30 s timeouts, size limits, 2 retries on 429/5xx. Refuses output inside the repository | yes |
| `net.py` | Bounded HTTP client; records every attempt | yes |
| `header.py` | JSON → RLP for exactly one schema, `ethereum-mainnet-prague-21`; anything else → `Unsupported` | no |
| `compare.py` | Log normalisation, range verification via `evsigner.hyperlane`, per-index comparison, run status | no |
| `replay.py` | Offline driver; checks evidence and config hashes against the collection manifest | no |
| `synthetic.py`, `demo.py` | SYNTHETIC offline material and demo | no |

The adapter modules contain no signing API references, and a test runs them with every signing entry point rigged
to fail.
