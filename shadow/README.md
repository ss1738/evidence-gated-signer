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
| The checking logic, offline | `.venv/bin/python -m shadow.demo` and `.venv/bin/python -m pytest shadow/tests` (see "Offline commands") use only material in this repository: the recorded v0.1.0 evidence plus SYNTHETIC log metadata and checkpoints |
| The run-1 numbers themselves | Need the collected evidence, **which is not in this repository**. The validator's checkpoint files have unconfirmed redistribution terms, and the cache is 4.09 MB. The summary lists the SHA-256 of each of the 19 input files. A copy you collect yourself can be checked against those hashes and replayed offline |
| Re-collecting the same range | `shadow.collect` with `configs/mainnet_run1.json`. It **may not succeed**: it needs `eth_getProof` at blocks 26535037 and 26535187, which most endpoints serve only for recent blocks. Run 1 got them from an archive-serving public endpoint. A failed or partial collection is reported as incomplete, not as a result |

## Running a new experiment

```
# 1. fix the configuration first (network; a few read-only requests)
.venv/bin/python -m shadow.configure --span 150 --validator <address> --out shadow/configs/<name>.json
# 2. collect evidence outside the repository (network; bounded)
.venv/bin/python -m shadow.collect --config shadow/configs/<name>.json --out ~/.cache/evsigner-shadow/<name>
# 3. verify and compare offline
.venv/bin/python -m shadow.replay --config shadow/configs/<name>.json --evidence ~/.cache/evsigner-shadow/<name> \
    --summary shadow/results/<name>_summary.json
```

- **`--validator`** is your choice of expected signer. `configure` records the basis: an unauthenticated
  ValidatorAnnounce read that gives the checkpoint location.
- **The anchor** is the `finalized` block on which two providers agree. That is a trust assumption, not consensus
  verification.

## Offline commands (no network after installation)

From the repository root:

```
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock   # downloads the pinned packages
.venv/bin/python -m shadow.demo                 # exit 0; 3 x VERIFIED_MATCH
.venv/bin/python -m shadow.demo --tamper        # shows CHECKPOINT_DISAGREEMENT + UNAVAILABLE; exit 0 = demo ran, not a verdict
.venv/bin/python -m pytest shadow/tests         # 58 tests; Python socket connections blocked during tests
.venv/bin/python -m pytest                      # the released suite, unchanged (80 tests)
```

Use the venv's interpreter as shown. A bare `python3 -m shadow.demo` only works if the venv is activated
(`source .venv/bin/activate`); otherwise it fails with `ModuleNotFoundError`.

## Outcomes per inserted index

| Outcome | Meaning |
|---|---|
| `VERIFIED_MATCH` | The authenticated reconstruction and the published checkpoint agree on origin, hook, index, root and message ID. The signature is well-formed, low-s, consistent with `serialized_signature`, and recovers (exact Hyperlane digest) to the **configured** expected signer |
| `CHECKPOINT_DISAGREEMENT` | They disagree on a value, including an embedded index that differs from the requested one |
| `SIGNATURE_FAILURE` | The values agree, but the signature is malformed, high-s, inconsistent, or recovers to another address |
| `INVALID_EVIDENCE` | The chain evidence failed verification, so nothing is compared |
| `UNAVAILABLE` | Evidence or a checkpoint file could not be obtained or parsed. **Not evidence of misconduct** |
| `UNSUPPORTED` | The header schema or deployment (codeHash) is outside implemented support |

A range-level failure leaves every per-index count at 0 and sets `range_outcome` and `range_reason`.

**An authenticated range with no insertions** has `range_outcome: VERIFIED_EMPTY` and run status `NO_INSERTIONS`.
Its log set must also be empty; stray logs make it `INVALID_EVIDENCE`. Nothing was compared, so it is not evidence of
agreement.

## Input binding

`replay` uses **only** the files the collection manifest lists, and the evidence directory must contain exactly
those:
- `headers.json`, `proofs.json` and `logs.json`;
- checkpoint files named `checkpoints/checkpoint_<index>_with_id.json`.

Each file must hash to its manifest value, and the config must hash to the manifest's `config_sha256`. An extra file
(for example, a checkpoint added after collection), a missing or non-canonically named file, or a changed hash all
give `INPUT_MISMATCH`, and nothing is evaluated.

The manifest gives **consistency, not authenticity**. Someone who edits the evidence and recomputes the manifest still
can't pass: the headers must chain to the configured anchor, the proofs must verify, and the signatures must recover
to the configured signer (tested).

`config.chain_id` is descriptive. Chain identity comes only from the trusted anchor hash.

## Run status and exit codes (`replay`)

If `--summary` is given, any existing file at that path is removed first, and a summary is always written, even when
the replay itself fails. Only a complete match exits 0. **Automation should use `replay`'s exit code.**

| Exit | `run_status` | When |
|---|---|---|
| 0 | `COMPLETE_MATCH` | The range verified and **every** inserted index is `VERIFIED_MATCH` |
| 1 | `FINDINGS` | The range verified, and at least one `CHECKPOINT_DISAGREEMENT` or `SIGNATURE_FAILURE` (takes precedence over incompleteness) |
| 2 | `INCOMPLETE`, `UNAVAILABLE`, `UNSUPPORTED`, `NO_INSERTIONS` | Some or all of the range was not compared |
| 3 | `INVALID_EVIDENCE`, `INPUT_MISMATCH` | The evidence failed verification, or the inputs aren't exactly the collected ones |
| 4 | `REPLAY_ERROR` | Usage error, or the replay itself failed (missing manifest, unreadable or malformed files). Never a verification verdict |

**`collect`:**
- exits 0 only when headers, proofs, logs and every expected checkpoint file were obtained;
- otherwise exits 2, with `"complete": false` in its manifest;
- refuses (non-zero exit, nothing written) an output directory inside the repository or one that isn't empty, so runs
  can't mix.

**`demo`** exits 0 whenever the demonstration ran. With `--tamper`, exit 0 means detection was successfully
*demonstrated*. It is not a verification verdict.

## Components

| File | Role | Network |
|---|---|---|
| `configure.py` | Fixes B0, B1, the anchor, the expected signer and the checkpoint location, with the trust basis for each | yes |
| `collect.py` | Batched headers, `eth_getProof` at B0 and B1, `InsertedIntoTree` logs, checkpoint files. Request budget, 30 s timeouts, size limits, 2 retries on 429/5xx. Refuses output inside the repository | yes |
| `net.py` | Bounded HTTP client; records every attempt | yes |
| `header.py` | JSON → RLP for exactly one schema, `ethereum-mainnet-prague-21`; anything else → `Unsupported` | no |
| `compare.py` | Log normalisation, range verification via `evsigner.hyperlane`, per-index comparison, run status | no |
| `replay.py` | Offline driver; binds inputs to exactly the collection manifest; always writes a status-bearing summary | no |
| `synthetic.py`, `demo.py` | SYNTHETIC offline material and demo | no |

The adapter modules contain no signing API references, and a test runs them with every signing entry point rigged
to fail.
