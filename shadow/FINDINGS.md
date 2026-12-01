# Findings: shadow verification run 1 (2026-12-01)

> In one recorded Ethereum mainnet range, all 16 published checkpoints matched the reconstructed values and
> configured signer.

Machine-readable results: `shadow/results/mainnet_run1_summary.json` (`run_status: COMPLETE_MATCH`). The
configuration (`shadow/configs/mainnet_run1.json`, SHA-256 `1d8db6fa…adffd`) was committed in `cffdf6f` before any
evidence was collected.

The summary was later regenerated **offline from the same cached evidence**, after review changes added explicit run
status and exit codes. Its evidence-file SHA-256 values are identical to those recorded at collection. Only
`local_verification_seconds` changed (0.075 s → 0.077 s). No new live data was collected. The cached evidence is not
in this repository; see README, "What is needed to reproduce it".

## Setup

| Item | Value |
|---|---|
| Chain, origin domain | Ethereum mainnet (chain id 1), Hyperlane domain 1 |
| Hook | `0x48e6c30b97748d1e2e03bf3e9fbe3890ca5f8cca`, codeHash pin `0x58e2…bfbe` (v0.1.0, Sourcify full match) |
| Range | B0 = 26535037, B1 = 26535187 (150 blocks) |
| Anchor | Block 26535187 `0x61808502…4012`: the `finalized` tag, with equal number and hash on PublicNode and dRPC. **Provider agreement, not consensus verification** |
| Expected signer | `0x03c842db86A6A3E524D4a6615390c1Ea8E2b9541`, chosen by the experimenter. Its ValidatorAnnounce entry (unauthenticated `eth_call`) lists `s3://hyperlane-mainnet3-ethereum-validator-0/us-east-1`. Not evidence of set membership |

## Results (MEASURED, `python3 -m shadow.replay …`)

- **Range: VERIFIED.**
  - Proven counts 332606 → 332622, so 16 insertions reconstructed.
  - 16 log events, 0 duplicate records.
  - 151 headers linked to the anchor.
- **Published checkpoints:** 16 found, 16 compared.
- **Outcomes:** `VERIFIED_MATCH` = 16. `CHECKPOINT_DISAGREEMENT`, `SIGNATURE_FAILURE`, `INVALID_EVIDENCE`,
  `UNAVAILABLE` and `UNSUPPORTED` were all 0.
- **Controls on a scratch copy of the live evidence:**
  - one mutated message ID → `INVALID_EVIDENCE` (END_STATE);
  - one altered published root → 15 `VERIFIED_MATCH` + 1 `CHECKPOINT_DISAGREEMENT`.
- **Acquisition:** 27 requests in 24.6 s.
  - PublicNode: 9/9 OK (headers in 7 batches, logs in 2 chunks).
  - MEV Blocker: 2/2 OK (proofs at both blocks, first provider tried; dRPC and the others weren't needed).
  - Validator S3: 16/16 HTTP 200.
- **Local verification:** 0.075 s. Evidence size: 4.09 MB, mostly block JSON with transaction-hash lists.
- These figures are from one run. They don't establish provider reliability.

## Trust boundary

| Status | Item |
|---|---|
| **Authenticated, relative to the anchor** | Headers, hook account and codeHash, tree count and frontier at B0 and B1 |
| **Accepted through terminal agreement** | The ordered message IDs |
| **Inferred** | Intermediate roots, under the v0.1.0 README assumptions |
| **Trusted, not verified** | The anchor (provider agreement); the host running the tool; the choice of expected signer |
| **Untrusted and only compared** | Validator checkpoint files; the RPC-reported block hash (a consistency check) |

## Review corrections (before publication)

These defects in the original exit and summary reporting were corrected, each with a regression test that fails on
the earlier code:
- `replay` exited 0 whenever the range verified, even with disagreements, signature failures, unavailable
  checkpoints, or evidence that had changed since collection.
- A range-level failure was recorded as a count of 1 in the per-index outcome table.
- `collect` always exited 0.
- A range with zero insertions would have been labelled `INVALID_EVIDENCE`.

The run-1 outcome was unaffected: 16/16 `VERIFIED_MATCH`.

## Adversarial review (2026-12-01; not an independent security audit)

**Demonstrated and fixed.** Each has a regression test that fails on `eb28637` and passes now.

1. **Inputs were not bound to the collection.** `replay` loaded every checkpoint file found on disk. A file added
   after collection (for example, one missing when collected, or left over from another run) was used, and the run
   could report `COMPLETE_MATCH` with integrity reported OK. The signature check still applied, so this could not
   accept a forged checkpoint. It could turn an incomplete collection into a complete-looking one. Now only
   manifest-listed files are used, and any extra, missing or non-canonical file is `INPUT_MISMATCH`.
2. **A failed replay looked like findings and left stale success behind.** An exception (for example, no manifest
   after an interrupted collection) exited 1, the code documented for `FINDINGS`, and left the previous
   `COMPLETE_MATCH` summary on disk. Now the old summary is removed first, and failures write `REPLAY_ERROR` and exit
   4. Usage errors also exit 4.
3. **Non-canonical checkpoint filenames** crashed the replay (`checkpoint_x_…`), or silently collided with a canonical
   file (`checkpoint_0332574_…`), so the result depended on file-listing order. Now they are `INPUT_MISMATCH`.
4. **An empty range was reported as `UNAVAILABLE`**, mixing it up with missing evidence, and stray logs were ignored.
   Now an authenticated empty range is `VERIFIED_EMPTY` / `NO_INSERTIONS` (exit 2: nothing compared, not agreement),
   and stray logs make it `INVALID_EVIDENCE`.
5. **`collect` reused a non-empty output directory**, so stale files from an earlier run survived. It now refuses.

**Checked, and not a defect** (attempts in the review notes):
- Evidence edited and manifest hashes recomputed → `INVALID_EVIDENCE` or `FINDINGS`: the proofs and signatures still
  decide (tested).
- A configuration from another run → `INPUT_MISMATCH`.
- Insertions in the same block and transaction → verified.
- The B0/B1 boundaries: logs must lie in (B0, B1]; c0 is the count *after* block B0 (post-state), and index k uses the
  root after leaf k.

**Documented limitations (trust model), not bypasses:**
- `config.chain_id` is descriptive, because chain identity comes only from the anchor.
- A configuration that is internally consistent but names the wrong signer, hook or anchor verifies what it names.
- Someone who controls the host or the configuration can make the tool report anything.

The run-1 summary was regenerated offline under the stricter binding. The evidence hashes and per-index results are
unchanged, and its status is still `COMPLETE_MATCH`.

## Limitations

- One run, one hook, one validator, 150 blocks.
- Reproducing these exact numbers needs the cached evidence (not distributed) or a fresh collection, which depends on
  endpoints still serving proofs at blocks 26535037 and 26535187.
- Header support covers exactly one schema, and will reject the next fork that changes headers.
- Proofs at B0 came from an archive-serving public endpoint. An operator's own reth node defaults to a proof window of
  0; geth can't build proofs from its historical state (see the integration note).
- No consensus verification, so the tool detects disagreement only relative to a provider-agreed anchor.
- No daemon or alerting.
- Upstream already has k-of-n RPC agreement in the validator, and a manual skill comparing validator S3 roots with the
  relayer's tree. What differs here is that the comparison target is **proof-authenticated contract state**, not
  another node's or the relayer's view.

## Recommendation: **A**, worth proposing to maintainers as a read-only diagnostic tool (INFERRED)

The experiment shows a third party can reproduce and check every published checkpoint in a range:
- against proven hook state, relative to an explicit anchor;
- with public data only;
- in under 30 s of acquisition and well under 1 s of verification;
- with no keys, and without touching any validator.

**What would change this recommendation:**
- **To C:** further runs show proofs at finalized depth are routinely unavailable from operator-runnable nodes
  configured within reason; or a disagreement turns out to be our defect that the verifier can't detect; or
  maintainers confirm an existing tool already compares published checkpoints with proof-authenticated state.
- **To B:** maintainers say a diagnostic like this is only useful if it reads the validator's internal DB or uses
  their anchor source. That is an architectural question needing their answer before more engineering.
- **Strengthening A:** repeated runs across several validators and ranges, including large backfills, with every
  outcome recorded.

No maintainer interest, willingness to pay or production readiness is claimed.
