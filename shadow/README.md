# Shadow verification experiment (read-only, local branch `shadow-experiment`)

An external developer tool that:
1. collects real Ethereum evidence for a bounded MerkleTreeHook range;
2. verifies it with the **released, unchanged** `evsigner.hyperlane` verifier;
3. compares each reconstructed `CheckpointWithMessageId` with the checkpoint a validator published.

It never signs, never touches a validator, and is not a service. It is not part of the v0.1.0 interface.

## Commands

```
# offline (distributable material: recorded v0.1.0 evidence + SYNTHETIC log metadata and checkpoints)
python3 -m shadow.demo                 # exit 0; 3 x VERIFIED_MATCH
python3 -m shadow.demo --tamper        # CHECKPOINT_DISAGREEMENT, UNAVAILABLE, VERIFIED_MATCH
python3 -m pytest shadow/tests         # 40 offline tests (Python sockets blocked)
python3 -m pytest                      # released suite, unchanged: 80 tests

# live, read-only, explicit (network). The configuration is fixed first, then evidence is collected outside the repo.
python3 -m shadow.configure --span 150 --validator 0x03c842db86A6A3E524D4a6615390c1Ea8E2b9541 \
    --out shadow/configs/<name>.json
python3 -m shadow.collect --config shadow/configs/<name>.json --out ~/.cache/evsigner-shadow/<name>

# offline replay of locally acquired material
python3 -m shadow.replay --config shadow/configs/<name>.json --evidence ~/.cache/evsigner-shadow/<name> \
    --summary shadow/results/<name>_summary.json
```

Run these with the repository's venv (`pip install --require-hashes -r requirements.lock`; installation downloads
packages). Run 1 reproduces from `shadow/configs/mainnet_run1.json`. The collected files are not in the repository:
the validator's checkpoint objects have unconfirmed redistribution terms. The summary lists the SHA-256 of every
input file, so a re-collection can be compared.

## Components

| File | Role | Network |
|---|---|---|
| `configure.py` | Fixes B0, B1, the anchor (provider agreement), the expected signer and the checkpoint location. The basis for each is written into the config | yes |
| `collect.py` | Headers (batched `eth_getBlockByNumber`), `eth_getProof` at B0 and B1, `InsertedIntoTree` logs, checkpoint files. Request budget, 30 s timeouts, size limits, 2 retries on 429/5xx with capped `Retry-After`. Refuses output inside the repo | yes |
| `net.py` | Bounded HTTP client; records every attempt | yes |
| `header.py` | JSON → RLP for one schema, `ethereum-mainnet-prague-21`. Unknown, missing or non-canonical fields → `Unsupported` | no |
| `compare.py` | Log normalisation, range verification via `evsigner.hyperlane`, per-index comparison and outcome classification | no |
| `replay.py` | Offline driver; checks evidence hashes against the collection manifest | no |
| `synthetic.py`, `demo.py` | SYNTHETIC offline material and demo | no |

## Outcomes

| Outcome | Meaning |
|---|---|
| `VERIFIED_MATCH` | The authenticated reconstruction and the published checkpoint agree on origin, hook, index, root and message ID. The signature is well-formed, low-s, consistent with `serialized_signature`, and recovers (exact Hyperlane digest) to the **configured** expected signer |
| `CHECKPOINT_DISAGREEMENT` | They disagree on a value, including an embedded index that differs from the requested one |
| `SIGNATURE_FAILURE` | The values agree, but the signature is malformed, high-s, inconsistent, or from another key |
| `INVALID_EVIDENCE` | The chain evidence failed verification, so nothing is compared |
| `UNAVAILABLE` | Evidence or a checkpoint file could not be obtained or parsed. **Not evidence of misconduct** |
| `UNSUPPORTED` | The header schema or deployment (codeHash) is outside implemented support |

A `VERIFIED_MATCH` means agreement relative to the configured anchor, on a trusted host. It says nothing about
protocol-wide security or validator-set membership.
