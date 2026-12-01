# Optional compatibility checks (external material, never run by default)

| Check | Needs | Command |
|---|---|---|
| Our intermediate checkpoint 332575, and our digest, against a deployed Hyperlane validator's published, signed checkpoint | One public S3 object (639 bytes), fetched by you | `python3 optional/compat_published_checkpoint.py fetch`, then `... check` |

- **Source:** `https://hyperlane-mainnet3-ethereum-validator-0.s3.us-east-1.amazonaws.com/checkpoint_332575_with_id.json`.
  The validator address `0x03c842db86A6A3E524D4a6615390c1Ea8E2b9541` came from an unauthenticated `ValidatorAnnounce`
  read on 2026-12-01.
- **Expected SHA-256 (raw bytes):** `ee4589845b92632bbc3ea4b9dc254cf43fb39a657eb0a34039b2f49f8042c575`.
- **Storage:** the object goes to `~/.cache/evsigner-compat/` by default. The script refuses any destination inside
  the repository.
- **This repository does not include the object.** Its redistribution terms are unconfirmed, and a matching hash does
  not grant permission to redistribute it.
- **What a PASS means:** format compatibility with one deployed validator for one checkpoint. It is not evidence that
  the address belongs to any validator or ISM set.

The default suite already checks the message-ID checkpoint format against Hyperlane's own Apache-2.0 test data
(`tests/test_upstream_vectors.py`). That test data uses synthetic inputs, not mainnet state. Matching a real published
checkpoint for a real intermediate index is the only thing this optional check adds.
