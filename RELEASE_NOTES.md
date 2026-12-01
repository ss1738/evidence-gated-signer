# Release notes

## v0.1.0: first public release

A small Python reference implementation of evidence-gated signing for Hyperlane `CheckpointWithMessageId`
checkpoints. Test key only.

### Interface

- `HyperlaneEvidenceSigner(config, test_private_key).sign_range(request)` is the only signing entry point.
- **The request is evidence only:** `headers`, `b0`, `b1`, `proofs` (`eth_getProof` objects at B0 and B1) and the
  ordered `leaves`. Unknown fields are rejected, including any root, digest, message ID, checkpoint, origin, hook,
  anchor or key.
- **`HLConfig` fixes:** origin domain, hook address, pinned codeHash, trusted anchor block, and size limits.
- **Order of operations:** the whole range is verified first (anchor → headers → account and storage proofs → replay →
  terminal count, frontier and root agreement). Only then is each checkpoint derived and signed through eth-account's
  EIP-191 signing.
- **Returned per checkpoint:** the Hyperlane-shaped value, the internal `signing_hash`, the EIP-191 digest, and the
  signature.
- `python3 -m evsigner.demo [--altered-leaf]` runs the offline demo.

### Example

```
$ .venv/bin/python -m evsigner.demo
...
VERIFIED: anchor -> headers -> hook state at B0/B1 -> replay -> terminal count/frontier/root agree
  index 332574: ... recovers to test signer: True
  index 332575: ... recovers to test signer: True
  index 332576: ... recovers to test signer: True
SIGNED 3 checkpoints with TEST key 0xb6F79C099BdB2E0d05442a8A32A30d56A63F4f8C; signing calls: 3
$ echo $?
0

$ .venv/bin/python -m evsigner.demo --altered-leaf
...
ALTERED: leaf 1 last bit flipped (synthetic mutation of the recorded evidence)
REJECTED (END_STATE): replayed frontier != proven B1 frontier
signing calls: 0
$ echo $?
1
```

### Supported fixture

- One recorded Ethereum mainnet range: hook `0x48e6c30B97748d1e2e03bf3e9FbE3890ca5f8CCA`, blocks
  26534618–26534648, checkpoint indices 332574–332576.
- The pinned codeHash `0x58e2…bfbe` has a Sourcify full match.
- The checkpoint format is as of `hyperlane-monorepo@5e9627d`.
- Only 21-field mainnet headers are accepted.

### Validation

- **80 default tests:**
  - 15 against Hyperlane's own Apache-2.0 test vectors, including a `CheckpointWithMessageId` signing hash and three
    signatures that recover through this project's EIP-191 digest;
  - 20 on evidence verification;
  - 45 on the signer. Every invalid request asserts zero calls to the key-use point.
- Python socket connections are blocked during the tests. Installation itself downloads the pinned packages.
- **Optional, not run by default:** an explicit fetch-and-compare check against one deployed validator's published
  checkpoint (`optional/`). The object is not included in this repository.

### Limitations

- **Trusted anchor:** the fixture's anchor rests on two RPC providers agreeing. There is no consensus verification.
- **Trusted host,** and a **public, deterministic test key**: anyone can compute it, and its signatures authorize
  nothing.
- Intermediate roots are inferred from the proven endpoints under stated assumptions (README, "Assumptions behind
  the intermediate checkpoints").
- The recorded `eth_call` root is a comparison value, not authenticated evidence.
- No production key support, no Hyperlane agent integration, no other chains or hooks, and one recorded 3-leaf
  range.
- No recording tool is included: new fixtures must be produced with your own read-only RPC tooling (see
  CONTRIBUTING.md).
