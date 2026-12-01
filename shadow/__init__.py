"""Read-only shadow verification experiment (not part of the v0.1.0 release interface).

Collects Ethereum evidence for a bounded MerkleTreeHook range, verifies it with the released `evsigner.hyperlane`
verifier, and compares the reconstructed checkpoints with a validator's published checkpoints. This package never
signs anything and never imports `evsigner.signer`.
"""
