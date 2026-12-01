# Contributing

This is a small reference implementation. Contributions are most useful where they make the verifier easier to check,
or extend its evidence coverage without widening its trust assumptions. By contributing, you agree your contribution
is licensed under the Apache License 2.0, the project licence.

## 1. Fixture expansion (most wanted)

New recorded ranges for the **same pinned hook and codeHash** are welcome. Especially:
- ranges with many leaves;
- ranges where B0 or B1 has a count with many set bits (larger frontiers);
- ranges that include several insertions within one block.

A fixture contribution should contain:
- **An anchor file:** block number and hash, plus how you obtained it. Say plainly whether it is provider agreement,
  your own node, or a light client.
- **An evidence bundle:** the same keys as `fixtures/evidence_bundle.json`, with headers from B0 up to the anchor,
  `eth_getProof` for slots 103–135 at B0 and B1, and the ordered `InsertedIntoTree` message IDs in between.
- **Provenance:** every source, the date, and which values are authenticated versus recorded for comparison.
- **No third-party objects** whose redistribution terms you have not confirmed. That includes validator-published
  checkpoints, which belong in an optional, explicit-fetch check like `optional/`.

The verifier itself is the acceptance test: a new fixture must pass `sign_range`, and mutated copies must be rejected
with zero signing calls.

## 2. Verifier review

Reports or tests that challenge the checks are welcome. Examples:
- an input that is signed but should not be;
- a disagreement with Hyperlane's own code or vectors;
- an RLP, proof or ABI edge case;
- a gap in the size limits.

Please include a failing test. Don't remove or weaken an existing test to make a change pass. If a test is wrong,
explain why in the change.

## 3. Evidence-aware integration experiments

Design sketches or experiments for passing evidence, rather than a bare hash, to a signer are in scope as
**experiments**: a sidecar interface, a remote-signer request format, or the anchor source an operator would need.
Please keep the test key public, label trust assumptions, and don't present an experiment as production-ready.

## Out of scope for this repository

Production key handling, consensus or light-client implementations, enclave or host-isolation infrastructure, other
protocols or chains, and policy languages. Separate projects may build these on top.

## Checks before opening a pull request

```
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m pytest
.venv/bin/python -m evsigner.demo && .venv/bin/python -m evsigner.demo --altered-leaf; test $? -eq 1
```

**Security-relevant reports** (for example, a request this signer would wrongly sign): open an issue or pull request
with a test. The key is public test material, so there is nothing to keep confidential about it.
