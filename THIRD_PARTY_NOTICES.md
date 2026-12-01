# Third-party notices

This project's original code and documentation are licensed under the Apache License 2.0 (`LICENSE`). The material
listed below keeps its own licence and attribution; this project's licence does not change it.

## Hyperlane monorepo (Apache-2.0)

Source: https://github.com/hyperlane-xyz/hyperlane-monorepo at commit `5e9627d65c18ed4c6f4e4c98ab223b8b22d5fc67`.
The repository `LICENSE.md` is the Apache License 2.0; a copy is at `LICENSES/Apache-2.0-hyperlane-monorepo.md`. The
repository has no NOTICE file at that commit.

**Included files:**
- `tests/vectors/hyperlane/domainHash.json`: verbatim copy of `vectors/domainHash.json`.
- `tests/vectors/hyperlane/merkle.json`: verbatim copy of `vectors/merkle.json`.
- `tests/vectors/hyperlane/checkpoint_with_message_id.json`: values transcribed into JSON from
  `rust/sealevel/libraries/multisig-ism/src/test_data.rs`. **Modified:** reformatted, and the upstream test private
  keys were omitted.

**Adapted logic** (re-implemented in Python, not copied):

| Our code | Upstream source and its licence |
|---|---|
| `evsigner/hyperlane.py` `root()`, `insert()`, `ZEROES` | Hyperlane `MerkleLib` (`Merkle.sol`). The deployed source file declares `SPDX-License-Identifier: MIT OR Apache-2.0`, names "Celo Labs Inc." as author, and states it is "work based on eth2 deposit contract, which is used under CC0-1.0" |
| `evsigner/hyperlane.py` `digest()`, `hook_bytes32()` | `solidity/contracts/libs/CheckpointLib.sol` (`MIT OR Apache-2.0`) and `rust/main/hyperlane-core` `CheckpointWithMessageId::signing_hash` / `domain_hash` (crate `license-file` → the repository's Apache-2.0 `LICENSE.md`) |
| `tests/test_upstream_vectors.py` `message_id()` | `rust/main/hyperlane-core/src/types/message.rs` `HyperlaneMessage::write_to` / `id` (Apache-2.0, as above) |

Hyperlane is a trademark of its owners. Its use here only names the protocol whose format is implemented; this project
is not affiliated with Hyperlane.

## Python dependencies (installed from PyPI, not distributed here)

These are pinned in `requirements.lock`. Licences are taken from the installed packages' metadata on 2026-12-01.

- **MIT:** rlp, trie, eth-account, eth-keys, eth-hash, eth-abi, eth-utils, eth-typing, eth-rlp, eth-keyfile,
  hexbytes, py-ecc, parsimonious, pydantic, pydantic-core, typing-inspection, annotated-types, pytest, pluggy,
  iniconfig.
- **BSD:** pycryptodome (BSD / Public Domain), toolz and cytoolz (BSD-3-Clause), Pygments (BSD-2-Clause).
- **Apache-2.0:** ckzg, sortedcontainers. packaging is Apache-2.0 OR BSD-2-Clause.
- **Others:** regex is Apache-2.0 AND CNRI-Python; bitarray and typing-extensions are PSF-2.0.

## Recorded chain data

`fixtures/` holds Ethereum mainnet block headers, `eth_getProof` proofs, event-log values and one `eth_call` result,
retrieved through public RPC endpoints (see `fixtures/PROVENANCE.md`). No third-party code is included. The hook's
deployed bytecode is deliberately **not** included, because it is compiled from Hyperlane and OpenZeppelin sources.

## Deliberately excluded

- A Hyperlane validator's published checkpoint object (S3): redistribution terms unconfirmed. See
  `optional/README.md`.
- The hook's runtime bytecode: not needed, because the account proof authenticates its `codeHash`.
