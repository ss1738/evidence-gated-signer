# Upstream Hyperlane test vectors

All files here come from `hyperlane-xyz/hyperlane-monorepo` at commit `5e9627d65c18ed4c6f4e4c98ab223b8b22d5fc67`.
That repository is licensed Apache-2.0; a copy of its `LICENSE.md` is at `LICENSES/Apache-2.0-hyperlane-monorepo.md`.
The repository has no NOTICE file at that commit.

| File | Upstream path | Changes |
|---|---|---|
| `domainHash.json` | `vectors/domainHash.json` | None (verbatim) |
| `merkle.json` | `vectors/merkle.json` | None (verbatim) |
| `checkpoint_with_message_id.json` | `rust/sealevel/libraries/multisig-ism/src/test_data.rs` | Values transcribed from Rust source and comments into JSON. The upstream test private keys are deliberately omitted |

These are used as an **independent format oracle**. They were produced by Hyperlane's code and tooling, not by this
project.
