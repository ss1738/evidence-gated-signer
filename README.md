# evidence-gated signer (reference implementation, test key only)

A small Python reference for **evidence-gated signing**. The signer accepts Ethereum state evidence, never a
caller-chosen digest. It verifies the evidence against an explicitly trusted block, derives Hyperlane
`CheckpointWithMessageId` checkpoints from the proven state, and only then signs them with a **public test key**.

It is meant for reading, running and extending. It is not affiliated with or endorsed by Hyperlane. It has no
production key support.

**The key is intentionally public test material.** `TEST_KEY` in `evsigner/signer.py` is `keccak256` of a fixed,
published label, so anyone can compute the private key (address `0xb6F79C099BdB2E0d05442a8A32A30d56A63F4f8C`). It
belongs to no validator or ISM set, so its signatures authorize nothing. Never fund it or register it.

## Quick start

Requires Python 3.12. Dependencies are installed from a hash-pinned lock file.

```
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m evsigner.demo                  # valid recorded range       -> exit 0
.venv/bin/python -m evsigner.demo --altered-leaf   # one leaf altered           -> exit 1
.venv/bin/python -m pytest                         # default suite, offline     -> 80 passed
```

`--altered-leaf` prints `REJECTED (END_STATE): replayed frontier != proven B1 frontier` and `signing calls: 0`.

**Troubleshooting:** if no pre-built wheel matches your Python version, pip builds that dependency from its
hash-pinned source distribution, which needs a C compiler. In one fresh-clone check on Python 3.15.0 (macOS arm64),
`ckzg` was built this way and installation succeeded. Python 3.12 remains the stated requirement; other versions are
not supported claims.

## What the guarantee is, and is not

**Trusted anchor.** The configuration fixes one Ethereum block (number, hash). For the bundled fixture, that block's
hash was the `finalized` tag on two RPC providers at recording time. That is provider agreement. **Nothing here
verifies Ethereum consensus.** If the anchor is wrong, everything derived from it is wrong.

**Trusted host.** The signer is an ordinary local process, and the key sits in its memory. Anything that controls the
host can sign anything. This project gives **no protection against host compromise** and no exclusive signing
authority. With the public test key above, anyone can produce signatures from that address anyway. The demonstrated
property is about what *this signer code* will sign, not about who else can sign.

**What the proofs authenticate, relative to the anchor:**
1. **Headers:** `keccak(last header) == anchor hash`, and each `parentHash` links back to B0. This authenticates every
   header's `stateRoot`.
2. **Hook account:** an account proof under `stateRoot` (key `keccak(hook)`) gives the hook's `codeHash` and
   `storageRoot`. The `codeHash` must equal the configured pin.
3. **Hook storage:** storage proofs give `count` (slot 135) and the frontier `branch[i]` (slot `103+i`, for each set
   bit `i` of `count`) at B0 and B1. Values come from the proof nodes; RPC-reported `value` fields are ignored.
4. **Leaves:** the ordered message IDs are **unauthenticated input**. They are accepted only because replaying them
   from the proven B0 frontier reproduces the proven B1 count, frontier and root.

**Not authenticated: recorded RPC responses used for comparison.** `fixtures/evidence_bundle.json` also holds
`rpc_latest_checkpoint_root`, the result of `eth_call latestCheckpoint()` at B1, recorded from one RPC provider. It is
a **comparison value, not authenticated evidence**. The signer never reads it. Tests use it only as an extra,
independently computed reference that would expose a consistently wrong `root()` implementation. Who supplied each
fixture value is in `fixtures/PROVENANCE.md`.

### Assumptions behind the intermediate checkpoints

The proofs authenticate only the tree state at the two endpoints, B0 and B1. Each intermediate root (after the k-th
replayed leaf) is *inferred*. The inference holds if all of the following are true:

| Assumption | How it was checked (for the pinned deployment) |
|---|---|
| The anchor is a canonical block, so B0 and B1 are states of one canonical chain | **Not checked.** This is the trusted-anchor assumption |
| The hook's code is the pinned code at both endpoints and could not be swapped in between | The codeHash is proven at B0 and at B1. The deployed runtime is not a proxy (EIP-1967 slots empty) and contains no `DELEGATECALL`, `CALLCODE` or `SELFDESTRUCT` (disassembly, 2026-12-01) |
| In that code, `_tree` (slots 103–135) changes only through `MerkleLib.insert`, one leaf per call, `count` + 1 each time | Sourcify full-match source for the pinned bytecode: `_tree` is written only in `_postDispatch` → `_tree.insert(id)`. The storage layout has no mappings or dynamic arrays, so no other write can land in slots 103–135 |
| `count` stays below `2^32 − 1` (`MAX_LEAVES`) | Enforced by the contract and by `insert()` here |
| keccak256 is collision-resistant on 64-byte inputs | Cryptographic assumption. With fixed depth 32, a different leaf sequence (or frontier) reaching the same B1 root and count would need a collision |

Under these assumptions, the replayed leaves are exactly the ones the contract inserted between B0 and B1, in order.
Each intermediate root is the root the contract held right after the corresponding insertion. That state may have
existed only transiently, inside a block.

Two things this does **not** imply. `postDispatch` is callable by anyone, provided the message ID equals the mailbox's
`latestDispatchedId`, so a leaf proves the hook inserted that ID, not that the ID is a unique message. And nothing
here says anything about the message contents.

**Why the whole range is verified first.** `sign_range` finishes every check, including the terminal B1 agreement,
before the first signing call. A range whose early checkpoints are valid but whose end does not match produces
**zero** signatures. Tests instrument the only key-use point and assert it is never called for invalid requests.

**Duplicate requests.** Signing is deterministic (RFC 6979): the same evidence returns byte-identical signatures. No
replay state is kept.

## Evidence format

The request has exactly these keys. Anything else, including a root, digest, message ID, checkpoint, origin, hook,
anchor or key, is rejected.

```json
{
  "headers": ["0xf90278a0…", "…"],                // RLP block headers B0..anchor, consecutive
  "b0": 26534618, "b1": 26534648,                 // blocks whose hook state is proven
  "proofs": {
    "26534618": {"accountProof": ["0x…"], "storageProof": [{"key": "0x87", "proof": ["0x…"]}, "…"]},
    "26534648": {"accountProof": ["0x…"], "storageProof": ["…"]}
  },                                              // eth_getProof output for slots 103..135
  "leaves": ["0x522d…", "0x80de…", "0x6707…"]     // message IDs for indices c0..c1-1, in order
}
```

Each returned checkpoint carries the Hyperlane-shaped `value`, the **internal** `signing_hash`, the **EIP-191 digest**
the key signs, and the signature (`r`, `s`, `v` in {27, 28}).

## What the default tests check (offline, redistributable material only)

| Suite | Tests | Checks |
|---|---|---|
| `tests/test_upstream_vectors.py` | 15 | **Independent format oracle.** Hyperlane's own test data (Apache-2.0): domain hash (3 vectors), incremental tree (5 vectors), and a `CheckpointWithMessageId` signing hash plus 3 validator signatures that recover through our EIP-191 digest. Also wrong origin, unprefixed hash and little-endian index |
| `tests/test_verify.py` | 20 | Recorded mainnet evidence verifies. Changed, reordered, omitted or extra leaves; altered account or storage proofs; missing frontier slot; untrusted anchor; tampered header; wrong hook or codeHash. A deliberately buggy `insert` is caught by the proven, EVM-written frontier. A consistently buggy `root` is caught by the upstream merkle vectors, and also differs from the recorded `eth_call` comparison value (an RPC response, not authenticated evidence) |
| `tests/test_signer.py` | 45 | Signing after full verification. Signatures recover to the test address. Every negative case, including a valid prefix with an invalid end, caller-supplied values, malformed or oversized requests and wrong config, asserts **zero signing calls** |

`tests/conftest.py` makes Python socket connections fail during each test. The default tests therefore don't open
network connections through Python sockets. That does not make installation offline: `pip install` downloads the
pinned packages. Nor does it cover code outside the test suite, such as the optional fetch script.

**Not in the default suite:** a comparison with a real Hyperlane validator's published checkpoint for a mainnet
intermediate index. That needs an external object this repository does not distribute; see `optional/README.md`.
The upstream vectors check the same format on synthetic inputs.

## Supported deployment and revisions

| Item | Value |
|---|---|
| Chain | Ethereum mainnet, 21-field block headers (layout as of 2026-12). Other header shapes are rejected |
| Hook | `0x48e6c30B97748d1e2e03bf3e9FbE3890ca5f8CCA` (Hyperlane registry `chains/ethereum/addresses.yaml`) |
| codeHash pin | `0x58e2f8b90f45a9ec231e27271194d705eb41a04cc3f36859f2aed282a5bbbfbe` (Sourcify full match, solc 0.8.19, deployed at block 18,422,621) |
| Storage layout | `_tree.branch[0..31]` at slots 103–134, `_tree.count` at 135 |
| Checkpoint format | `hyperlane-xyz/hyperlane-monorepo@5e9627d65c18ed4c6f4e4c98ab223b8b22d5fc67` |
| Recorded fixture | Blocks 26534618–26534648, indices 332574–332576 (`fixtures/PROVENANCE.md`) |

## Not included

Consensus or light-client verification; anchor updates or rollback protection; host isolation or enclaves;
production key support; Hyperlane agent integration (the agent's signer interface takes a bare hash); other chains or
hooks; any policy language. One recorded 3-leaf range is the only mainnet fixture.

## Experimental: read-only shadow verification

`shadow/` is an **experimental** diagnostic, outside the v0.1.0 interface. It collects live evidence for a bounded
range, verifies it with the released verifier, and compares the result with a validator's published checkpoints. It
never signs. See `shadow/README.md`.

## Development and review status

Developed with AI assistance. Validation includes the documented tests and recorded fixtures. This project has not
undergone an independent security audit.

## Layout

```
evsigner/hyperlane.py      header/account/storage proof verification, tree replay, checkpoint digest
evsigner/signer.py         evidence-only signing entry point (HyperlaneEvidenceSigner.sign_range)
evsigner/demo.py           offline demo
fixtures/                  trusted anchor + recorded evidence (see PROVENANCE.md)
tests/                     default offline suite; tests/vectors/hyperlane/ holds upstream vectors
optional/                  external compatibility check (explicit fetch; not run by default)
THIRD_PARTY_NOTICES.md     attribution and licences of adapted or included material
LICENSE                    Apache License 2.0 (this project's original code)
LICENSES/                  licence texts for included third-party material
CONTRIBUTING.md            what contributions fit, and how they are checked
RELEASE_NOTES.md           per-version notes
```

## Licence

This project's original code and documentation are licensed under the Apache License 2.0 (`LICENSE`).

Third-party material keeps its own licence and attribution. That includes the vendored Hyperlane test vectors
(Apache-2.0, `LICENSES/Apache-2.0-hyperlane-monorepo.md`) and the upstream code whose logic is adapted in
`evsigner/hyperlane.py`; see `THIRD_PARTY_NOTICES.md`. This project's licence does not change the licence of any
third-party material.
