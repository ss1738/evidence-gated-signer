# Fixture provenance

Recorded on 2026-12-01 with read-only public RPC calls. The recording script is not part of this package.

## `anchor.json`: trusted input

Block 26534648. Its hash was the `finalized` tag on PublicNode (`ethereum-rpc.publicnode.com`) and dRPC
(`eth.drpc.org`), equal on both at recording time. The header RLP was re-encoded from JSON, and its keccak matched both
providers' hash. **This is provider agreement, not consensus verification.** Using the file means trusting it.

## `evidence_bundle.json`

| Key | Source | Status in verification |
|---|---|---|
| `headers` (31) | `eth_getBlockByNumber` JSON from PublicNode and dRPC, RLP re-encoded | Authenticated relative to the anchor: hash plus parent links |
| `proofs` | `eth_getProof(hook, slots 103..135)` at B0 and B1, from dRPC | Authenticated against each header's `stateRoot`. `value` fields are ignored |
| `leaves` (3) | `eth_getLogs` `InsertedIntoTree` from PublicNode, ordered by index | Unauthenticated input; accepted only through terminal agreement |
| `rpc_latest_checkpoint_root` | `eth_call latestCheckpoint()` at B1, PublicNode | Comparison value only: an RPC response, not authenticated evidence. Never read by the signer |
| `published_checkpoint_url`, `published_checkpoint_validator` | Pointers only | Used by `optional/` |
| `provenance` | Recording notes | Informational |

This bundle derives from a larger research recording, which is kept privately. Two items were removed:
- the validator's published checkpoint object (redistribution terms unconfirmed);
- the hook's runtime bytecode (third-party compiled code, not needed).

No other values were changed.
