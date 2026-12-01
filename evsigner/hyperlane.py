"""Verification of Hyperlane MerkleTreeHook state against an explicitly trusted Ethereum block anchor.

Pure functions, no network, no keys.

  authenticate_headers  The last header hashes to the trusted anchor; parentHash links back to the first header.
                        This authenticates each header's stateRoot RELATIVE TO THE ANCHOR. It does not verify
                        consensus.
  proven_state          The account proof gives the hook's codeHash (must equal the pin) and storageRoot. Storage
                        proofs give count (slot 135) and the frontier branch[i] (slot 103+i, for set bits of count).
                        Values come from proof nodes only; RPC "value" fields are ignored.
  verify_range          Proven state at B0 and B1. Replays the supplied ordered leaves with MerkleLib.insert and
                        requires the replayed count, frontier and root to equal the proven B1 state.
  digest                Hyperlane CheckpointWithMessageId signing_hash, and its EIP-191 digest.

Deployment this targets (pinned by the caller's configuration, defaults below): Ethereum mainnet MerkleTreeHook
0x48e6c30B97748d1e2e03bf3e9FbE3890ca5f8CCA, runtime codeHash CODEHASH (Sourcify full match: solc 0.8.19, storage
_tree at slot 103). Headers must have the 21-field layout used on Ethereum mainnet as of 2026-12. Any other shape
is rejected.

MerkleLib logic is a port of Hyperlane's Merkle.sol (MIT OR Apache-2.0; credits Celo Labs; based on the eth2 deposit
contract, CC0-1.0). The digest is a port of CheckpointLib.sol / hyperlane-core. See THIRD_PARTY_NOTICES.md.
"""
from __future__ import annotations

import rlp
from eth_hash.auto import keccak
from trie import HexaryTrie
from trie.exceptions import BadTrieProof

HOOK = "0x48e6c30b97748d1e2e03bf3e9fbe3890ca5f8cca"
ORIGIN = 1
CODEHASH = "0x58e2f8b90f45a9ec231e27271194d705eb41a04cc3f36859f2aed282a5bbbfbe"
BRANCH0, COUNT_SLOT, DEPTH = 103, 135, 32
H_PARENT, H_STATE_ROOT, H_NUMBER, HEADER_FIELDS = 0, 3, 8, 21


class Fail(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------- MerkleLib
ZEROES = [b"\x00" * 32]
for _ in range(DEPTH - 1):
    ZEROES.append(keccak(ZEROES[-1] + ZEROES[-1]))


def root(branch, count):
    """MerkleLib.rootWithCtx: root of a depth-32 incremental tree from its frontier and leaf count."""
    cur = b"\x00" * 32
    for i in range(DEPTH):
        cur = keccak(branch[i] + cur) if (count >> i) & 1 else keccak(cur + ZEROES[i])
    return cur


def insert(branch, count, node):
    """MerkleLib.insert: mutates branch, returns the new count."""
    if count >= 2 ** DEPTH - 1:
        raise Fail("TREE_FULL")
    count += 1
    size = count
    for i in range(DEPTH):
        if size & 1:
            branch[i] = node
            return count
        node = keccak(branch[i] + node)
        size //= 2
    raise AssertionError("unreachable")


# ---------------------------------------------------------------- checkpoint format
def hook_bytes32(address: str) -> bytes:
    """A 20-byte address, left-padded to Hyperlane's H256."""
    return bytes(12) + bytes.fromhex(address[2:])


def digest(origin: int, hook32: bytes, root_: bytes, index: int, msg_id: bytes):
    """Returns (internal signing_hash, EIP-191 digest that the key signs)."""
    domain_hash = keccak(origin.to_bytes(4, "big") + hook32 + b"HYPERLANE")
    internal = keccak(domain_hash + root_ + index.to_bytes(4, "big") + msg_id)
    return internal, keccak(b"\x19Ethereum Signed Message:\n32" + internal)


# ---------------------------------------------------------------- evidence verification
def _b(h):
    return bytes.fromhex(h[2:])


def _proof(root_hash, key, nodes, what):
    try:
        return HexaryTrie.get_from_proof(root_hash, key, [rlp.decode(_b(n)) for n in nodes])
    except (BadTrieProof, rlp.exceptions.DecodingError, ValueError, TypeError, IndexError) as e:
        raise Fail("BAD_PROOF", f"{what}: {type(e).__name__}") from None


def authenticate_headers(headers_hex, anchor):
    raw = [_b(h) for h in headers_hex]
    dec = [rlp.decode(r) for r in raw]
    if any(not isinstance(d, list) or len(d) != HEADER_FIELDS for d in dec):
        raise Fail("UNSUPPORTED_HEADER")
    if keccak(raw[-1]) != _b(anchor["hash"]) or int.from_bytes(dec[-1][H_NUMBER], "big") != anchor["number"]:
        raise Fail("UNTRUSTED_ANCHOR", "last header is not the trusted anchor")
    for i in range(len(raw) - 1, 0, -1):
        if dec[i][H_PARENT] != keccak(raw[i - 1]):
            raise Fail("UNTRUSTED_ANCHOR", f"broken parent link at {i}")
    return {int.from_bytes(d[H_NUMBER], "big"): d[H_STATE_ROOT] for d in dec}


def proven_state(state_root, pr, hook=HOOK, codehash=CODEHASH):
    acct = _proof(state_root, keccak(_b(hook)), pr["accountProof"], "account")
    if not acct:
        raise Fail("BAD_PROOF", "no account at hook address")
    _nonce, _bal, storage_root, code_hash = rlp.decode(acct)
    if code_hash != _b(codehash):
        raise Fail("WRONG_CODE", "0x" + code_hash.hex())
    vals = {}
    for sp in pr["storageProof"]:  # sp["value"] (RPC-reported) is deliberately ignored
        slot = int(sp["key"], 16)
        v = _proof(storage_root, keccak(slot.to_bytes(32, "big")), sp["proof"], f"slot {slot}")
        vals[slot] = int.from_bytes(rlp.decode(v), "big") if v else 0
    if COUNT_SLOT not in vals:
        raise Fail("MISSING_SLOT", "count")
    count = vals[COUNT_SLOT]
    if any(BRANCH0 + i not in vals for i in range(DEPTH) if (count >> i) & 1):
        raise Fail("MISSING_SLOT", "frontier")
    branch = [vals[BRANCH0 + i].to_bytes(32, "big") if (count >> i) & 1 else b"\x00" * 32 for i in range(DEPTH)]
    return count, branch


def verify_range(headers, b0, b1, proofs, leaves_hex, anchor, hook=HOOK, codehash=CODEHASH):
    """Authenticate B0/B1 hook state under the anchor, replay all leaves, require terminal agreement.
    Returns checkpoints (index -> (root, leaf)) only after the complete range has verified."""
    roots = authenticate_headers(headers, anchor)
    if b0 not in roots or b1 not in roots or b1 <= b0:
        raise Fail("UNTRUSTED_ANCHOR", "B0/B1 not in authenticated chain")
    c0, f0 = proven_state(roots[b0], proofs[str(b0)], hook, codehash)
    c1, f1 = proven_state(roots[b1], proofs[str(b1)], hook, codehash)
    leaves = [_b(x) for x in leaves_hex]  # unauthenticated input
    if len(leaves) != c1 - c0 or c1 <= c0:
        raise Fail("LEAF_COUNT", f"{len(leaves)} leaves for counts {c0}->{c1}")
    br, cnt, inter = list(f0), c0, {}
    for leaf in leaves:
        cnt = insert(br, cnt, leaf)
        inter[cnt - 1] = (root(br, cnt), leaf)
    replayed_frontier = [br[i] if (cnt >> i) & 1 else b"\x00" * 32 for i in range(DEPTH)]
    if cnt != c1 or replayed_frontier != f1:
        raise Fail("END_STATE", "replayed frontier != proven B1 frontier")
    if root(br, cnt) != root(f1, c1):
        raise Fail("END_STATE", "root mismatch")
    return dict(c0=c0, c1=c1, f0=f0, f1=f1, leaves=leaves, inter=inter, end_root=root(f1, c1))
