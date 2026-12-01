"""Evidence-gated Hyperlane checkpoint signer. PUBLIC TEST-ONLY KEY; not for production use.

Assumptions:
  * Trusted anchor: the configured Ethereum block (number, hash) is trusted. Nothing here verifies consensus.
  * Trusted host: the key lives in this process's memory. Any code on the host can use it.
  * The test key is public and belongs to no Hyperlane validator or ISM set. Its signatures authorize nothing.

The only signing entry point is `HyperlaneEvidenceSigner.sign_range(request)`. The request carries evidence only:
    {"headers": [rlp hex, ...],                       # B0 .. anchor, consecutive, parent-linked
     "b0": int, "b1": int,                            # blocks whose hook state is proven
     "proofs": {"<b0>": eth_getProof, "<b1>": eth_getProof},
     "leaves": [bytes32 hex, ...]}                    # ordered message IDs for indices c0..c1-1 (unauthenticated)
Origin domain, hook, codeHash, anchor, limits and key come only from the constructor. The complete range is verified
before the first signing call. Every checkpoint is then derived internally and signed.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_hash.auto import keccak

from . import hyperlane as H

REQUEST_KEYS = {"headers", "b0", "b1", "proofs", "leaves"}
GETPROOF_KEYS = {"address", "accountProof", "balance", "codeHash", "nonce", "storageHash", "storageProof"}
STORAGE_ENTRY_KEYS = {"key", "value", "proof"}
TEST_KEY = keccak(b"evidence-gated-signer-poc | HYPERLANE TEST-ONLY KEY | public, never fund, never register")


class Reject(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class HLConfig:
    """Operator configuration. Never read from a request."""
    origin_domain: int            # Hyperlane domain id (Ethereum = 1); part of the signed domain hash
    hook: str                     # MerkleTreeHook address (0x, 20 bytes)
    code_hash: str                # pinned runtime codeHash of the hook
    anchor_number: int            # trusted block (number, hash)
    anchor_hash: str
    max_headers: int = 256
    max_leaves: int = 1024
    max_proof_nodes: int = 16
    max_node_bytes: int = 1024
    max_request_bytes: int = 1_000_000


def load_config(anchor_path=None, **overrides) -> HLConfig:
    path = Path(anchor_path) if anchor_path else Path(__file__).resolve().parents[1] / "fixtures" / "anchor.json"
    a = json.loads(path.read_text())["anchor"]
    base = dict(origin_domain=H.ORIGIN, hook=H.HOOK, code_hash=H.CODEHASH, anchor_number=a["number"],
                anchor_hash=a["hash"])
    base.update(overrides)
    return HLConfig(**base)


def _is_hex(s, nbytes=None):
    if not isinstance(s, str) or not s.startswith("0x") or len(s) % 2:
        return False
    try:
        b = bytes.fromhex(s[2:])
    except ValueError:
        return False
    return nbytes is None or len(b) == nbytes


class HyperlaneEvidenceSigner:
    def __init__(self, config: HLConfig, test_private_key: bytes):
        self._cfg = config
        self.__acct = Account.from_key(test_private_key)
        self.address = self.__acct.address

    def sign_range(self, request: dict) -> dict:
        """Verify the whole range, then derive and sign every checkpoint in it. Raises Reject before any signing."""
        checkpoints = self._verify(request)
        signed = [self._sign_checkpoint(cp) for cp in checkpoints]
        return dict(signer=self.address, origin_domain=self._cfg.origin_domain, hook=self._cfg.hook,
                    anchor=dict(number=self._cfg.anchor_number, hash=self._cfg.anchor_hash), checkpoints=signed)

    def _verify(self, request):
        cfg = self._cfg
        self._validate_shape(request)
        try:
            v = H.verify_range(request["headers"], request["b0"], request["b1"], request["proofs"],
                               request["leaves"], dict(number=cfg.anchor_number, hash=cfg.anchor_hash),
                               cfg.hook, cfg.code_hash)
        except H.Fail as e:
            raise Reject(e.code, e.detail) from None
        except Exception as e:  # malformed RLP or proof structure that passed the shape checks
            raise Reject("MALFORMED", type(e).__name__) from None
        out = []
        for idx in range(v["c0"], v["c1"]):
            root_, leaf = v["inter"][idx]
            internal, final = H.digest(cfg.origin_domain, H.hook_bytes32(cfg.hook), root_, idx, leaf)
            out.append(dict(index=idx, root=root_, message_id=leaf, internal=internal, final=final))
        return out

    def _validate_shape(self, r):
        cfg = self._cfg
        if not isinstance(r, dict) or set(r) != REQUEST_KEYS:
            extra = sorted(set(r) - REQUEST_KEYS) if isinstance(r, dict) else "?"
            raise Reject("REQUEST_FIELDS", f"request must have exactly {sorted(REQUEST_KEYS)}; extra={extra}")
        try:
            size = len(json.dumps(r))
        except (TypeError, ValueError):
            raise Reject("MALFORMED", "request is not JSON-serialisable") from None
        if size > cfg.max_request_bytes:
            raise Reject("TOO_LARGE", f"{size} bytes")
        for k in ("b0", "b1"):
            if type(r[k]) is not int or r[k] < 0:
                raise Reject("MALFORMED", f"{k} must be a non-negative int")
        hs, lv, pr = r["headers"], r["leaves"], r["proofs"]
        if not isinstance(hs, list) or len(hs) > cfg.max_headers:
            raise Reject("TOO_LARGE" if isinstance(hs, list) else "MALFORMED", "headers")
        if len(hs) < 2 or not all(_is_hex(h) for h in hs):
            raise Reject("MALFORMED", "headers")
        if not isinstance(lv, list) or len(lv) > cfg.max_leaves:
            raise Reject("TOO_LARGE" if isinstance(lv, list) else "MALFORMED", "leaves")
        if not all(_is_hex(x, 32) for x in lv):
            raise Reject("MALFORMED", "leaves must be bytes32 hex")
        if not isinstance(pr, dict) or set(pr) != {str(r["b0"]), str(r["b1"])}:
            raise Reject("MALFORMED", "proofs must be keyed by exactly b0 and b1")
        for p in pr.values():
            if not isinstance(p, dict) or not set(p) <= GETPROOF_KEYS or not {"accountProof", "storageProof"} <= set(p):
                raise Reject("MALFORMED", "proof object shape")
            if not isinstance(p["accountProof"], list) or not isinstance(p["storageProof"], list) \
                    or len(p["storageProof"]) > H.DEPTH + 1:
                raise Reject("MALFORMED", "proof lists")
            groups = [p["accountProof"]]
            for sp in p["storageProof"]:
                if not isinstance(sp, dict) or not set(sp) <= STORAGE_ENTRY_KEYS or "proof" not in sp \
                        or not _is_hex(sp.get("key", "")) or not isinstance(sp["proof"], list):
                    raise Reject("MALFORMED", "storage proof entry")
                groups.append(sp["proof"])
            if any(len(g) > cfg.max_proof_nodes for g in groups):
                raise Reject("TOO_LARGE", "proof depth")
            if not all(_is_hex(n) and len(n) // 2 - 1 <= cfg.max_node_bytes for g in groups for n in g):
                raise Reject("MALFORMED", "proof node")

    def _sign_checkpoint(self, cp):
        signable = encode_defunct(primitive=cp["internal"])   # EIP-191: "\x19Ethereum Signed Message:\n32" || internal
        sig = self._raw_sign(signable)
        if sig.message_hash != cp["final"]:
            raise AssertionError("EIP-191 digest mismatch")
        return dict(
            value=dict(checkpoint=dict(merkle_tree_hook_address="0x" + H.hook_bytes32(self._cfg.hook).hex(),
                                       mailbox_domain=self._cfg.origin_domain, root="0x" + cp["root"].hex(),
                                       index=cp["index"]),
                       message_id="0x" + cp["message_id"].hex()),
            internal_signing_hash="0x" + cp["internal"].hex(),
            eip191_digest="0x" + cp["final"].hex(),
            signature=dict(r=hex(sig.r), s=hex(sig.s), v=sig.v), signature_hex="0x" + sig.signature.hex())

    def _raw_sign(self, signable):
        """The single point where the key is used. Tests instrument this to prove zero calls on rejection."""
        return self.__acct.sign_message(signable)
