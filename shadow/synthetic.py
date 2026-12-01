"""SYNTHETIC offline material for the shadow demo and tests. Never used by configure/collect/replay/compare.

Built from the redistributable v0.1.0 fixture (fixtures/evidence_bundle.json, fixtures/anchor.json):
  * headers_json  decoded from the recorded, authenticated RLP headers back into eth_getBlockByNumber-style JSON;
  * proofs        recorded eth_getProof objects, unchanged;
  * raw_logs      SYNTHETIC log records. Real message IDs and tree indices, but invented block/tx/log identities
                  (the v0.1.0 fixture did not record log metadata);
  * checkpoints   SYNTHETIC published checkpoints in Hyperlane's JSON layout, signed by a PUBLIC, label-derived
                  "synthetic validator" key. This stands in for a validator's files, which are not redistributed.
"""
from __future__ import annotations

import json
from pathlib import Path

import rlp
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_hash.auto import keccak

from evsigner import hyperlane as H

from .compare import T_INSERT
from .header import FIELDS

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_VALIDATOR_KEY = keccak(b"evsigner shadow | SYNTHETIC VALIDATOR TEST KEY | public, authorizes nothing")
SYNTHETIC_VALIDATOR = Account.from_key(SYNTHETIC_VALIDATOR_KEY).address


def rlp_header_to_json(raw: bytes) -> dict:
    items = rlp.decode(raw)
    out = {}
    for (key, kind, _), v in zip(FIELDS, items):
        out[key] = hex(int.from_bytes(v, "big")) if kind == "qty" else "0x" + v.hex()
    out["hash"] = "0x" + keccak(raw).hex()
    return out


def published_checkpoint(index, root_, msg_id, key=SYNTHETIC_VALIDATOR_KEY, origin=H.ORIGIN, hook=H.HOOK):
    internal, _ = H.digest(origin, H.hook_bytes32(hook), root_, index, msg_id)
    sig = Account.from_key(key).sign_message(encode_defunct(primitive=internal))
    doc = dict(value=dict(checkpoint=dict(merkle_tree_hook_address="0x" + H.hook_bytes32(hook).hex(),
                                          mailbox_domain=origin, root="0x" + root_.hex(), index=index),
                          message_id="0x" + msg_id.hex()),
               signature=dict(r="0x" + sig.r.to_bytes(32, "big").hex(), s="0x" + sig.s.to_bytes(32, "big").hex(),
                              v=sig.v),
               serialized_signature="0x" + sig.signature.hex())
    return json.dumps(doc).encode()


def offline_case():
    bundle = json.loads((ROOT / "fixtures/evidence_bundle.json").read_text())
    anchor = json.loads((ROOT / "fixtures/anchor.json").read_text())["anchor"]
    b0, b1 = bundle["b0"], bundle["b1"]
    headers_json = [rlp_header_to_json(bytes.fromhex(h[2:])) for h in bundle["headers"]]
    v = H.verify_range(bundle["headers"], b0, b1, bundle["proofs"], bundle["leaves"], anchor)
    raw_logs = []
    for k, (idx, leaf_hex) in enumerate(zip(range(v["c0"], v["c1"]), bundle["leaves"])):
        bn = b0 + 1 + 7 * k
        raw_logs.append(dict(
            address=H.HOOK, topics=[T_INSERT], removed=False, blockNumber=hex(bn),
            blockHash="0x" + keccak(b"synthetic block %d" % bn).hex(), transactionIndex=hex(3),
            transactionHash="0x" + keccak(b"synthetic tx %d" % k).hex(), logIndex=hex(10 + k),
            data="0x" + leaf_hex[2:] + idx.to_bytes(32, "big").hex()))
    checkpoints = {i: published_checkpoint(i, *v["inter"][i]) for i in range(v["c0"], v["c1"])}
    cfg = dict(header_schema="ethereum-mainnet-prague-21", chain_id=1, origin_domain=H.ORIGIN, hook=H.HOOK,
               code_hash=H.CODEHASH, b0=b0, b1=b1, anchor=dict(number=anchor["number"], hash=anchor["hash"]),
               validator=dict(checkpoint_base_url="synthetic://", expected_signer=SYNTHETIC_VALIDATOR,
                              expected_signer_basis="SYNTHETIC test key"))
    return cfg, headers_json, bundle["proofs"], raw_logs, checkpoints
