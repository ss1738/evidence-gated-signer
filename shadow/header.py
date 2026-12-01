"""JSON (eth_getBlockByNumber) -> RLP block header, for ONE explicitly supported schema.

Supported: the 21-field post-Prague Ethereum mainnet header (withdrawals, blob gas, parent beacon root, requestsHash).
Anything else raises Unsupported: missing fields, extra header-like fields (e.g. a future fork's addition), or a
pre-Prague shape. The RLP produced here is only an *input* to the released verifier, which authenticates it by
hashing to the configured anchor and checking parent links. Matching the RPC-reported "hash" is only a consistency
check.
"""
from __future__ import annotations

import re

import rlp
from eth_hash.auto import keccak

SCHEMA = "ethereum-mainnet-prague-21"
FIELDS = [  # (json key, kind, fixed byte length or None)
    ("parentHash", "data", 32), ("sha3Uncles", "data", 32), ("miner", "data", 20), ("stateRoot", "data", 32),
    ("transactionsRoot", "data", 32), ("receiptsRoot", "data", 32), ("logsBloom", "data", 256),
    ("difficulty", "qty", None), ("number", "qty", None), ("gasLimit", "qty", None), ("gasUsed", "qty", None),
    ("timestamp", "qty", None), ("extraData", "data", None), ("mixHash", "data", 32), ("nonce", "data", 8),
    ("baseFeePerGas", "qty", None), ("withdrawalsRoot", "data", 32), ("blobGasUsed", "qty", None),
    ("excessBlobGas", "qty", None), ("parentBeaconBlockRoot", "data", 32), ("requestsHash", "data", 32),
]
# Keys an RPC block object may carry that are NOT header fields and are ignored.
NON_HEADER_KEYS = {"hash", "size", "transactions", "uncles", "withdrawals", "totalDifficulty"}
_QTY = re.compile(r"^0x(0|[1-9a-f][0-9a-f]*)$")
_DATA = re.compile(r"^0x([0-9a-f]{2})*$")


class Unsupported(Exception):
    pass


def encode_header(block: dict) -> bytes:
    if not isinstance(block, dict):
        raise Unsupported("block is not an object")
    known = {k for k, _, _ in FIELDS}
    unknown = set(block) - known - NON_HEADER_KEYS
    if unknown:
        raise Unsupported(f"unknown fields {sorted(unknown)} (schema {SCHEMA})")
    missing = [k for k, _, _ in FIELDS if k not in block]
    if missing:
        raise Unsupported(f"missing fields {missing} (schema {SCHEMA})")
    items = []
    for key, kind, size in FIELDS:
        v = block[key]
        if not isinstance(v, str):
            raise Unsupported(f"{key} is not a hex string")
        if kind == "qty":
            if not _QTY.match(v):
                raise Unsupported(f"{key} is not a canonical quantity: {v!r}")
            n = int(v, 16)
            items.append(n.to_bytes((n.bit_length() + 7) // 8, "big"))
        else:
            if not _DATA.match(v):
                raise Unsupported(f"{key} is not lowercase even-length hex")
            b = bytes.fromhex(v[2:])
            if size is not None and len(b) != size:
                raise Unsupported(f"{key} has {len(b)} bytes, expected {size}")
            if key == "extraData" and len(b) > 32:
                raise Unsupported("extraData longer than 32 bytes")
            items.append(b)
    return rlp.encode(items)


def consistency_hash_ok(block: dict, raw: bytes) -> bool:
    """keccak(raw) equals the RPC-reported hash. A consistency check, not authentication."""
    return isinstance(block.get("hash"), str) and "0x" + keccak(raw).hex() == block["hash"].lower()
