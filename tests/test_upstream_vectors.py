"""Independent format oracle: Hyperlane's own test vectors (Apache-2.0; see tests/vectors/hyperlane/SOURCE.md).

These values were produced by Hyperlane code and tooling, not by this project. They check the domain hash, the
incremental tree, and the CheckpointWithMessageId signing_hash plus EIP-191 signing.
"""
import json
from pathlib import Path

import pytest
from eth_hash.auto import keccak
from eth_keys import keys

from evsigner import hyperlane as H

V = Path(__file__).resolve().parent / "vectors" / "hyperlane"
CP = json.loads((V / "checkpoint_with_message_id.json").read_text())


def message_id(m):  # HyperlaneMessage::write_to (hyperlane-core types/message.rs), then keccak256
    return keccak(m["version"].to_bytes(1, "big") + m["nonce"].to_bytes(4, "big") + m["origin"].to_bytes(4, "big")
                  + bytes.fromhex(m["sender"][2:]) + m["destination"].to_bytes(4, "big")
                  + bytes.fromhex(m["recipient"][2:]) + bytes.fromhex(m["body"][2:]))


def recover(final, sig_hex):
    b = bytes.fromhex(sig_hex[2:])
    return keys.Signature(vrs=(b[64] - 27, int.from_bytes(b[:32], "big"), int.from_bytes(b[32:64], "big"))) \
        .recover_public_key_from_msg_hash(final).to_checksum_address()


def vector_digest(origin=None, index=None, endian="big"):
    c = CP["checkpoint"]
    origin = c["mailbox_domain"] if origin is None else origin
    index = c["index"] if index is None else index
    if endian == "big":
        return H.digest(origin, bytes.fromhex(c["merkle_tree_hook_address"][2:]), bytes.fromhex(c["root"][2:]),
                        index, message_id(CP["message"]))
    dh = keccak(origin.to_bytes(4, "big") + bytes.fromhex(c["merkle_tree_hook_address"][2:]) + b"HYPERLANE")
    internal = keccak(dh + bytes.fromhex(c["root"][2:]) + index.to_bytes(4, "little") + message_id(CP["message"]))
    return internal, keccak(b"\x19Ethereum Signed Message:\n32" + internal)


@pytest.mark.parametrize("v", json.loads((V / "domainHash.json").read_text()))
def test_domain_hash_vectors(v):
    got = keccak(v["domain"].to_bytes(4, "big") + bytes.fromhex(v["mailbox"][2:]) + b"HYPERLANE")
    assert "0x" + got.hex() == v["expectedDomainHash"]


@pytest.mark.parametrize("t", json.loads((V / "merkle.json").read_text()), ids=lambda t: t["testName"])
def test_merkle_vectors(t):
    branch, count = [b"\x00" * 32] * 32, 0
    for p in t["proofs"]:  # the vectors' stated leaf values, in index order
        count = H.insert(branch, count, bytes.fromhex(p["leaf"][2:]))
    assert count == len(t["leaves"])
    assert "0x" + H.root(branch, count).hex() == t["expectedRoot"]


def test_checkpoint_with_message_id_signing_hash():
    internal, _ = vector_digest()
    assert "0x" + internal.hex() == CP["signing_hash"]


@pytest.mark.parametrize("s", CP["signatures"], ids=lambda s: s["validator"][:10])
def test_checkpoint_with_message_id_signatures_recover_via_eip191(s):
    _, final = vector_digest()
    assert recover(final, s["signature"]) == s["validator"]


def test_unprefixed_hash_does_not_recover_upstream_signature():
    internal, _ = vector_digest()
    assert recover(internal, CP["signatures"][0]["signature"]) != CP["signatures"][0]["validator"]


def test_wrong_origin_does_not_match_upstream():
    internal, final = vector_digest(origin=CP["checkpoint"]["mailbox_domain"] + 1)
    assert "0x" + internal.hex() != CP["signing_hash"]
    assert recover(final, CP["signatures"][0]["signature"]) != CP["signatures"][0]["validator"]


def test_little_endian_index_does_not_match_upstream():
    internal, _ = vector_digest(endian="little")
    assert "0x" + internal.hex() != CP["signing_hash"]
