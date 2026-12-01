"""Evidence verification: recorded mainnet fixture (fixtures/), plus deliberate mutations of it.

RECORDED: fixtures/evidence_bundle.json, fixtures/anchor.json (unmodified).
MUTATED (synthetic): every negative case alters a copy of the recorded fixture or a pinned value.
"""
import copy
import json
from pathlib import Path

import pytest
from eth_hash.auto import keccak

from evsigner import hyperlane as H

FX = Path(__file__).resolve().parents[1] / "fixtures"
BUNDLE = json.loads((FX / "evidence_bundle.json").read_text())
ANCHOR = json.loads((FX / "anchor.json").read_text())["anchor"]
MERKLE_VECTORS = json.loads((Path(__file__).resolve().parent / "vectors/hyperlane/merkle.json").read_text())


def run(bundle=None, anchor=None, hook=H.HOOK, codehash=H.CODEHASH):
    b = bundle or copy.deepcopy(BUNDLE)
    return H.verify_range(b["headers"], b["b0"], b["b1"], b["proofs"], b["leaves"], anchor or dict(ANCHOR),
                          hook, codehash)


def code(**kw):
    with pytest.raises(H.Fail) as e:
        run(**kw)
    return e.value.code


def mut(fn):
    b = copy.deepcopy(BUNDLE)
    fn(b)
    return b


def flip(hexstr, pos=-3):
    raw = bytearray(bytes.fromhex(hexstr[2:]))
    raw[pos] ^= 1
    return "0x" + raw.hex()


# ---------------------------------------------------------------- positive (RECORDED)
def test_recorded_range_verifies():
    r = run()
    assert r["c1"] - r["c0"] == len(BUNDLE["leaves"]) == 3
    assert sorted(r["inter"]) == list(range(r["c0"], r["c1"]))


def test_terminal_root_matches_recorded_eth_call():
    # comparison value only: an RPC response recorded at fetch time, not authenticated evidence
    assert "0x" + run()["end_root"].hex() == BUNDLE["rpc_latest_checkpoint_root"]


def test_minimal_frontier_is_sufficient():
    r = run()
    assert sum(1 for x in r["f0"] if any(x)) <= bin(r["c0"]).count("1")


# ---------------------------------------------------------------- leaves (unauthenticated input)
def test_changed_leaf():
    assert code(bundle=mut(lambda b: b["leaves"].__setitem__(0, flip(b["leaves"][0])))) == "END_STATE"


def test_reordered_leaves():
    assert code(bundle=mut(lambda b: b["leaves"].__setitem__(slice(0, 2), b["leaves"][1::-1]))) == "END_STATE"


def test_reordered_last_two_leaves():
    assert code(bundle=mut(lambda b: b["leaves"].__setitem__(slice(-2, None), b["leaves"][:-3:-1]))) == "END_STATE"


def test_omitted_leaf():
    assert code(bundle=mut(lambda b: b["leaves"].pop())) == "LEAF_COUNT"


def test_extra_leaf():
    assert code(bundle=mut(lambda b: b["leaves"].append("0x" + "11" * 32))) == "LEAF_COUNT"


# ---------------------------------------------------------------- proofs and anchor
def test_altered_storage_proof_node():
    def f(b):
        sp = next(s for s in b["proofs"][str(b["b1"])]["storageProof"] if int(s["key"], 16) == H.COUNT_SLOT)
        sp["proof"][-1] = flip(sp["proof"][-1])
    assert code(bundle=mut(f)) == "BAD_PROOF"


def test_altered_account_proof_node():
    def f(b):
        ap = b["proofs"][str(b["b0"])]["accountProof"]
        ap[-1] = flip(ap[-1])
    assert code(bundle=mut(f)) == "BAD_PROOF"


def test_rpc_value_fields_are_ignored():
    def f(b):
        for s in b["proofs"][str(b["b1"])]["storageProof"]:
            s["value"] = "0xdeadbeef"
    run(bundle=mut(f))  # still passes: values come from the proof nodes, not the JSON


def test_missing_required_frontier_slot():
    c0 = run()["c0"]
    needed = H.BRANCH0 + ((c0 & -c0).bit_length() - 1)  # branch slot of the lowest set bit of c0

    def f(b):
        b["proofs"][str(b["b0"])]["storageProof"] = [
            s for s in b["proofs"][str(b["b0"])]["storageProof"] if int(s["key"], 16) != needed]
    assert code(bundle=mut(f)) == "MISSING_SLOT"


def test_unneeded_branch_slot_may_be_omitted():
    c0 = run()["c0"]
    unneeded = next(H.BRANCH0 + i for i in range(H.DEPTH) if not (c0 >> i) & 1)

    def f(b):
        b["proofs"][str(b["b0"])]["storageProof"] = [
            s for s in b["proofs"][str(b["b0"])]["storageProof"] if int(s["key"], 16) != unneeded]
    run(bundle=mut(f))  # only count and the set-bit branch slots are required


def test_untrusted_anchor_hash():
    assert code(anchor=dict(ANCHOR, hash="0x" + "00" * 32)) == "UNTRUSTED_ANCHOR"


def test_anchor_number_mismatch():
    assert code(anchor=dict(ANCHOR, number=ANCHOR["number"] + 1)) == "UNTRUSTED_ANCHOR"


def test_tampered_intermediate_header():
    assert code(bundle=mut(lambda b: b["headers"].__setitem__(0, flip(b["headers"][0], 100)))) == "UNTRUSTED_ANCHOR"


# ---------------------------------------------------------------- pins
def test_wrong_hook_address():
    assert code(hook="0x" + "11" * 20) == "BAD_PROOF"


def test_wrong_code_hash_pin():
    assert code(codehash="0x" + "22" * 32) == "WRONG_CODE"


# ---------------------------------------------------------------- our tree code is checked by things it did not produce
def test_buggy_insert_is_caught_by_evm_written_frontier(monkeypatch):
    def buggy(branch, count, node):  # wrong hash order at every level
        count += 1
        size = count
        for i in range(H.DEPTH):
            if size & 1:
                branch[i] = node
                return count
            node = keccak(node + branch[i])
            size //= 2
    monkeypatch.setattr(H, "insert", buggy)
    assert code() == "END_STATE"


def test_buggy_root_is_caught_by_upstream_vectors_and_eth_call(monkeypatch):
    real = H.root
    monkeypatch.setattr(H, "root", lambda br, c: keccak(real(br, c)))  # self-consistent on both sides of END_STATE
    r = run()  # the replay check alone cannot see a consistently wrong root() ...
    assert "0x" + r["end_root"].hex() != BUNDLE["rpc_latest_checkpoint_root"]  # ... the recorded RPC comparison value differs
    t = MERKLE_VECTORS[0]
    br, c = [b"\x00" * 32] * 32, 0
    for p in t["proofs"]:
        c = H.insert(br, c, bytes.fromhex(p["leaf"][2:]))
    assert "0x" + H.root(br, c).hex() != t["expectedRoot"]  # ... and so can Hyperlane's vector
