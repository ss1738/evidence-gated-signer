"""Evidence-gated signer: positive cases on the recorded fixture; every negative case is a synthetic mutation.

Each negative case wraps the single key-use point `_raw_sign` with a counter and asserts it was called ZERO times.
An exception raised after a signing call would fail these tests.
"""
import copy
import inspect
import json
from pathlib import Path

import pytest
from eth_keys import keys

import evsigner
from evsigner import HyperlaneEvidenceSigner, Reject, load_config
from evsigner import hyperlane as H

FX = Path(__file__).resolve().parents[1] / "fixtures"
BUNDLE = json.loads((FX / "evidence_bundle.json").read_text())
REQUEST = {k: BUNDLE[k] for k in ("headers", "b0", "b1", "proofs", "leaves")}


def counted_signer(cfg=None):
    s = HyperlaneEvidenceSigner(cfg or load_config(), evsigner.TEST_KEY)
    real = s._raw_sign
    s.calls = 0

    def wrapped(signable):
        s.calls += 1
        return real(signable)
    s._raw_sign = wrapped
    return s


def req(**kw):
    r = copy.deepcopy(REQUEST)
    r.update(kw)
    return r


def rejected(request, cfg=None):
    s = counted_signer(cfg)
    with pytest.raises(Reject) as e:
        s.sign_range(request)
    assert s.calls == 0, "signing function was called for an invalid request"
    return e.value.code


def flip(h, pos=-3):
    b = bytearray(bytes.fromhex(h[2:]))
    b[pos] ^= 1
    return "0x" + b.hex()


# ======================================================================== positive (RECORDED)
def test_recorded_range_signs_every_checkpoint_after_verification():
    s = counted_signer()
    cps = s.sign_range(req())["checkpoints"]
    c1 = cps[-1]["value"]["checkpoint"]["index"] + 1
    assert [c["value"]["checkpoint"]["index"] for c in cps] == list(range(c1 - len(REQUEST["leaves"]), c1))
    assert s.calls == len(cps) == 3  # proves the counter intercepts real signing


def test_signatures_recover_to_configured_test_address():
    out = counted_signer().sign_range(req())
    for c in out["checkpoints"]:
        sig = c["signature"]
        rec = keys.Signature(vrs=(sig["v"] - 27, int(sig["r"], 16), int(sig["s"], 16))) \
            .recover_public_key_from_msg_hash(bytes.fromhex(c["eip191_digest"][2:])).to_checksum_address()
        assert rec == out["signer"]
        assert c["internal_signing_hash"] != c["eip191_digest"]


def test_checkpoints_match_recorded_expectations():
    cps = {c["value"]["checkpoint"]["index"]: c["value"] for c in counted_signer().sign_range(req())["checkpoints"]}
    # message IDs: eth_getLogs InsertedIntoTree at recording time (they are also the request's leaves)
    assert [v["message_id"] for _, v in sorted(cps.items())] == REQUEST["leaves"]
    # terminal root vs eth_call latestCheckpoint() at B1: a recorded RPC response, a comparison value, NOT authenticated
    assert cps[max(cps)]["checkpoint"]["root"] == BUNDLE["rpc_latest_checkpoint_root"]


def test_hook_is_encoded_as_hyperlane_h256():
    c = counted_signer().sign_range(req())["checkpoints"][0]["value"]["checkpoint"]
    assert c["merkle_tree_hook_address"] == "0x" + "00" * 12 + H.HOOK[2:]


def test_repeat_request_is_byte_identical():
    s = counted_signer()
    assert s.sign_range(req()) == s.sign_range(req())  # RFC 6979: idempotent, no replay state


def test_only_evidence_entry_point():
    public = {n for n, _ in inspect.getmembers(HyperlaneEvidenceSigner, inspect.isfunction) if not n.startswith("_")}
    assert public == {"sign_range"}
    assert list(inspect.signature(HyperlaneEvidenceSigner.sign_range).parameters) == ["self", "request"]


# ======================================================================== negative (MUTATED), zero signing calls
def test_changed_leaf():
    assert rejected(req(leaves=[flip(REQUEST["leaves"][0])] + REQUEST["leaves"][1:])) == "END_STATE"


def test_omitted_leaf():
    assert rejected(req(leaves=REQUEST["leaves"][:-1])) == "LEAF_COUNT"


def test_reordered_leaves():
    lv = REQUEST["leaves"]
    assert rejected(req(leaves=[lv[1], lv[0]] + lv[2:])) == "END_STATE"


def test_extra_leaf():
    assert rejected(req(leaves=REQUEST["leaves"] + ["0x" + "11" * 32])) == "LEAF_COUNT"


def test_valid_prefix_then_invalid_terminal_leaf():
    lv = REQUEST["leaves"]
    assert rejected(req(leaves=lv[:-1] + [flip(lv[-1])])) == "END_STATE"


def test_invalid_storage_proof():
    r = req()
    sp = next(s for s in r["proofs"][str(r["b1"])]["storageProof"] if int(s["key"], 16) == H.COUNT_SLOT)
    sp["proof"][-1] = flip(sp["proof"][-1])
    assert rejected(r) == "BAD_PROOF"


def test_invalid_account_proof():
    r = req()
    ap = r["proofs"][str(r["b0"])]["accountProof"]
    ap[-1] = flip(ap[-1])
    assert rejected(r) == "BAD_PROOF"


def test_tampered_header_chain():
    r = req()
    r["headers"][1] = flip(r["headers"][1], 100)
    assert rejected(r) == "UNTRUSTED_ANCHOR"


def test_truncated_header_chain():
    assert rejected(req(headers=REQUEST["headers"][:-1])) == "UNTRUSTED_ANCHOR"


def test_wrong_anchor_config():
    assert rejected(req(), load_config(anchor_hash="0x" + "00" * 32)) == "UNTRUSTED_ANCHOR"


def test_wrong_hook_config():
    assert rejected(req(), load_config(hook="0x" + "11" * 20)) == "BAD_PROOF"


def test_wrong_code_hash_config():
    assert rejected(req(), load_config(code_hash="0x" + "22" * 32)) == "WRONG_CODE"


def test_b1_outside_authenticated_chain():
    r = req(b1=REQUEST["b1"] + 1)
    r["proofs"] = {str(r["b0"]): REQUEST["proofs"][str(r["b0"])], str(r["b1"]): REQUEST["proofs"][str(REQUEST["b1"])]}
    assert rejected(r) == "UNTRUSTED_ANCHOR"


@pytest.mark.parametrize("field,value", [
    ("digest", "0x" + "11" * 32), ("root", "0x" + "11" * 32), ("message_id", "0x" + "11" * 32),
    ("checkpoint", {"index": 1, "root": "0x00"}), ("index", 5), ("origin_domain", 2), ("hook", "0x" + "11" * 20),
    ("anchor", {"number": 1, "hash": "0x00"}), ("code_hash", "0x00"), ("private_key", "0x" + "01" * 32),
    ("key", "0x" + "01" * 32), ("policy", "any"),
])
def test_caller_supplied_values_and_config_rejected(field, value):
    assert rejected(req(**{field: value})) == "REQUEST_FIELDS"


def test_digest_only_request_rejected():
    assert rejected({"digest": "0x" + "11" * 32}) == "REQUEST_FIELDS"


@pytest.mark.parametrize("mutation,expect", [
    (dict(b0=True), "MALFORMED"),
    (dict(b0=-1), "MALFORMED"),
    (dict(leaves=["0x1234"]), "MALFORMED"),
    (dict(leaves="0x" + "11" * 32), "MALFORMED"),
    (dict(headers=["0xzz", "0x00"]), "MALFORMED"),
    (dict(headers=["0x01", "0x02"]), "UNSUPPORTED_HEADER"),   # valid RLP byte strings, not 21-field headers
    (dict(headers=["0xc5", "0xc5"]), "MALFORMED"),            # truncated RLP list
    (dict(proofs={}), "MALFORMED"),
])
def test_malformed_requests(mutation, expect):
    assert rejected(req(**mutation)) == expect


def test_unknown_key_inside_proof_object():
    r = req()
    r["proofs"][str(r["b0"])]["root"] = "0x" + "11" * 32
    assert rejected(r) == "MALFORMED"


def test_too_many_leaves():
    assert rejected(req(), load_config(max_leaves=2)) == "TOO_LARGE"


def test_request_too_large():
    assert rejected(req(), load_config(max_request_bytes=10_000)) == "TOO_LARGE"


def test_too_many_headers():
    assert rejected(req(), load_config(max_headers=5)) == "TOO_LARGE"


def test_oversized_proof_node():
    r = req()
    r["proofs"][str(r["b0"])]["accountProof"][0] = "0x" + "aa" * 5000
    assert rejected(r) == "MALFORMED"
