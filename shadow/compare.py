"""Offline: verify a collected range with the released verifier, then compare published checkpoints.

Outcomes, per inserted index:
  VERIFIED_MATCH           reconstruction authenticated; published checkpoint agrees on origin, hook, index, root and
                           message ID; its signature is well-formed, low-s and recovers (exact Hyperlane digest) to
                           the configured expected signer.
  CHECKPOINT_DISAGREEMENT  reconstruction authenticated; the parsed published checkpoint disagrees on a value.
  SIGNATURE_FAILURE        values agree, but the signature is malformed, malleable (high-s), inconsistent with
                           serialized_signature, or recovers to an address other than the expected signer.
  INVALID_EVIDENCE         the supplied chain evidence failed verification, so nothing is compared.
  UNAVAILABLE              required evidence or the checkpoint file could not be obtained or parsed. This is not
                           evidence of validator misconduct.
A verified range with no insertions has range_outcome VERIFIED_EMPTY and run status NO_INSERTIONS: nothing was
compared, so it is not evidence of agreement. config["chain_id"] is descriptive only: chain identity comes solely
from the trusted anchor hash.
  UNSUPPORTED              the header schema or deployment (codeHash) is outside implemented support.
"""
from __future__ import annotations

import json

from eth_keys import keys

from evsigner import hyperlane as H

from .header import Unsupported, encode_header

OUTCOMES = ["VERIFIED_MATCH", "CHECKPOINT_DISAGREEMENT", "SIGNATURE_FAILURE", "INVALID_EVIDENCE", "UNAVAILABLE",
            "UNSUPPORTED"]
T_INSERT = "0x253a3a04cab70d47c1504809242d9350cd81627b4f1d50753e159cf8cd76ed33"  # keccak("InsertedIntoTree(bytes32,uint32)")
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MAX_CHECKPOINT_BYTES = 4096


class RangeError(Exception):
    def __init__(self, outcome, reason):
        super().__init__(f"{outcome}: {reason}")
        self.outcome, self.reason = outcome, reason


# ---------------------------------------------------------------- logs (untrusted)
def normalize_logs(raw_logs, hook, b0, b1, c0, c1):
    """Untrusted eth_getLogs output -> ordered message IDs for indices c0..c1-1.

    Duplicate *records* (same event identity: block hash, tx hash, log index) are collapsed only if identical.
    Identical message IDs at different identities are kept: repeated values may be legitimate."""
    if not isinstance(raw_logs, list):
        raise RangeError("UNAVAILABLE", "logs missing")
    seen, events, dupes = {}, [], 0
    for lg in raw_logs:
        try:
            ident = (lg["blockHash"].lower(), lg["transactionHash"].lower(), int(lg["logIndex"], 16))
            bn, txi = int(lg["blockNumber"], 16), int(lg["transactionIndex"], 16)
            addr, topics, data, removed = lg["address"].lower(), lg["topics"], lg["data"].lower(), lg.get("removed")
        except (KeyError, TypeError, ValueError, AttributeError):
            raise RangeError("INVALID_EVIDENCE", "malformed log record") from None
        if removed:
            raise RangeError("INVALID_EVIDENCE", "log marked removed (reorged)")
        if addr != hook.lower() or not topics or topics[0].lower() != T_INSERT:
            raise RangeError("INVALID_EVIDENCE", "log from another emitter or event")
        if not b0 < bn <= b1:
            raise RangeError("INVALID_EVIDENCE", f"log block {bn} outside ({b0}, {b1}]")
        if len(data) != 2 + 128 or any(c != "0" for c in data[66:66 + 56]):
            raise RangeError("INVALID_EVIDENCE", "InsertedIntoTree data is not (bytes32, uint32)")
        content = (bn, txi, data)
        if ident in seen:
            if seen[ident] != content:
                raise RangeError("INVALID_EVIDENCE", f"conflicting records for event {ident}")
            dupes += 1
            continue
        seen[ident] = content
        events.append(dict(block=bn, tx=txi, log=ident[2], msg_id="0x" + data[2:66], index=int(data[66:], 16)))
    events.sort(key=lambda e: (e["block"], e["log"]))
    for a, b in zip(events, events[1:]):
        if a["block"] == b["block"] and a["tx"] > b["tx"]:
            raise RangeError("INVALID_EVIDENCE", "transaction order inconsistent with log order")
    emitted = [e["index"] for e in events]
    if len(set(emitted)) != len(emitted):
        raise RangeError("INVALID_EVIDENCE", "two distinct events claim the same tree index")
    if emitted != sorted(emitted):
        raise RangeError("INVALID_EVIDENCE", "emitted indices not increasing in chain order")
    if any(not c0 <= i < c1 for i in emitted):
        raise RangeError("INVALID_EVIDENCE", "emitted index outside proven count range")
    missing = sorted(set(range(c0, c1)) - set(emitted))
    if missing:
        raise RangeError("UNAVAILABLE", f"incomplete logs: {len(missing)} missing indices (first {missing[0]})")
    return [e["msg_id"] for e in events], dict(events=len(events), duplicate_records_collapsed=dupes)


# ---------------------------------------------------------------- range verification (released verifier)
def verify_collected_range(cfg, headers_json, proofs, raw_logs):
    """Returns dict(c0, c1, inter, ...) or raises RangeError. Uses evsigner.hyperlane unchanged."""
    if not headers_json:
        raise RangeError("UNAVAILABLE", "headers missing")
    if not proofs or str(cfg["b0"]) not in proofs or str(cfg["b1"]) not in proofs:
        raise RangeError("UNAVAILABLE", "proofs missing")
    try:
        headers = ["0x" + encode_header(b).hex() for b in headers_json]
    except Unsupported as e:
        raise RangeError("UNSUPPORTED", f"header: {e}") from None
    anchor = dict(number=cfg["anchor"]["number"], hash=cfg["anchor"]["hash"])
    try:
        roots = H.authenticate_headers(headers, anchor)
        if cfg["b0"] not in roots or cfg["b1"] not in roots:
            raise RangeError("INVALID_EVIDENCE", "B0/B1 not in the authenticated header chain")
        c0, _ = H.proven_state(roots[cfg["b0"]], proofs[str(cfg["b0"])], cfg["hook"], cfg["code_hash"])
        c1, f1 = H.proven_state(roots[cfg["b1"]], proofs[str(cfg["b1"])], cfg["hook"], cfg["code_hash"])
    except H.Fail as e:
        raise RangeError("UNSUPPORTED" if e.code in ("UNSUPPORTED_HEADER", "WRONG_CODE") else "INVALID_EVIDENCE",
                         f"{e.code}: {e.detail}") from None
    except (KeyError, TypeError, ValueError) as e:
        raise RangeError("INVALID_EVIDENCE", f"malformed proof: {type(e).__name__}") from None
    if c1 < c0:
        raise RangeError("INVALID_EVIDENCE", "proven count decreased between B0 and B1")
    leaves, log_info = normalize_logs(raw_logs, cfg["hook"], cfg["b0"], cfg["b1"], c0, c1)
    if c1 == c0:  # authenticated empty range; the (empty) log set was checked against it above
        return dict(c0=c0, c1=c1, inter={}, end_root=H.root(f1, c1), log_info=log_info, headers=len(headers))
    try:
        v = H.verify_range(headers, cfg["b0"], cfg["b1"], proofs, leaves, anchor, cfg["hook"], cfg["code_hash"])
    except H.Fail as e:
        raise RangeError("INVALID_EVIDENCE", f"{e.code}: {e.detail}") from None
    return dict(c0=v["c0"], c1=v["c1"], inter=v["inter"], end_root=v["end_root"], log_info=log_info,
                headers=len(headers))


# ---------------------------------------------------------------- one published checkpoint (untrusted)
def _hex32(x):
    if not isinstance(x, str) or not x.startswith("0x") or len(x) != 66:
        raise ValueError("not a 32-byte hex string")
    return bytes.fromhex(x[2:])


def compare_checkpoint(raw, index, derived_root, derived_leaf, cfg):
    """Returns (outcome, reasons). `raw` is the published file's bytes, or None if it could not be obtained."""
    if raw is None:
        return "UNAVAILABLE", ["checkpoint file not obtained"]
    if len(raw) > MAX_CHECKPOINT_BYTES:
        return "UNAVAILABLE", ["checkpoint file too large"]
    try:
        doc = json.loads(raw)
        cp, val, sig = doc["value"]["checkpoint"], doc["value"], doc["signature"]
        pub = dict(hook=_hex32(cp["merkle_tree_hook_address"]), domain=cp["mailbox_domain"], index=cp["index"],
                   root=_hex32(cp["root"]), msg_id=_hex32(val["message_id"]))
        if type(pub["domain"]) is not int or type(pub["index"]) is not int:
            raise ValueError("domain/index not integers")
    except (ValueError, KeyError, TypeError):
        return "UNAVAILABLE", ["checkpoint file unparseable"]
    reasons = []
    if pub["index"] != index:
        reasons.append(f"embedded index {pub['index']} != requested {index}")
    if pub["domain"] != cfg["origin_domain"]:
        reasons.append("origin domain differs")
    if pub["hook"] != H.hook_bytes32(cfg["hook"]):
        reasons.append("hook address differs")
    if pub["root"] != derived_root:
        reasons.append("root differs")
    if pub["msg_id"] != derived_leaf:
        reasons.append("message_id differs")
    if reasons:
        return "CHECKPOINT_DISAGREEMENT", reasons
    # values agree: check the signature over the exact Hyperlane digest of the derived checkpoint
    try:
        r, s, v = int(sig["r"], 16), int(sig["s"], 16), sig["v"]
        if type(v) is not int or v not in (27, 28) or not 0 < r < SECP256K1_N or not 0 < s < SECP256K1_N:
            return "SIGNATURE_FAILURE", ["signature components out of range"]
    except (KeyError, TypeError, ValueError):
        return "SIGNATURE_FAILURE", ["signature malformed"]
    if s > SECP256K1_N // 2:
        return "SIGNATURE_FAILURE", ["high-s (malleable) signature"]
    ser = doc.get("serialized_signature")
    if ser is not None and ser.lower() != "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([v]).hex():
        return "SIGNATURE_FAILURE", ["serialized_signature inconsistent with r/s/v"]
    _, final = H.digest(cfg["origin_domain"], H.hook_bytes32(cfg["hook"]), derived_root, index, derived_leaf)
    try:
        rec = keys.Signature(vrs=(v - 27, r, s)).recover_public_key_from_msg_hash(final).to_checksum_address()
    except Exception:
        return "SIGNATURE_FAILURE", ["signature does not recover"]
    if rec.lower() != cfg["validator"]["expected_signer"].lower():
        return "SIGNATURE_FAILURE", [f"recovers to {rec}, not the configured expected signer"]
    return "VERIFIED_MATCH", []


EXIT_CODES = {"COMPLETE_MATCH": 0, "FINDINGS": 1, "INCOMPLETE": 2, "UNAVAILABLE": 2, "UNSUPPORTED": 2,
              "NO_INSERTIONS": 2, "INVALID_EVIDENCE": 3, "INPUT_MISMATCH": 3}


def run_status(summary, inputs_ok=True):
    """One status for the whole run, and its exit code. Only COMPLETE_MATCH exits 0.

    COMPLETE_MATCH    range verified and every inserted index is VERIFIED_MATCH
    FINDINGS          range verified; at least one CHECKPOINT_DISAGREEMENT or SIGNATURE_FAILURE (takes precedence)
    INCOMPLETE        range verified; at least one index UNAVAILABLE or UNSUPPORTED
    UNAVAILABLE / UNSUPPORTED / INVALID_EVIDENCE   range-level outcome; nothing compared
    NO_INSERTIONS     the range verified and is empty: nothing was compared (not evidence of agreement)
    INPUT_MISMATCH    evidence files or configuration differ from what the collection manifest recorded
    """
    if not inputs_ok:
        status = "INPUT_MISMATCH"
    elif summary["range_outcome"] == "VERIFIED_EMPTY":
        status = "NO_INSERTIONS"
    elif summary["range_outcome"] != "VERIFIED":
        status = summary["range_outcome"]
    else:
        c = summary["counts"]
        if c["CHECKPOINT_DISAGREEMENT"] or c["SIGNATURE_FAILURE"]:
            status = "FINDINGS"
        elif c["VERIFIED_MATCH"] == summary["insertions"]:
            status = "COMPLETE_MATCH"
        else:
            status = "INCOMPLETE"
    return status, EXIT_CODES[status]


def evaluate(cfg, headers_json, proofs, raw_logs, checkpoints):
    """checkpoints: {index: bytes | None}. Returns a summary dict; never raises on evidence problems."""
    try:
        v = verify_collected_range(cfg, headers_json, proofs, raw_logs)
    except RangeError as e:  # per-index counts stay zero: nothing was compared
        return dict(range_outcome=e.outcome, range_reason=e.reason, results=[],
                    counts={o: 0 for o in OUTCOMES}, note="range-level outcome; no checkpoint was compared")
    results = []
    for idx in range(v["c0"], v["c1"]):
        root_, leaf = v["inter"][idx]
        outcome, reasons = compare_checkpoint(checkpoints.get(idx), idx, root_, leaf, cfg)
        results.append(dict(index=idx, outcome=outcome, reasons=reasons, derived_root="0x" + root_.hex(),
                            derived_message_id="0x" + leaf.hex()))
    counts = {o: sum(r["outcome"] == o for r in results) for o in OUTCOMES}
    return dict(range_outcome="VERIFIED" if v["c1"] > v["c0"] else "VERIFIED_EMPTY", c0=v["c0"], c1=v["c1"], insertions=v["c1"] - v["c0"],
                headers=v["headers"], log_info=v["log_info"], end_root="0x" + v["end_root"].hex(),
                checkpoints_found=sum(checkpoints.get(i) is not None for i in range(v["c0"], v["c1"])),
                counts=counts, results=results)
