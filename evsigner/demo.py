"""Offline demo: recorded evidence -> verified range -> derived Hyperlane checkpoints -> TEST-key signatures.

  python3 -m evsigner.demo                  # valid recorded range: exit 0, "signing calls: 3"
  python3 -m evsigner.demo --altered-leaf   # one leaf altered: exit 1, REJECTED (END_STATE), "signing calls: 0"
"""
import argparse
import json
import sys
from pathlib import Path

from eth_keys import keys

from . import Reject, TEST_KEY, HyperlaneEvidenceSigner, load_config

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m evsigner.demo")
    ap.add_argument("--bundle", default=str(FIXTURES / "evidence_bundle.json"))
    ap.add_argument("--altered-leaf", action="store_true", help="flip one bit in the middle leaf before signing")
    args = ap.parse_args(argv)

    bundle = json.loads(Path(args.bundle).read_text())
    request = {k: bundle[k] for k in ("headers", "b0", "b1", "proofs", "leaves")}  # evidence only
    cfg = load_config()
    signer = HyperlaneEvidenceSigner(cfg, TEST_KEY)
    real_sign, calls = signer._raw_sign, []
    signer._raw_sign = lambda signable: (calls.append(1), real_sign(signable))[1]  # count every key use

    print(f"TRUSTED (operator config): origin domain {cfg.origin_domain}, hook {cfg.hook}, "
          f"codeHash {cfg.code_hash[:10]}..., anchor block {cfg.anchor_number} {cfg.anchor_hash[:10]}...")
    print("  anchor provenance: two RPC providers agreed on the 'finalized' hash at recording; NOT consensus-verified")
    print("  host: trusted; key: public test key in process memory, in no validator set")
    if args.altered_leaf:
        mid = len(request["leaves"]) // 2
        leaf = bytearray(bytes.fromhex(request["leaves"][mid][2:]))
        leaf[-1] ^= 1
        request["leaves"][mid] = "0x" + leaf.hex()
        print(f"ALTERED: leaf {mid} last bit flipped (synthetic mutation of the recorded evidence)")
    print(f"EVIDENCE: {len(request['headers'])} headers (B0={request['b0']} .. B1={request['b1']}), account+storage "
          f"proofs at B0 and B1, {len(request['leaves'])} unauthenticated ordered leaves; "
          f"request {len(json.dumps(request))} bytes")
    try:
        out = signer.sign_range(request)
    except Reject as e:
        print(f"REJECTED ({e.code}): {e.detail}")
        print(f"signing calls: {len(calls)}")
        return 1
    print("VERIFIED: anchor -> headers -> hook state at B0/B1 -> replay -> terminal count/frontier/root agree")
    for c in out["checkpoints"]:
        v, s = c["value"], c["signature"]
        rec = keys.Signature(vrs=(s["v"] - 27, int(s["r"], 16), int(s["s"], 16))) \
            .recover_public_key_from_msg_hash(bytes.fromhex(c["eip191_digest"][2:])).to_checksum_address()
        extra = ("\n    comparison (unauthenticated RPC value): root == recorded eth_call latestCheckpoint() at B1"
                 if v["checkpoint"]["root"] == bundle["rpc_latest_checkpoint_root"] else "")
        print(f"  index {v['checkpoint']['index']}: root {v['checkpoint']['root'][:18]}... "
              f"messageId {v['message_id'][:18]}...\n"
              f"    internal signing_hash {c['internal_signing_hash'][:18]}...  "
              f"EIP-191 digest {c['eip191_digest'][:18]}...\n"
              f"    signature {c['signature_hex'][:20]}... recovers to test signer: {rec == out['signer']}{extra}")
    print(f"SIGNED {len(out['checkpoints'])} checkpoints with TEST key {out['signer']}; signing calls: {len(calls)}")
    print("NOT SHOWN by default: comparison with a deployed validator's published checkpoint "
          "(optional; see optional/README.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
