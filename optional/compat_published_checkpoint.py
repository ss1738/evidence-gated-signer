"""OPTIONAL external compatibility check. Never run by default tests or installation.

Compares this project's reconstruction of intermediate checkpoint 332575 with the checkpoint that a deployed
Hyperlane validator published. The validator's object is NOT distributed with this project: its redistribution
terms are unconfirmed. You fetch it yourself.

  python3 optional/compat_published_checkpoint.py fetch [--dest DIR]   # network: downloads one public S3 object
  python3 optional/compat_published_checkpoint.py check [--dest DIR]   # offline: verify hash, then compare

DIR defaults to ~/.cache/evsigner-compat, outside the repository. A matching hash shows you have the same bytes
that were recorded. It is NOT a licence to redistribute them.

What a PASS shows: our root and message ID at index 332575 equal the validator's, and the validator's signature
recovers, from our EIP-191 digest, to the address that announced that storage location. That is format
compatibility with a deployed validator. It does not show that this address belongs to any validator or ISM set.
"""
import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

from eth_keys import keys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from evsigner import hyperlane as H  # noqa: E402

URL = "https://hyperlane-mainnet3-ethereum-validator-0.s3.us-east-1.amazonaws.com/checkpoint_332575_with_id.json"
NAME = "checkpoint_332575_with_id.json"
SHA256 = "ee4589845b92632bbc3ea4b9dc254cf43fb39a657eb0a34039b2f49f8042c575"  # raw bytes, recorded 2026-12-01
VALIDATOR = "0x03c842db86A6A3E524D4a6615390c1Ea8E2b9541"  # from ValidatorAnnounce (unauthenticated lookup)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["fetch", "check"])
    ap.add_argument("--dest", default=str(Path.home() / ".cache" / "evsigner-compat"))
    a = ap.parse_args()
    dest = Path(a.dest)
    if dest.resolve().is_relative_to(ROOT.resolve()):
        sys.exit("refusing to store external material inside the repository; choose --dest outside it")
    path = dest / NAME
    if a.action == "fetch":
        dest.mkdir(parents=True, exist_ok=True)
        data = urllib.request.urlopen(urllib.request.Request(URL, headers={"user-agent": "evsigner-compat"}),
                                      timeout=30).read()
        path.write_bytes(data)
        print(f"saved {len(data)} bytes to {path}; sha256 {hashlib.sha256(data).hexdigest()}")
        return 0
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != SHA256:
        print(f"FAIL: sha256 {got} != expected {SHA256} (object changed or wrong file)")
        return 1
    pub = json.loads(data)
    bundle = json.loads((ROOT / "fixtures/evidence_bundle.json").read_text())
    anchor = json.loads((ROOT / "fixtures/anchor.json").read_text())["anchor"]
    v = H.verify_range(bundle["headers"], bundle["b0"], bundle["b1"], bundle["proofs"], bundle["leaves"], anchor)
    idx = pub["value"]["checkpoint"]["index"]
    our_root, our_leaf = v["inter"][idx]
    same = (pub["value"]["checkpoint"]["root"] == "0x" + our_root.hex()
            and pub["value"]["message_id"] == "0x" + our_leaf.hex())
    _, final = H.digest(H.ORIGIN, H.hook_bytes32(H.HOOK), our_root, idx, our_leaf)
    s = pub["signature"]
    rec = keys.Signature(vrs=(int(s["v"]) - 27, int(s["r"], 16), int(s["s"], 16))) \
        .recover_public_key_from_msg_hash(final).to_checksum_address()
    print(f"index {idx}: published root+messageId == our reconstruction: {same}")
    print(f"published signature recovers from our EIP-191 digest to {rec} (announced {VALIDATOR}): {rec == VALIDATOR}")
    print("format compatibility only; not evidence of validator-set membership")
    ok = same and rec == VALIDATOR
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
