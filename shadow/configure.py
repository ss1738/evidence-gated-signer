"""Fix the experiment configuration BEFORE collecting evidence (network: a few read-only requests).

  python3 -m shadow.configure --span 150 --validator 0x03c842db86A6A3E524D4a6615390c1Ea8E2b9541 \
      --out shadow/configs/<name>.json

Trust basis recorded in the file:
  anchor            the 'finalized' block on two providers, which must agree on number and hash.
                    PROVIDER AGREEMENT, not consensus verification. B1 = anchor; B0 = B1 - span.
  code_hash         the pin released in evsigner v0.1.0 (Sourcify full match).
  expected_signer   the address chosen by the experimenter. Its ValidatorAnnounce entry (unauthenticated eth_call)
                    names the checkpoint location used. Not evidence of validator-set or ISM membership.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import eth_abi
from eth_hash.auto import keccak

from evsigner import hyperlane as H

from .header import SCHEMA
from .net import Client

PUBLICNODE, DRPC = "https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"
VALIDATOR_ANNOUNCE = "0xCe74905e51497b4adD3639366708b821dcBcff96"  # hyperlane-registry chains/ethereum/addresses.yaml


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m shadow.configure")
    ap.add_argument("--span", type=int, default=150)
    ap.add_argument("--validator", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if not 1 <= a.span <= 300:
        raise SystemExit("span must be 1..300 for this experiment")
    c = Client(budget=10)
    fa = c.rpc(PUBLICNODE, "eth_getBlockByNumber", ["finalized", False])
    fb = c.rpc(DRPC, "eth_getBlockByNumber", ["finalized", False])
    n = min(int(fa["number"], 16), int(fb["number"], 16))
    ba = c.rpc(PUBLICNODE, "eth_getBlockByNumber", [hex(n), False])
    bb = c.rpc(DRPC, "eth_getBlockByNumber", [hex(n), False])
    if ba["hash"] != bb["hash"]:
        raise SystemExit("providers disagree on the anchor block hash; not fixing a configuration")
    sel = keccak(b"getAnnouncedStorageLocations(address[])")[:4]
    data = "0x" + sel.hex() + eth_abi.encode(["address[]"], [[a.validator]]).hex()
    raw = c.rpc(PUBLICNODE, "eth_call", [{"to": VALIDATOR_ANNOUNCE, "data": data}, hex(n)])
    locs = eth_abi.decode(["string[][]"], bytes.fromhex(raw[2:]))[0][0]
    s3 = [x for x in locs if x.startswith("s3://")]
    if not s3:
        raise SystemExit("validator has no announced s3 location")
    parts = s3[-1][5:].split("/")
    base = f"https://{parts[0]}.s3.{parts[1]}.amazonaws.com" + ("/" + "/".join(parts[2:]) if parts[2:] else "")
    cfg = dict(
        experiment="hyperlane-shadow-verification", header_schema=SCHEMA, chain_id=1, origin_domain=H.ORIGIN,
        hook=H.HOOK, code_hash=H.CODEHASH, b0=n - a.span, b1=n,
        anchor=dict(number=n, hash=ba["hash"], source=[PUBLICNODE, DRPC],
                    trust_basis="'finalized' tag block; number and hash equal on both providers at fix time. "
                                "Provider agreement only; NOT consensus verification."),
        code_hash_basis="evsigner v0.1.0 pin; Sourcify full match (solc 0.8.19)",
        validator=dict(checkpoint_base_url=base, announced_location=s3[-1], expected_signer=a.validator,
                       expected_signer_basis=f"chosen by the experimenter; its ValidatorAnnounce entry "
                                             f"({VALIDATOR_ANNOUNCE}, unauthenticated eth_call at block {n} via "
                                             f"{PUBLICNODE}) lists this location. Not evidence of set membership."),
        fixed_at_unix=int(time.time()), fixing_requests=len(c.log))
    Path(a.out).write_text(json.dumps(cfg, indent=1) + "\n")
    print(f"fixed: B0={cfg['b0']} B1={n} anchor={ba['hash']} base={base} ({len(c.log)} requests)")


if __name__ == "__main__":
    main()
