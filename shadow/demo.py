"""Offline shadow demo on distributable material (recorded v0.1.0 evidence + SYNTHETIC checkpoints and log metadata).

  python3 -m shadow.demo            # 3 x VERIFIED_MATCH
  python3 -m shadow.demo --tamper   # one published root altered and one checkpoint removed: the demo SHOWS detection

The demo's exit status is 0 whenever the demonstration ran: with --tamper it is a successful demonstration that
tampering is detected. It is NOT a verification verdict. For automation, use `python3 -m shadow.replay`, whose exit
code is the verification outcome (0 only for COMPLETE_MATCH).
"""
import argparse
import json

from .compare import OUTCOMES, evaluate
from .synthetic import offline_case


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m shadow.demo")
    ap.add_argument("--tamper", action="store_true")
    a = ap.parse_args(argv)
    cfg, headers, proofs, logs, cps = offline_case()
    print("SYNTHETIC: log identities and published checkpoints are synthetic; chain evidence is the recorded "
          "v0.1.0 fixture; anchor trusted by provider agreement")
    if a.tamper:
        first, second = sorted(cps)[:2]
        doc = json.loads(cps[first])
        doc["value"]["checkpoint"]["root"] = "0x" + "11" * 32
        cps[first] = json.dumps(doc).encode()
        cps[second] = None
        print(f"TAMPERED: published root at {first} replaced; checkpoint {second} removed")
    s = evaluate(cfg, headers, proofs, logs, cps)
    print(f"range {s['range_outcome']}: counts {s['c0']} -> {s['c1']}, {s['insertions']} insertions")
    for r in s["results"]:
        print(f"  index {r['index']}: {r['outcome']}" + (f" ({'; '.join(r['reasons'])})" if r["reasons"] else ""))
    print("outcomes: " + ", ".join(f"{o}={s['counts'][o]}" for o in OUTCOMES))
    print("DEMO exit 0 = the demonstration ran (not a verification verdict); use shadow.replay exit codes for "
          "automation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
