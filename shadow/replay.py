"""Offline replay: verify collected evidence with the released verifier and compare published checkpoints.

  python3 -m shadow.replay --config shadow/configs/<name>.json --evidence ~/.cache/evsigner-shadow/<name> \
      [--summary shadow/results/<name>.json]

Makes no network requests and invokes no signer. The summary is written for every run, with an explicit run_status.

Exit codes: 0 COMPLETE_MATCH (every inserted index VERIFIED_MATCH); 1 FINDINGS (an authenticated disagreement or a
signature failure); 2 incomplete (UNAVAILABLE / UNSUPPORTED, at range or index level); 3 INVALID_EVIDENCE or
INPUT_MISMATCH (evidence or config differ from the collection manifest).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

from .compare import OUTCOMES, evaluate, run_status


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m shadow.replay")
    ap.add_argument("--config", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--summary")
    a = ap.parse_args(argv)
    ev = Path(a.evidence).expanduser()
    cfg = json.loads(Path(a.config).read_text())
    manifest = json.loads((ev / "manifest.json").read_text())
    integrity = {name: hashlib.sha256((ev / name).read_bytes()).hexdigest() == meta["sha256"]
                 for name, meta in manifest["files"].items()}
    load = lambda n: json.loads((ev / n).read_text())  # noqa: E731
    checkpoints = {}
    for name in (ev / "checkpoints").glob("checkpoint_*_with_id.json"):
        checkpoints[int(name.name.split("_")[1])] = name.read_bytes()
    t0 = time.monotonic()
    summary = evaluate(cfg, load("headers.json"), load("proofs.json"), load("logs.json"), checkpoints)
    verify_s = round(time.monotonic() - t0, 3)
    evidence_bytes = sum(m["bytes"] for m in manifest["files"].values())
    summary = dict(
        config=dict(b0=cfg["b0"], b1=cfg["b1"], anchor=cfg["anchor"], hook=cfg["hook"], code_hash=cfg["code_hash"],
                    origin_domain=cfg["origin_domain"], expected_signer=cfg["validator"]["expected_signer"],
                    checkpoint_base_url=cfg["validator"]["checkpoint_base_url"]),
        config_sha256=hashlib.sha256(Path(a.config).read_bytes()).hexdigest(),
        config_sha256_matches_collection=manifest["config_sha256"] == hashlib.sha256(
            Path(a.config).read_bytes()).hexdigest(),
        evidence_integrity_ok=all(integrity.values()), evidence_bytes=evidence_bytes,
        evidence_files=manifest["files"], acquisition_versions=manifest.get("versions"),
        acquisition=dict(started=manifest["started"], seconds=manifest["acquisition_seconds"],
                         requests=manifest["requests"]["requests"], by_host=manifest["requests"]["by_host"],
                         status={k: v for k, v in manifest["status"].items() if k != "checkpoints"},
                         provider_attempts=manifest["provider_attempts"]),
        local_verification_seconds=verify_s, **summary)
    status, code = run_status(summary, inputs_ok=summary["evidence_integrity_ok"]
                              and summary["config_sha256_matches_collection"])
    summary = dict(run_status=status, exit_code=code, **summary)
    counts = summary["counts"]
    print(f"RUN STATUS: {status} (exit {code})")
    print(f"range: {summary['range_outcome']}"
          + (f" ({summary.get('range_reason')})" if summary.get("range_reason") else
             f"; counts {summary['c0']} -> {summary['c1']}; insertions {summary['insertions']}; "
             f"published checkpoints found {summary['checkpoints_found']}"))
    print("outcomes: " + ", ".join(f"{o}={counts.get(o, 0)}" for o in OUTCOMES))
    print(f"acquisition {manifest['acquisition_seconds']} s / {summary['acquisition']['requests']} requests; "
          f"local verification {verify_s} s; evidence {evidence_bytes} bytes; integrity ok "
          f"{summary['evidence_integrity_ok']}")
    if a.summary:
        Path(a.summary).write_text(json.dumps(summary, indent=1) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
