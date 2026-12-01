"""Offline replay: verify collected evidence with the released verifier and compare published checkpoints.

  python3 -m shadow.replay --config shadow/configs/<name>.json --evidence ~/.cache/evsigner-shadow/<name> \
      [--summary shadow/results/<name>.json]

Makes no network requests and invokes no signer. If --summary is given, any existing file at that path is removed
before the run, and a summary is always written, including when the replay itself fails (REPLAY_ERROR).

Input binding: the evidence directory must contain exactly the files the collection manifest lists: headers.json,
proofs.json, logs.json and checkpoints named checkpoint_<index>_with_id.json. Each must hash to the manifest value,
and the config must hash to manifest.config_sha256. Any extra, missing, non-canonical or changed file is
INPUT_MISMATCH. The manifest gives consistency only. Authenticity comes from the anchor-bound proofs and the
signatures.

Exit codes:
  0 COMPLETE_MATCH   every inserted index VERIFIED_MATCH
  1 FINDINGS         an authenticated CHECKPOINT_DISAGREEMENT or SIGNATURE_FAILURE
  2 not compared     INCOMPLETE / UNAVAILABLE / UNSUPPORTED / NO_INSERTIONS
  3 INVALID_EVIDENCE or INPUT_MISMATCH
  4 REPLAY_ERROR     usage error or the replay itself failed (unreadable or malformed inputs)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from pathlib import Path

from .compare import OUTCOMES, evaluate, run_status

CHECKPOINT_NAME = re.compile(r"^checkpoints/checkpoint_(0|[1-9][0-9]*)_with_id\.json$")
CORE_FILES = ("headers.json", "proofs.json", "logs.json")
REPLAY_ERROR_EXIT = 4


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # usage errors must not look like exit 2 ("not compared")
        self.print_usage()
        raise SystemExit(REPLAY_ERROR_EXIT)


def bind_inputs(ev: Path, manifest: dict, config_bytes: bytes):
    """Returns (problems, checkpoints{index: bytes}). Only manifest-listed, canonically named files are used."""
    problems = []
    listed = manifest.get("files")
    if not isinstance(listed, dict):
        return ["manifest has no file list"], {}
    on_disk = {str(p.relative_to(ev)) for p in ev.rglob("*") if p.is_file() and p.name != "manifest.json"}
    for extra in sorted(on_disk - set(listed)):
        problems.append(f"file not in manifest: {extra}")
    for gone in sorted(set(listed) - on_disk):
        problems.append(f"manifest file missing: {gone}")
    for name in CORE_FILES:
        if name not in listed:
            problems.append(f"manifest does not list {name}")
    checkpoints = {}
    for name, meta in sorted(listed.items()):
        if name in CORE_FILES:
            pass
        elif CHECKPOINT_NAME.match(name):
            idx = int(CHECKPOINT_NAME.match(name).group(1))
            if name in on_disk:
                checkpoints[idx] = (ev / name).read_bytes()
        else:
            problems.append(f"non-canonical file name: {name}")
            continue
        if name in on_disk and hashlib.sha256((ev / name).read_bytes()).hexdigest() != meta.get("sha256"):
            problems.append(f"hash differs from manifest: {name}")
    if manifest.get("config_sha256") != hashlib.sha256(config_bytes).hexdigest():
        problems.append("config differs from the one used for collection")
    return problems, checkpoints


def _run(a):
    ev = Path(a.evidence).expanduser()
    config_bytes = Path(a.config).read_bytes()
    cfg = json.loads(config_bytes)
    manifest = json.loads((ev / "manifest.json").read_text())
    problems, checkpoints = bind_inputs(ev, manifest, config_bytes)
    load = lambda n: json.loads((ev / n).read_text())  # noqa: E731
    t0 = time.monotonic()
    if problems:  # do not evaluate inputs that are not the collected ones
        summary = dict(range_outcome="NOT_EVALUATED", results=[], counts={o: 0 for o in OUTCOMES})
    else:
        summary = evaluate(cfg, load("headers.json"), load("proofs.json"), load("logs.json"), checkpoints)
    verify_s = round(time.monotonic() - t0, 3)
    summary = dict(
        config=dict(b0=cfg["b0"], b1=cfg["b1"], anchor=cfg["anchor"], hook=cfg["hook"], code_hash=cfg["code_hash"],
                    origin_domain=cfg["origin_domain"], expected_signer=cfg["validator"]["expected_signer"],
                    checkpoint_base_url=cfg["validator"]["checkpoint_base_url"]),
        config_sha256=hashlib.sha256(config_bytes).hexdigest(),
        manifest_sha256=hashlib.sha256((ev / "manifest.json").read_bytes()).hexdigest(),
        input_problems=problems, inputs_bound_to_manifest=not problems,
        evidence_bytes=sum(m.get("bytes", 0) for m in manifest["files"].values()),
        evidence_files=manifest["files"], acquisition_versions=manifest.get("versions"),
        acquisition=dict(started=manifest.get("started"), seconds=manifest.get("acquisition_seconds"),
                         complete=manifest.get("complete"), requests=manifest["requests"]["requests"],
                         by_host=manifest["requests"]["by_host"],
                         status={k: v for k, v in manifest.get("status", {}).items() if k != "checkpoints"},
                         provider_attempts=manifest.get("provider_attempts")),
        local_verification_seconds=verify_s, **summary)
    status, code = run_status(summary, inputs_ok=not problems)
    return dict(run_status=status, exit_code=code, **summary)


def main(argv=None):
    ap = _Parser(prog="python3 -m shadow.replay")
    ap.add_argument("--config", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--summary")
    a = ap.parse_args(argv)
    out = Path(a.summary) if a.summary else None
    if out is not None and out.exists():
        out.unlink()  # never leave a previous run's summary in place
    try:
        summary = _run(a)
    except Exception as e:  # malformed or unreadable inputs: a failed replay, never a verification result
        summary = dict(run_status="REPLAY_ERROR", exit_code=REPLAY_ERROR_EXIT, error=f"{type(e).__name__}: {e}"[:300])
        print(f"RUN STATUS: REPLAY_ERROR (exit {REPLAY_ERROR_EXIT}): {summary['error']}")
        if out is not None:
            out.write_text(json.dumps(summary, indent=1) + "\n")
        return REPLAY_ERROR_EXIT
    counts = summary["counts"]
    print(f"RUN STATUS: {summary['run_status']} (exit {summary['exit_code']})")
    for p in summary["input_problems"][:5]:
        print(f"  input problem: {p}")
    if summary["range_outcome"] in ("VERIFIED", "VERIFIED_EMPTY"):
        print(f"range: {summary['range_outcome']}; counts {summary['c0']} -> {summary['c1']}; insertions "
              f"{summary['insertions']}; published checkpoints found {summary['checkpoints_found']}")
    else:
        print(f"range: {summary['range_outcome']}" + (f" ({summary['range_reason']})" if summary.get("range_reason")
                                                       else ""))
    print("outcomes: " + ", ".join(f"{o}={counts.get(o, 0)}" for o in OUTCOMES))
    print(f"acquisition {summary['acquisition']['seconds']} s / {summary['acquisition']['requests']} requests; "
          f"local verification {summary['local_verification_seconds']} s; evidence {summary['evidence_bytes']} bytes; "
          f"inputs bound to manifest {summary['inputs_bound_to_manifest']}")
    if out is not None:
        out.write_text(json.dumps(summary, indent=1) + "\n")
    return summary["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
