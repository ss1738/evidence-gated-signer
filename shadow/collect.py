"""Live, read-only evidence acquisition for a fixed configuration. Output goes OUTSIDE the repository.

  python3 -m shadow.collect --config shadow/configs/<name>.json --out ~/.cache/evsigner-shadow/<name>

Everything collected is untrusted input for shadow.replay: block JSON, eth_getProof results, InsertedIntoTree logs and
the validator's published checkpoint files. Bounded: request budget, timeouts, response-size limits, small retry
policy. Failures are recorded as unavailability, never as misconduct.

Exit codes: 0 when headers, proofs, logs and every expected checkpoint file were obtained; 2 otherwise
(manifest.json then has "complete": false).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import time
from importlib import metadata
from pathlib import Path

from .compare import T_INSERT
from .net import BudgetExceeded, Client, Unavailable

REPO = Path(__file__).resolve().parents[1]
HEADER_PROVIDERS = ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"]
PROOF_PROVIDERS = ["https://rpc.mevblocker.io", "https://eth.drpc.org", "https://ethereum-rpc.publicnode.com",
                   "https://1rpc.io/eth"]
LOG_PROVIDERS = ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"]
SLOTS = [hex(s) for s in range(103, 136)]


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def first_ok(client, providers, fn, attempts_log, what):
    for u in providers:
        try:
            out = fn(u)
            attempts_log.append(dict(what=what, provider=u, ok=True))
            return out
        except Unavailable as e:
            attempts_log.append(dict(what=what, provider=u, ok=False, error=str(e)[:160]))
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m shadow.collect")
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--budget", type=int, default=400)
    a = ap.parse_args(argv)
    out = Path(a.out).expanduser().resolve()
    if out.is_relative_to(REPO.resolve()):
        raise SystemExit("refusing to write collected material inside the repository")
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"refusing to collect into a non-empty directory ({out}); use a new directory per run")
    (out / "checkpoints").mkdir(parents=True, exist_ok=True)
    cfg = json.loads(Path(a.config).read_text())
    b0, b1, anchor_n = cfg["b0"], cfg["b1"], cfg["anchor"]["number"]
    c = Client(budget=a.budget)
    attempts, status = [], {}
    t0 = time.monotonic()
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        # 1. headers B0..anchor (batched)
        nums = list(range(b0, anchor_n + 1))
        headers = []
        for i in range(0, len(nums), 25):
            chunk = nums[i:i + 25]
            got = first_ok(c, HEADER_PROVIDERS, lambda u: c.rpc_batch(
                u, [("eth_getBlockByNumber", [hex(n), False]) for n in chunk], "headers"), attempts, "headers")
            if got is None:
                headers = None
                break
            headers += got
        status["headers"] = "ok" if headers else "unavailable"
        (out / "headers.json").write_text(json.dumps(headers))
        # 2. proofs at B0 and B1
        proofs = {}
        for bn in (b0, b1):
            p = first_ok(c, PROOF_PROVIDERS, lambda u: c.rpc(u, "eth_getProof", [cfg["hook"], SLOTS, hex(bn)],
                                                             "proof"), attempts, f"proof@{bn}")
            if p is not None:
                proofs[str(bn)] = p
        status["proofs"] = "ok" if len(proofs) == 2 else "unavailable"
        (out / "proofs.json").write_text(json.dumps(proofs))
        # 3. InsertedIntoTree logs, in <=100-block chunks
        logs = []
        for lo in range(b0 + 1, b1 + 1, 100):
            hi = min(lo + 99, b1)
            got = first_ok(c, LOG_PROVIDERS, lambda u: c.rpc(u, "eth_getLogs", [dict(
                address=cfg["hook"], fromBlock=hex(lo), toBlock=hex(hi), topics=[T_INSERT])], "logs"),
                attempts, f"logs {lo}-{hi}")
            if got is None:
                logs = None
                break
            logs += got
        status["logs"] = "ok" if logs is not None else "unavailable"
        (out / "logs.json").write_text(json.dumps(logs))
        # 4. published checkpoints for the indices the (untrusted) proof values indicate
        idx, expected_known = [], False  # indices from RPC-reported proof values (untrusted; replay re-derives)
        if len(proofs) == 2:
            cnt = lambda p: int(next(s["value"] for s in p["storageProof"] if int(s["key"], 16) == 135), 16)  # noqa
            c0, c1 = cnt(proofs[str(b0)]), cnt(proofs[str(b1)])
            if 0 <= c1 - c0 <= 2000:
                idx, expected_known = list(range(c0, c1)), True
        status["checkpoints_expected"] = len(idx) if expected_known else None
        cps = {}
        for i in idx:
            try:
                body = c.get(f"{cfg['validator']['checkpoint_base_url']}/checkpoint_{i}_with_id.json",
                             "checkpoint", max_bytes=4096)
                cps[i] = "found" if body is not None else "missing"
                if body is not None:
                    (out / "checkpoints" / f"checkpoint_{i}_with_id.json").write_bytes(body)
            except Unavailable as e:
                cps[i] = f"unavailable: {e}"
        status["checkpoints"] = cps
    except BudgetExceeded as e:
        status["budget"] = str(e)
    files = sorted(p for p in out.rglob("*.json") if p.name != "manifest.json")
    cp_status = status.get("checkpoints", {})
    complete = (all(status.get(k) == "ok" for k in ("headers", "proofs", "logs")) and "budget" not in status
                and status.get("checkpoints_expected") is not None
                and all(v == "found" for v in cp_status.values()))
    manifest = dict(
        complete=complete,
        config_sha256=sha256(a.config), started=started,
        finished=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        acquisition_seconds=round(time.monotonic() - t0, 2), status=status, provider_attempts=attempts,
        requests=c.stats(), request_log=c.log,
        files={str(p.relative_to(out)): dict(sha256=sha256(p), bytes=p.stat().st_size) for p in files},
        versions=dict(python=platform.python_version(),
                      packages={d: metadata.version(d) for d in ("rlp", "trie", "eth-hash", "eth-keys", "eth-abi")}),
        argv=sys.argv[1:])
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    found = sum(v == "found" for v in status.get("checkpoints", {}).values())
    print(f"collected into {out}: headers={status.get('headers')} proofs={status.get('proofs')} "
          f"logs={status.get('logs')} checkpoints found {found}/{len(status.get('checkpoints', {}))}; "
          f"{len(c.log)} requests in {manifest['acquisition_seconds']} s")
    if not complete:
        print("COLLECTION INCOMPLETE (exit 2): some evidence or checkpoints were not obtained; "
              "replay will report UNAVAILABLE where applicable")
    return 0 if complete else 2


if __name__ == "__main__":
    raise SystemExit(main())
