"""Shadow adapter boundary tests. Offline (network blocked by conftest).

Material: the recorded v0.1.0 fixture plus SYNTHETIC log identities and SYNTHETIC published checkpoints
(shadow/synthetic.py). Every negative case mutates a copy.
"""
import copy
import io
import json
import re
import urllib.error
from pathlib import Path

import pytest

from shadow import compare as C
from shadow import header as HD
from shadow import net
from shadow.synthetic import offline_case, published_checkpoint

FIX = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parents[2]
BASE = offline_case()


def case():
    return copy.deepcopy(BASE)


def run(cfg, headers, proofs, logs, cps):
    return C.evaluate(cfg, headers, proofs, logs, cps)


def outcomes(s):
    return [r["outcome"] for r in s["results"]]


# ---------------------------------------------------------------- header encoding
def test_header_encoding_matches_authenticated_rlp():
    block = json.loads((FIX / "block_26534648.json").read_text())  # real eth_getBlockByNumber response
    bundle = json.loads((ROOT / "fixtures/evidence_bundle.json").read_text())
    raw = HD.encode_header(block)
    assert "0x" + raw.hex() == bundle["headers"][-1]  # the header the released verifier authenticates
    assert HD.consistency_hash_ok(block, raw)


@pytest.mark.parametrize("mutate,why", [
    (lambda b: b.update(blockAccessListHash="0x" + "00" * 32), "unknown field"),
    (lambda b: b.pop("requestsHash"), "missing field"),
    (lambda b: b.update(gasUsed="0x0" + b["gasUsed"][2:]), "non-canonical quantity"),
    (lambda b: b.update(stateRoot=b["stateRoot"][:-2]), "wrong length"),
    (lambda b: b.update(extraData="0x" + "ab" * 33), "extraData too long"),
    (lambda b: b.update(number=12345), "not a string"),
])
def test_unsupported_header_layouts_rejected(mutate, why):
    block = json.loads((FIX / "block_26534648.json").read_text())
    mutate(block)
    with pytest.raises(HD.Unsupported):
        HD.encode_header(block)


def test_unsupported_header_classified_unsupported():
    cfg, headers, proofs, logs, cps = case()
    headers[0]["blockAccessListHash"] = "0x" + "00" * 32
    s = run(cfg, headers, proofs, logs, cps)
    assert s["range_outcome"] == "UNSUPPORTED" and s["results"] == []


# ---------------------------------------------------------------- logs: order, completeness, duplicates
def test_out_of_order_log_delivery_is_sorted_by_chain_position():
    cfg, headers, proofs, logs, cps = case()
    s = run(cfg, headers, proofs, list(reversed(logs)), cps)
    assert outcomes(s) == ["VERIFIED_MATCH"] * 3


def test_incomplete_logs_are_unavailable_not_disagreement():
    cfg, headers, proofs, logs, cps = case()
    s = run(cfg, headers, proofs, logs[:-1], cps)
    assert s["range_outcome"] == "UNAVAILABLE" and "missing" in s["range_reason"]


def test_identical_duplicate_record_collapsed():
    cfg, headers, proofs, logs, cps = case()
    s = run(cfg, headers, proofs, logs + [copy.deepcopy(logs[1])], cps)
    assert outcomes(s) == ["VERIFIED_MATCH"] * 3 and s["log_info"]["duplicate_records_collapsed"] == 1


def test_conflicting_duplicate_record_is_invalid():
    cfg, headers, proofs, logs, cps = case()
    dup = copy.deepcopy(logs[1])
    dup["data"] = dup["data"][:10] + ("0" if dup["data"][10] != "0" else "1") + dup["data"][11:]
    s = run(cfg, headers, proofs, logs + [dup], cps)
    assert s["range_outcome"] == "INVALID_EVIDENCE" and "conflicting" in s["range_reason"]


def test_repeated_message_ids_at_distinct_events_are_not_deduplicated():
    _, _, _, logs, _ = case()
    a, b = copy.deepcopy(logs[0]), copy.deepcopy(logs[1])
    b["data"] = a["data"][:66] + b["data"][66:]  # same message ID, different event identity and tree index
    c0 = int(a["data"][66:], 16)
    leaves, info = C.normalize_logs([a, b], a["address"], int(a["blockNumber"], 16) - 1,
                                    int(b["blockNumber"], 16), c0, c0 + 2)
    assert len(leaves) == 2 and leaves[0] == leaves[1] and info["duplicate_records_collapsed"] == 0


def test_transaction_order_inconsistent_with_log_order_is_invalid():
    cfg, headers, proofs, logs, cps = case()
    logs[1]["blockNumber"] = logs[0]["blockNumber"]
    logs[0]["transactionIndex"], logs[1]["transactionIndex"] = hex(9), hex(2)  # later log, earlier tx
    s = run(cfg, headers, proofs, logs, cps)
    assert s["range_outcome"] == "INVALID_EVIDENCE" and "transaction order" in s["range_reason"]


def test_removed_or_out_of_range_logs_are_invalid():
    cfg, headers, proofs, logs, cps = case()
    l2 = copy.deepcopy(logs)
    l2[0]["removed"] = True
    assert run(cfg, headers, proofs, l2, cps)["range_outcome"] == "INVALID_EVIDENCE"
    l3 = copy.deepcopy(logs)
    l3[0]["blockNumber"] = hex(cfg["b1"] + 1)
    assert run(cfg, headers, proofs, l3, cps)["range_outcome"] == "INVALID_EVIDENCE"


def test_mutated_leaf_fails_evidence_verification():
    cfg, headers, proofs, logs, cps = case()
    d = logs[1]["data"]
    logs[1]["data"] = d[:65] + ("0" if d[65] != "0" else "1") + d[66:]  # last nibble of the message ID
    s = run(cfg, headers, proofs, logs, cps)
    assert s["range_outcome"] == "INVALID_EVIDENCE" and "END_STATE" in s["range_reason"]


# ---------------------------------------------------------------- chain evidence
def test_wrong_anchor_is_invalid_evidence():
    cfg, headers, proofs, logs, cps = case()
    cfg["anchor"]["hash"] = "0x" + "00" * 32
    assert run(cfg, headers, proofs, logs, cps)["range_outcome"] == "INVALID_EVIDENCE"


def test_wrong_code_hash_is_unsupported_deployment():
    cfg, headers, proofs, logs, cps = case()
    cfg["code_hash"] = "0x" + "22" * 32
    assert run(cfg, headers, proofs, logs, cps)["range_outcome"] == "UNSUPPORTED"


def test_altered_storage_proof_is_invalid_evidence():
    cfg, headers, proofs, logs, cps = case()
    sp = next(s for s in proofs[str(cfg["b1"])]["storageProof"] if int(s["key"], 16) == 135)
    n = bytearray(bytes.fromhex(sp["proof"][-1][2:]))
    n[-3] ^= 1
    sp["proof"][-1] = "0x" + n.hex()
    assert run(cfg, headers, proofs, logs, cps)["range_outcome"] == "INVALID_EVIDENCE"


def test_missing_proofs_are_unavailable():
    cfg, headers, _, logs, cps = case()
    assert run(cfg, headers, {}, logs, cps)["range_outcome"] == "UNAVAILABLE"


# ---------------------------------------------------------------- published checkpoints
def test_missing_checkpoint_is_unavailable_only_for_that_index():
    cfg, headers, proofs, logs, cps = case()
    i = sorted(cps)[1]
    cps[i] = None
    s = run(cfg, headers, proofs, logs, cps)
    assert dict((r["index"], r["outcome"]) for r in s["results"])[i] == "UNAVAILABLE"
    assert s["counts"]["VERIFIED_MATCH"] == 2


def test_embedded_index_differs_from_request():
    cfg, headers, proofs, logs, cps = case()
    a, b = sorted(cps)[:2]
    cps[a] = cps[b]  # file at index a carries index b's checkpoint
    r = run(cfg, headers, proofs, logs, cps)["results"][0]
    assert r["outcome"] == "CHECKPOINT_DISAGREEMENT" and any("embedded index" in x for x in r["reasons"])


@pytest.mark.parametrize("path,label", [(("value", "checkpoint", "root"), "root differs"),
                                        (("value", "message_id"), "message_id differs")])
def test_altered_root_or_message_id(path, label):
    cfg, headers, proofs, logs, cps = case()
    i = sorted(cps)[0]
    doc = json.loads(cps[i])
    node = doc
    for k in path[:-1]:
        node = node[k]
    node[path[-1]] = "0x" + "11" * 32
    cps[i] = json.dumps(doc).encode()
    r = run(cfg, headers, proofs, logs, cps)["results"][0]
    assert r["outcome"] == "CHECKPOINT_DISAGREEMENT" and label in r["reasons"]


def test_wrong_origin_or_hook_in_checkpoint():
    cfg, headers, proofs, logs, cps = case()
    i = sorted(cps)[0]
    doc = json.loads(cps[i])
    doc["value"]["checkpoint"]["mailbox_domain"] = 2
    cps[i] = json.dumps(doc).encode()
    assert run(cfg, headers, proofs, logs, cps)["results"][0]["outcome"] == "CHECKPOINT_DISAGREEMENT"


def test_signature_from_unexpected_key():
    cfg, headers, proofs, logs, cps = case()
    i = sorted(cps)[0]
    s = run(cfg, headers, proofs, logs, cps)["results"][0]
    other = published_checkpoint(i, bytes.fromhex(s["derived_root"][2:]), bytes.fromhex(s["derived_message_id"][2:]),
                                 key=b"\x07" * 32)
    cps[i] = other
    r = run(cfg, headers, proofs, logs, cps)["results"][0]
    assert r["outcome"] == "SIGNATURE_FAILURE" and "not the configured expected signer" in r["reasons"][0]


@pytest.mark.parametrize("mutate,reason", [
    (lambda d: d["signature"].update(s=hex(C.SECP256K1_N - int(d["signature"]["s"], 16)),
                                     v=55 - d["signature"]["v"]), "high-s"),
    (lambda d: d.update(serialized_signature="0x" + "00" * 65), "serialized_signature"),
    (lambda d: d["signature"].update(v=29), "out of range"),
    (lambda d: d["signature"].update(r="not-hex"), "malformed"),
])
def test_malformed_or_malleable_signatures(mutate, reason):
    cfg, headers, proofs, logs, cps = case()
    i = sorted(cps)[0]
    doc = json.loads(cps[i])
    mutate(doc)
    if reason == "high-s":
        doc.pop("serialized_signature")
    cps[i] = json.dumps(doc).encode()
    r = run(cfg, headers, proofs, logs, cps)["results"][0]
    assert r["outcome"] == "SIGNATURE_FAILURE" and reason in r["reasons"][0]


def test_unparseable_checkpoint_is_unavailable():
    cfg, headers, proofs, logs, cps = case()
    cps[sorted(cps)[0]] = b"<html>not json</html>"
    assert run(cfg, headers, proofs, logs, cps)["results"][0]["outcome"] == "UNAVAILABLE"


# ---------------------------------------------------------------- bounded HTTP client: failures are unavailability
class _Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code, headers=None):
    return urllib.error.HTTPError("https://x", code, "err", headers or {}, None)


def test_rpc_failure_is_unavailable_after_bounded_retries(monkeypatch):
    monkeypatch.setattr(net.time, "sleep", lambda s: None)
    calls = []

    def opener(req, timeout):
        calls.append(1)
        raise _http_error(503)
    c = net.Client(retries=2, opener=opener)
    with pytest.raises(net.Unavailable):
        c.rpc("https://x", "eth_getProof", [])
    assert len(calls) == 3


def test_429_retried_with_capped_retry_after_then_succeeds(monkeypatch):
    slept = []
    monkeypatch.setattr(net.time, "sleep", lambda s: slept.append(s))
    seq = [_http_error(429, {"Retry-After": "120"}), None]

    def opener(req, timeout):
        e = seq.pop(0)
        if e:
            raise e
        return _Resp(json.dumps([{"jsonrpc": "2.0", "id": 0, "result": "0x1"}]).encode())
    assert net.Client(opener=opener).rpc("https://x", "eth_blockNumber", []) == "0x1"
    assert slept == [10]


def test_jsonrpc_error_is_unavailable_and_404_is_missing(monkeypatch):
    c = net.Client(opener=lambda req, timeout: _Resp(json.dumps(
        [{"jsonrpc": "2.0", "id": 0, "error": {"code": 4444, "message": "proof window"}}]).encode()))
    with pytest.raises(net.Unavailable):
        c.rpc("https://x", "eth_getProof", [])

    def nf(req, timeout):
        raise _http_error(404)
    assert net.Client(opener=nf).get("https://x/checkpoint_1_with_id.json", "checkpoint") is None


def test_budget_and_size_limits(monkeypatch):
    c = net.Client(budget=1, opener=lambda req, timeout: _Resp(b"x" * 10))
    c.get("https://x/a", "a")
    with pytest.raises(net.BudgetExceeded):
        c.get("https://x/b", "b")
    with pytest.raises(net.Unavailable):
        net.Client(max_bytes=5, opener=lambda req, timeout: _Resp(b"x" * 10)).get("https://x/c", "c")


def test_collect_refuses_output_inside_repository():
    from shadow import collect
    with pytest.raises(SystemExit):
        collect.main(["--config", str(ROOT / "README.md"), "--out", str(ROOT / "shadow" / "tmp")])


# ---------------------------------------------------------------- offline replay end to end
def _write_evidence(d, headers, proofs, logs, cps, cfg_path):
    import hashlib
    (d / "checkpoints").mkdir(parents=True)
    (d / "headers.json").write_text(json.dumps(headers))
    (d / "proofs.json").write_text(json.dumps(proofs))
    (d / "logs.json").write_text(json.dumps(logs))
    for i, b in cps.items():
        if b is not None:
            (d / "checkpoints" / f"checkpoint_{i}_with_id.json").write_bytes(b)
    files = {str(p.relative_to(d)): dict(sha256=hashlib.sha256(p.read_bytes()).hexdigest(), bytes=p.stat().st_size)
             for p in d.rglob("*.json")}
    (d / "manifest.json").write_text(json.dumps(dict(
        config_sha256=hashlib.sha256(cfg_path.read_bytes()).hexdigest(), started="synthetic", acquisition_seconds=0,
        status={}, provider_attempts=[], requests=dict(requests=0, by_host={}), files=files)))


def test_offline_replay_end_to_end(tmp_path):
    from shadow import replay
    cfg, headers, proofs, logs, cps = case()
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    _write_evidence(tmp_path / "ev", headers, proofs, logs, cps, cfg_path)
    out = tmp_path / "summary.json"
    assert replay.main(["--config", str(cfg_path), "--evidence", str(tmp_path / "ev"), "--summary", str(out)]) == 0
    s = json.loads(out.read_text())
    assert s["counts"]["VERIFIED_MATCH"] == 3 and s["inputs_bound_to_manifest"] and s["input_problems"] == []


# ---------------------------------------------------------------- the adapter never signs
ADAPTER_MODULES = ["compare.py", "collect.py", "replay.py", "net.py", "header.py", "configure.py"]


def test_adapter_sources_reference_no_signing_api():
    for m in ADAPTER_MODULES:
        src = (ROOT / "shadow" / m).read_text()
        for banned in ("eth_account", "evsigner.signer", "sign_message", "sign_range", "sign_hash", "_raw_sign",
                       "from evsigner import HyperlaneEvidenceSigner"):
            assert banned not in src, f"{m} references {banned}"


def test_evaluate_and_replay_run_with_all_signing_entry_points_trapped(monkeypatch, tmp_path):
    cfg, headers, proofs, logs, cps = case()  # synthetic signing happens here, before the traps
    import eth_account
    import evsigner.signer as S

    def trap(*a, **k):
        raise AssertionError("a signing entry point was invoked by the shadow adapter")
    for name in ("sign_message", "unsafe_sign_hash", "sign_transaction", "sign_typed_data"):
        if hasattr(eth_account.Account, name):
            monkeypatch.setattr(eth_account.Account, name, trap)
    monkeypatch.setattr(S.HyperlaneEvidenceSigner, "sign_range", trap)
    monkeypatch.setattr(S.HyperlaneEvidenceSigner, "_raw_sign", trap)
    assert run(cfg, headers, proofs, logs, cps)["counts"]["VERIFIED_MATCH"] == 3
    test_offline_replay_end_to_end(tmp_path)


def test_released_verifier_unchanged():
    import subprocess
    diff = subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", "v0.1.0", "--", "evsigner", "fixtures",
                           "tests"], capture_output=True)
    assert diff.returncode == 0, "released verifier, fixtures or default tests differ from v0.1.0"
    assert re.search(r"testpaths\s*=\s*tests", (ROOT / "pytest.ini").read_text())


# ---------------------------------------------------------------- run status and exit codes (regression)
def test_range_failure_leaves_per_index_counts_at_zero():
    cfg, headers, proofs, logs, cps = case()
    s = run(cfg, headers, proofs, logs[:-1], cps)
    assert s["range_outcome"] == "UNAVAILABLE" and all(v == 0 for v in s["counts"].values())
    assert C.run_status(s) == ("UNAVAILABLE", 2)


def _empty_range():
    cfg, headers, proofs, logs, cps = case()
    cfg["b0"] = cfg["b1"]  # same block at both ends: an authenticated range with no insertions
    return cfg, headers, {str(cfg["b1"]): proofs[str(cfg["b1"])]}, logs, cps


def test_empty_range_is_verified_empty_not_missing_evidence():
    cfg, headers, proofs, _, cps = _empty_range()
    s = run(cfg, headers, proofs, [], cps)
    assert s["range_outcome"] == "VERIFIED_EMPTY" and s["insertions"] == 0 and s["results"] == []
    assert C.run_status(s) == ("NO_INSERTIONS", 2)  # nothing compared: not agreement, not success


def test_empty_range_with_stray_logs_is_invalid_and_missing_logs_unavailable():
    cfg, headers, proofs, logs, cps = _empty_range()
    assert run(cfg, headers, proofs, logs, cps)["range_outcome"] == "INVALID_EVIDENCE"
    assert run(cfg, headers, proofs, None, cps)["range_outcome"] == "UNAVAILABLE"


def _replay_case(tmp_path, mutate):
    from shadow import replay
    cfg, headers, proofs, logs, cps = case()
    mutate(cfg, headers, proofs, logs, cps)
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    _write_evidence(tmp_path / "ev", headers, proofs, logs, cps, cfg_path)
    out = tmp_path / "summary.json"
    code = replay.main(["--config", str(cfg_path), "--evidence", str(tmp_path / "ev"), "--summary", str(out)])
    return code, json.loads(out.read_text())


def _alter_root(cfg, headers, proofs, logs, cps):
    i = sorted(cps)[0]
    doc = json.loads(cps[i])
    doc["value"]["checkpoint"]["root"] = "0x" + "11" * 32
    cps[i] = json.dumps(doc).encode()


def _drop_checkpoint(cfg, headers, proofs, logs, cps):
    cps[sorted(cps)[1]] = None


def _mutate_leaf(cfg, headers, proofs, logs, cps):
    d = logs[1]["data"]
    logs[1]["data"] = d[:65] + ("0" if d[65] != "0" else "1") + d[66:]


@pytest.mark.parametrize("mutate,status,code", [
    (lambda *a: None, "COMPLETE_MATCH", 0),
    (_alter_root, "FINDINGS", 1),
    (_drop_checkpoint, "INCOMPLETE", 2),
    (_mutate_leaf, "INVALID_EVIDENCE", 3),
])
def test_replay_exit_code_and_run_status(tmp_path, mutate, status, code):
    got_code, s = _replay_case(tmp_path, mutate)
    assert (got_code, s["run_status"], s["exit_code"]) == (code, status, code)


def test_partial_match_never_reports_complete(tmp_path):
    code, s = _replay_case(tmp_path, _drop_checkpoint)
    assert s["counts"]["VERIFIED_MATCH"] == 2 and s["run_status"] != "COMPLETE_MATCH" and code != 0


def test_evidence_changed_after_collection_is_input_mismatch(tmp_path):
    from shadow import replay
    cfg, headers, proofs, logs, cps = case()
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    _write_evidence(tmp_path / "ev", headers, proofs, logs, cps, cfg_path)
    (tmp_path / "ev" / "logs.json").write_text(json.dumps(logs) + " ")  # same content, different bytes
    out = tmp_path / "s.json"
    assert replay.main(["--config", str(cfg_path), "--evidence", str(tmp_path / "ev"), "--summary", str(out)]) == 3
    assert json.loads(out.read_text())["run_status"] == "INPUT_MISMATCH"


def test_collect_reports_incomplete_with_exit_2(tmp_path, monkeypatch):
    from shadow import collect

    class FailingClient(net.Client):
        def _attempt(self, req, what):
            self.log.append(dict(what=what, url=req.full_url, status=503, bytes=0, seconds=0))
            raise net.Unavailable(f"{what}: HTTP 503")

        def rpc_batch(self, url, calls, what):
            self._attempt(type("R", (), {"full_url": url})(), what)
    monkeypatch.setattr(collect, "Client", FailingClient)
    cfg, *_ = case()
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    assert collect.main(["--config", str(cfg_path), "--out", str(tmp_path / "out")]) == 2
    m = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert m["complete"] is False and m["status"]["headers"] == "unavailable"


# ---------------------------------------------------------------- adversarial review regressions
def _evidence_dir(tmp_path, cps_at_collection=None, name="ev"):
    cfg, headers, proofs, logs, cps = case()
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    use = cps if cps_at_collection is None else cps_at_collection(dict(cps))
    _write_evidence(tmp_path / name, headers, proofs, logs, use, cfg_path)
    return cfg_path, tmp_path / name, cps


def _replay(cfg_path, ev, out):
    from shadow import replay
    code = replay.main(["--config", str(cfg_path), "--evidence", str(ev), "--summary", str(out)])
    return code, json.loads(out.read_text())


def test_checkpoint_added_after_collection_is_not_used(tmp_path):
    idx = sorted(case()[4])[1]
    cfg_path, ev, cps = _evidence_dir(tmp_path, lambda c: {**c, idx: None})  # missing when collected
    (ev / "checkpoints" / f"checkpoint_{idx}_with_id.json").write_bytes(cps[idx])  # genuine file added later
    code, s = _replay(cfg_path, ev, tmp_path / "s.json")
    assert (code, s["run_status"]) == (3, "INPUT_MISMATCH")
    assert any("not in manifest" in p for p in s["input_problems"])


def test_failed_replay_replaces_stale_successful_summary(tmp_path):
    cfg_path, ev, _ = _evidence_dir(tmp_path)
    out = tmp_path / "s.json"
    assert _replay(cfg_path, ev, out)[1]["run_status"] == "COMPLETE_MATCH"
    (ev / "manifest.json").unlink()  # e.g. interrupted collection
    code, s = _replay(cfg_path, ev, out)
    assert (code, s["run_status"]) == (4, "REPLAY_ERROR")  # never exit 1 (FINDINGS) and never the stale summary


def test_usage_error_does_not_use_a_verification_exit_code():
    from shadow import replay
    with pytest.raises(SystemExit) as e:
        replay.main(["--config", "x.json"])  # missing --evidence
    assert e.value.code == 4


@pytest.mark.parametrize("name", ["checkpoint_x_with_id.json", "checkpoint_0332574_with_id.json",
                                  "checkpoint_332574_with_id.json.bak"])
def test_non_canonical_checkpoint_files_are_input_mismatch(tmp_path, name):
    cfg_path, ev, cps = _evidence_dir(tmp_path)
    bad = json.loads(cps[sorted(cps)[0]])
    bad["value"]["checkpoint"]["root"] = "0x" + "11" * 32
    (ev / "checkpoints" / name).write_text(json.dumps(bad))
    code, s = _replay(cfg_path, ev, tmp_path / "s.json")
    assert (code, s["run_status"]) == (3, "INPUT_MISMATCH")


def test_manifest_rewritten_after_editing_evidence_still_fails_verification(tmp_path):
    """Recomputing manifest hashes gives consistency, not authenticity: proofs and signatures still decide."""
    cfg, headers, proofs, logs, cps = case()
    d = logs[1]["data"]
    logs[1]["data"] = d[:65] + ("0" if d[65] != "0" else "1") + d[66:]
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    _write_evidence(tmp_path / "ev", headers, proofs, logs, cps, cfg_path)  # manifest hashes match the edit
    code, s = _replay(cfg_path, tmp_path / "ev", tmp_path / "s.json")
    assert (code, s["run_status"]) == (3, "INVALID_EVIDENCE") and s["inputs_bound_to_manifest"]


def test_collect_refuses_non_empty_output_directory(tmp_path):
    from shadow import collect
    out = tmp_path / "out"
    (out / "checkpoints").mkdir(parents=True)
    (out / "checkpoints" / "checkpoint_1_with_id.json").write_text("{}")  # stale file from an earlier run
    cfg, *_ = case()
    (tmp_path / "cfg.json").write_text(json.dumps(cfg))
    with pytest.raises(SystemExit):
        collect.main(["--config", str(tmp_path / "cfg.json"), "--out", str(out)])
    assert sorted(p.name for p in out.rglob("*") if p.is_file()) == ["checkpoint_1_with_id.json"]
