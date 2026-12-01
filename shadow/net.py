"""Bounded HTTP for live acquisition: timeouts, response-size limit, request budget, small retry policy.

Records every attempt (url, method, status, bytes, seconds) so the run can report request counts and provider
availability. Used only by shadow/configure.py and shadow/collect.py, never by offline replay or tests.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

USER_AGENT = "evsigner-shadow/0.1 (read-only experiment)"
RETRY_STATUS = {429, 500, 502, 503, 504}


class BudgetExceeded(Exception):
    pass


class Unavailable(Exception):
    """A request could not produce a usable response within the policy. Not evidence of misconduct."""


class Client:
    def __init__(self, budget=400, timeout=30, max_bytes=8_000_000, retries=2, backoff=1.5, opener=None):
        self.budget, self.timeout, self.max_bytes = budget, timeout, max_bytes
        self.retries, self.backoff = retries, backoff
        self.opener = opener or urllib.request.urlopen
        self.log = []

    def _attempt(self, req, what):
        if len(self.log) >= self.budget:
            raise BudgetExceeded(f"request budget {self.budget} exhausted")
        t0 = time.monotonic()
        entry = dict(what=what, url=req.full_url, status=None, bytes=0)
        try:
            with self.opener(req, timeout=self.timeout) as resp:
                body = resp.read(self.max_bytes + 1)
                entry.update(status=getattr(resp, "status", 200), bytes=len(body))
                if len(body) > self.max_bytes:
                    entry["status"] = "too_large"
                    raise Unavailable(f"{what}: response exceeds {self.max_bytes} bytes")
                return body
        except urllib.error.HTTPError as e:
            entry["status"] = e.code
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            entry["status"] = f"net:{type(e).__name__}"
            raise
        finally:
            entry["seconds"] = round(time.monotonic() - t0, 3)
            self.log.append(entry)

    def get(self, url, what, max_bytes=None):
        """GET with retries on transient failures. Returns bytes, or None for a definitive 403/404 (not found)."""
        req = urllib.request.Request(url, headers={"user-agent": USER_AGENT})
        saved = self.max_bytes
        self.max_bytes = max_bytes or self.max_bytes
        try:
            for attempt in range(self.retries + 1):
                try:
                    return self._attempt(req, what)
                except urllib.error.HTTPError as e:
                    if e.code in (403, 404):
                        return None
                    if e.code not in RETRY_STATUS or attempt == self.retries:
                        raise Unavailable(f"{what}: HTTP {e.code}") from None
                    self._sleep(e, attempt)
                except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                    if attempt == self.retries:
                        raise Unavailable(f"{what}: {type(e).__name__}") from None
                    self._sleep(None, attempt)
        finally:
            self.max_bytes = saved

    def rpc(self, url, method, params, what=None):
        """JSON-RPC call. Returns `result`; raises Unavailable on transport failure or a JSON-RPC error."""
        out = self.rpc_batch(url, [(method, params)], what or method)
        return out[0]

    def rpc_batch(self, url, calls, what):
        body = json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)])
        req = urllib.request.Request(url, body.encode(), {"content-type": "application/json",
                                                          "user-agent": USER_AGENT})
        for attempt in range(self.retries + 1):
            try:
                raw = self._attempt(req, what)
                break
            except urllib.error.HTTPError as e:
                if e.code not in RETRY_STATUS or attempt == self.retries:
                    raise Unavailable(f"{what}: HTTP {e.code}") from None
                self._sleep(e, attempt)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt == self.retries:
                    raise Unavailable(f"{what}: {type(e).__name__}") from None
                self._sleep(None, attempt)
        try:
            data = json.loads(raw)
        except ValueError:
            raise Unavailable(f"{what}: response is not JSON") from None
        if isinstance(data, dict):  # some providers answer a batch with one error object
            raise Unavailable(f"{what}: {str(data.get('error', data))[:120]}")
        by_id = {d.get("id"): d for d in data if isinstance(d, dict)}
        out = []
        for i in range(len(calls)):
            d = by_id.get(i)
            if d is None or "result" not in d or d["result"] is None:
                err = (d or {}).get("error", "missing result")
                raise Unavailable(f"{what}: {str(err)[:120]}")
            out.append(d["result"])
        return out

    def _sleep(self, http_error, attempt):
        delay = self.backoff * (2 ** attempt)
        if http_error is not None:
            ra = http_error.headers.get("Retry-After") if http_error.headers else None
            if ra and ra.isdigit():
                delay = min(int(ra), 10)
        time.sleep(delay)

    def stats(self):
        hosts = {}
        for e in self.log:
            h = e["url"].split("/")[2]
            s = hosts.setdefault(h, dict(attempts=0, ok=0, failed=0, bytes=0))
            s["attempts"] += 1
            s["bytes"] += e["bytes"]
            s["ok" if e["status"] == 200 else "failed"] += 1
        return dict(requests=len(self.log), by_host=hosts)
