"""Measured latency and transfer-size benchmark for RentLoop."""

import statistics
import time
import urllib.request

BASE = "http://127.0.0.1:8000"
ENDPOINTS = [
    "/",
    "/styles.css",
    "/app.js",
    "/api/health",
    "/api/items",
    "/api/items?category=cameras&sort=price_asc",
]


def measure(path: str, runs: int = 25):
    times_ms = []
    wire_bytes = 0
    encoding = "none"
    cache_ctrl = ""
    for _ in range(runs):
        req = urllib.request.Request(
            BASE + path,
            headers={"Accept-Encoding": "gzip"},
        )
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read()
            dt = (time.perf_counter() - t0) * 1000.0
            times_ms.append(dt)
            wire_bytes = len(body)
            encoding = resp.headers.get("Content-Encoding", "none")
            cache_ctrl = resp.headers.get("Cache-Control", "none")
    times_ms.sort()
    p50 = statistics.median(times_ms)
    p95 = times_ms[int(len(times_ms) * 0.95) - 1]
    return p50, p95, wire_bytes, encoding, cache_ctrl


if __name__ == "__main__":
    print(f"{'Endpoint':<44} {'p50(ms)':>8} {'p95(ms)':>8} {'Bytes':>9} {'Enc':>6}  Cache-Control")
    print("-" * 105)
    for ep in ENDPOINTS:
        p50, p95, size, enc, cc = measure(ep)
        print(f"{ep:<44} {p50:>8.2f} {p95:>8.2f} {size:>9} {enc:>6}  {cc}")
