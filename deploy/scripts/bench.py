"""Small load test: client_credentials against /token. Prints throughput and latency.

Usage: BENCH_CLIENT=demo-service BENCH_SECRET=... python deploy/scripts/bench.py [issuer] [n] [c]
The token endpoint is rate limited per IP (spec §13.5): raise IDP_TOKEN_RATE_LIMIT_PER_IP and
IDP_TOKEN_RATE_LIMIT_PER_CLIENT for the run, or you will be measuring the limiter.
"""

import asyncio
import os
import statistics
import sys
import time

import httpx

HTTP_OK = 200


async def worker(client: httpx.AsyncClient, url: str, jobs: int, latencies: list[float]) -> int:
    failures = 0
    auth = (os.environ["BENCH_CLIENT"], os.environ["BENCH_SECRET"])
    data = {"grant_type": "client_credentials", "resource": "orders-api", "scope": "orders:read"}
    for _ in range(jobs):
        started = time.perf_counter()
        response = await client.post(url, data=data, auth=auth)
        latencies.append(time.perf_counter() - started)
        failures += response.status_code != HTTP_OK
    return failures


def percentile(ordered: list[float], q: float) -> float:
    return ordered[min(len(ordered) - 1, int(len(ordered) * q))] * 1000


async def main(issuer: str, total: int, concurrency: int) -> None:
    latencies: list[float] = []
    started = time.perf_counter()
    async with httpx.AsyncClient(timeout=30) as client:
        results = await asyncio.gather(
            *(
                worker(client, f"{issuer}/token", total // concurrency, latencies)
                for _ in range(concurrency)
            )
        )
    elapsed = time.perf_counter() - started
    ordered = sorted(latencies)
    sys.stdout.write(
        f"{len(latencies)} requests, {concurrency} concurrent, {elapsed:.1f}s, "
        f"{len(latencies) / elapsed:.0f} req/s, failures {sum(results)}\n"
        f"latency ms: mean {statistics.mean(latencies) * 1000:.0f}  "
        f"p50 {percentile(ordered, 0.5):.0f}  p95 {percentile(ordered, 0.95):.0f}  "
        f"p99 {percentile(ordered, 0.99):.0f}\n"
    )


if __name__ == "__main__":
    args = sys.argv[1:]
    asyncio.run(
        main(
            args[0] if args else "http://localhost:8000",
            int(args[1]) if len(args) > 1 else 200,
            int(args[2]) if len(args) > 2 else 10,
        )
    )
