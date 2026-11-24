# Benchmark

Measured with `deploy/scripts/bench.py`: `client_credentials` with `client_secret_basic` against
one uvicorn worker, SQLite lite mode, rate limits raised, on a developer laptop (Apple silicon).
These are indicative numbers for one process, not a capacity claim.

| Requests | Concurrency | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|
| 200 | 10 | 37 req/s | 242 ms | 427 ms | 513 ms |
| 400 | 40 | 41 req/s | 909 ms | 1183 ms | 1210 ms |

**Reading it:** throughput is flat at about 40 req/s however many clients wait, so the limit is
the work per request, not the server loop. That work is Argon2id verification of the client
secret (64 MiB, t=3), deliberately slow and run in a pool of 4 threads. Latency under load is
mostly queueing behind that pool. Levers, in order: use `private_key_jwt` for service clients
(a signature check instead of a password hash), run more workers/replicas, and raise
`MAX_CONCURRENT_HASHES` only if the host has the memory (4 × 64 MiB now). Public-client token
requests (PKCE, no secret) skip Argon2 and are far cheaper. Not measured: Postgres/Redis mode,
authorization-code flow, DPoP.
