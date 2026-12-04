# Offline benchmark and evaluation

## Reproduction

Tested on Apple M1 ARM64, macOS 26.5.2 and Python 3.12.16. The benchmark binds an ephemeral server to 127.0.0.1. The transport accepts only `bench.example` and rewrites that request to the chosen loopback port. The server synthesizes HTML, duplicate responses, 10 ms delays, disconnects, oversized responses and HTTP 429 with Retry-After. No public website is contacted. Each case uses a temporary SQLite database.

```sh
uv sync --locked
uv run python scripts/benchmark.py
```

The script runs each case in a fresh Python process. Results below are the measured local run from 3 December 2026. They describe this laptop and synthetic server. Local throughput does not predict public Internet speed.

| Pages | Workers | Elapsed | Pages/s | Peak RSS | CPU | Mean fetch | P95 fetch | Mean SQLite transaction | Failed pages | Exact duplicate |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 3 | 1.496 s | 66.82 | 70.05 MiB | 30.2% | 26.82 ms | 39.82 ms | 0.329 ms | 2% | 63.0% |
| 100 | 10 | 1.205 s | 82.96 | 70.89 MiB | 35.0% | 22.74 ms | 100.44 ms | 0.348 ms | 2% | 63.0% |
| 1,000 | 3 | 14.565 s | 68.66 | 68.92 MiB | 22.1% | 24.81 ms | 5.95 ms | 0.349 ms | 2% | 65.1% |
| 1,000 | 10 | 12.485 s | 80.09 | 72.00 MiB | 31.2% | 21.60 ms | 23.56 ms | 0.367 ms | 2% | 65.1% |

Benchmark artifacts include timing and operating-system scheduling variation. A small number of observations makes a P95 unstable. In particular, the 100 page, 10 worker P95 contains a delayed synthetic rate-limit retry. The benchmark’s per-page fetch-duration sample includes failed responses while the denominator for P95 excludes them, and HTTP errors may retry. Treat tail values as diagnostic output rather than a service-level guarantee. Throughput counts terminal page jobs, including failures. The fixed workload produces a 2% expected disconnect rate and a recurring oversized response. The duplicate fraction is based on identical content hashes.

## Classification evaluation

The separate held-out file has 12 clearly synthetic examples, balanced as four suspected and eight benign. Contextual classification produced TP=4, TN=6, FP=1, FN=1, precision=0.800, recall=0.800 and F1=0.800. The rule-only comparison produced TP=4, TN=4, FP=3, FN=1, precision=0.571, recall=0.800 and F1=0.667. The “AI” comparison exercises a deterministic mock opinion for the one eligible ambiguous case. It produces the same confusion matrix and is **not evidence about a live model**.

The positive set includes a deliberately terse, implied promotion that all three modes miss. The false positive is an editorial quotation requiring more contextual exclusion. These small fictional cases illustrate current limitations. They do not establish accuracy on the open web, legal status, or jurisdictional relevance. Add analyst-labeled cases before making operational accuracy claims.

## Further measurements

CPU and resident memory use psutil samples. Peak RSS is the highest 20 ms sample and may miss shorter peaks. SQLite transaction duration covers successful application transactions. The synthetic run measures neither disk-heavy retention, actual TLS peers, provider costs, nor multi-process contention. Verify again on the target 8 GB Mac and Linux laptop before setting field budgets.
