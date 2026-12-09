# AegisMesh Measured Results

This document contains only values captured by repository scripts or test runs.
It does not contain projections or benchmark targets.

## Detector serving benchmark

Captured in `results/serving_benchmark.json` on Windows 11 with 12 logical CPU
cores.

| Metric | Measured |
|---|---:|
| Single-event p50 | 62.022 ms |
| Single-event p95 | 67.645 ms |
| Single-event p99 | 77.054 ms |
| Single-event throughput | 16.348 events/sec |
| Batch p50 | 291.928 ms |
| Batch p95 | 353.613 ms |
| Batch p99 | 1725.266 ms |
| Batch throughput | 710.414 events/sec |

Reproduce:

```powershell
$env:PYTHONPATH='ai-service'
python scripts/benchmark_serving.py --events 10000 --batch 256
```

## HTTP evidence

Captured in `results/phase6_benchmark.json` on Windows 11 with 12 logical CPU
cores, 20 requests per endpoint.

| Endpoint | Successful | p50 | p95 | max |
|---|---:|---:|---:|---:|
| Backend health | 20/20 | 23.520 ms | 43.525 ms | 131.623 ms |
| AI health | 20/20 | 12.392 ms | 27.503 ms | 28.001 ms |
| AI metrics | 20/20 | 3.741 ms | 26.113 ms | 26.866 ms |

Reproduce:

```powershell
python scripts/phase6_benchmark.py --requests 20 --timeout 5
```

## Test evidence

| Suite | Measured |
|---|---:|
| AI service | 182 tests passed |
| Backend | 77 tests passed |
| Frontend | lint/build succeeded |

These values were measured after the Phase 6 provider fix and Phase 5 close-out.
