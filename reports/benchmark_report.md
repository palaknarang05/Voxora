# Voxora benchmark report

Command: `scripts/benchmark_suite.py --requests 20000 --repeats 3` | seed 42

Environment: CPython 3.12.3 | Linux-6.18.44-fc-v1252-x86_64-with-glibc2.39 | Intel(R) Xeon(R) Processor @ 2.30GHz | 1 CPU(s) visible | 3992 MB RAM

## Single thread (latency in microseconds; median [min-max] over repeats)

| Mode | Audit | Requests | p50 | p95 | p99 | Throughput/s | Process peak RSS MB (cumulative) | Unsafe allowed / safe blocked |
|---|---|---:|---|---|---|---|---|---|
| engine | discarded (counting sink) | 20,000 x3 | 95.7 [95.2-97.0] | 143.8 [143.5-145.7] | 169.4 [168.4-172.3] | 9942.9 [9823.3-10008.9] | 26.2 | 0 / 0 |
| pipeline | discarded (counting sink) | 20,000 x3 | 205.9 [200.0-208.5] | 277.5 [262.2-286.6] | 322.9 [296.4-389.4] | 5100.3 [5075.8-5357.0] | 29.6 | 0 / 0 |
| pipeline | normal | 20,000 x3 | 312.0 [308.9-315.9] | 463.3 [440.8-488.6] | 5877.5 [5825.3-5936.9] | 2656.0 [2619.0-2731.2] | 31.0 | 0 / 0 |
| pipeline | full | 3,000 x2 | 888.4 [866.5-910.3] | 1342.7 [1229.4-1455.9] | 2098.2 [1904.9-2291.5] | 1230.8 [1204.2-1257.5] | 31.0 | 0 / 0 |

## Concurrent workload (memory audit; 4,000 simulated calls; threads on ONE core under the GIL)

| Workers | Actions | Actions/s | p50 us | p95 us | p99 us | Peak RSS MB | Clean |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 8,828 | 3,771.8 | 200.1 | 335.5 | 435.5 | 59.0 | True |
| 2 | 8,828 | 3,284.0 | 231.8 | 3930.8 | 7232.9 | 80.5 | True |
| 4 | 8,826 | 3,604.4 | 210.5 | 8121.8 | 17045.6 | 86.4 | True |
| 8 | 8,828 | 3,533.6 | 215.9 | 12368.9 | 20445.2 | 86.4 | True |

## Concurrent workload, durable SQLite audit (WAL, synchronous=NORMAL; 3,000 calls)

| Workers | Actions | Actions/s | p50 us | p95 us | p99 us | DB bytes | Clean |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 6,644 | 2,362.4 | 269.3 | 509.3 | 5821.2 | 19,447,808 | True |
| 4 | 6,644 | 2,206.7 | 312.3 | 10811.3 | 19456.5 | 19,431,424 | True |

Memory boundedness: peak RSS 48.2 MB after 2,000 calls vs 54.0 MB after 8,000 calls; sessions left open 0.

## Capacity projection for 100,000 calls/day (MODEL, not a measurement of a deployment)

- basis: MODEL: schedule_stats of the modelled day x measured actions/call x measured single-process durable throughput
- actions_per_call_measured: 2.21
- daily_actions_at_100k_calls: 220700
- mean_required_actions_per_s: 2.55
- peak_minute_required_actions_per_s: 25.53
- measured_durable_capacity_actions_per_s: 2237.5
- headroom_at_peak_x: 87.6
- caveat: Excludes speech, network, the real agent and real tool latency; calls are assumed to contribute actions at arrival, which overstates burstiness.
