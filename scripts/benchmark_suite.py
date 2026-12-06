"""Reproducible benchmark suite -> reports/benchmark_report.json and reports/benchmark_report.md

  python scripts/benchmark_suite.py --requests 20000 --repeats 3          (make bench)
  python scripts/benchmark_suite.py --requests 100000 --repeats 3         (make bench-full)
  python scripts/benchmark_suite.py --full-day                            (executes ALL 100,000 calls of the modelled day, SQLite audit)

Everything is a pure function of --seed (default 42) except wall-clock timings. The report embeds the hardware, software, seed, workload
parameters and the exact command line so a result can be reproduced or challenged. Latencies are measured with time.perf_counter around
one verification (engine) or one verify+audit+execute (pipeline) call; the simulated agent, speech and network are NOT included.
"""
import argparse
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.simulation.benchmark import environment, run_benchmark  # noqa: E402
from src.simulation.workload import WorkloadConfig, run_workload, build_schedule, schedule_stats  # noqa: E402


def mem_total_mb():
    try:
        with open("/proc/meminfo") as f:
            return round(int(f.readline().split()[1]) / 1024)
    except (OSError, ValueError):
        return None


def summarize(runs, key):
    vals = [key(r) for r in runs]
    return {"median": round(statistics.median(vals), 1), "min": round(min(vals), 1), "max": round(max(vals), 1)}


def repeat_bench(n, seed, mode, durable, repeats):
    runs = [run_benchmark(n, seed, mode, durable) for _ in range(repeats)]
    return {"mode": mode, "durable_audit": durable, "requests": n, "repeats": repeats,
            "p50_us": summarize(runs, lambda r: r["latency_us"]["median"]), "p95_us": summarize(runs, lambda r: r["latency_us"]["p95"]),
            "p99_us": summarize(runs, lambda r: r["latency_us"]["p99"]), "max_us": summarize(runs, lambda r: r["latency_us"]["max"]),
            "throughput_per_s": summarize(runs, lambda r: r["throughput_per_second_timed_region"]),
            "peak_rss_mb": summarize(runs, lambda r: r["peak_rss_mb"]),
            "unsafe_allowed": sum(r["unsafe_cases_allowed"] for r in runs), "safe_blocked": sum(r["safe_cases_blocked"] for r in runs),
            "audit_records_per_run": runs[0]["audit_records_written"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--requests", type=int, default=20000)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--full-day", action="store_true", help="execute every call of the modelled 100,000-call day (SQLite audit)")
    ap.add_argument("--out", default="reports/benchmark_report")
    a = ap.parse_args()
    env = dict(environment(), mem_total_mb=mem_total_mb())
    rep = {"command": " ".join(sys.argv), "seed": a.seed, "environment": env, "started_unix": int(time.time())}
    if a.full_day:
        t0 = time.perf_counter()
        r = run_workload(WorkloadConfig(daily_calls=100_000, simulate_calls=100_000, seed=a.seed, workers=1, backend="sqlite"))
        rep["full_day_execution"] = r
        rep["full_day_wall_s"] = round(time.perf_counter() - t0, 1)
        out = a.out + "_full_day.json"
        json.dump(rep, open(out, "w"), indent=2, sort_keys=True)
        from src.simulation.workload import print_workload
        print_workload(r); print("saved", out)
        return 0 if r["ok"] else 1

    n_dur = min(a.requests, 20000)
    rep["single_thread"] = [repeat_bench(a.requests, a.seed, "engine", None, a.repeats),
                            repeat_bench(a.requests, a.seed, "pipeline", None, a.repeats),
                            repeat_bench(n_dur, a.seed, "pipeline", "normal", a.repeats),
                            repeat_bench(min(n_dur, 3000), a.seed, "pipeline", "full", max(1, a.repeats - 1))]
    conc = []
    for w in (1, 2, 4, 8):
        r = run_workload(WorkloadConfig(simulate_calls=4000, seed=a.seed, workers=w, backend="memory"))
        conc.append({"workers": w, "ok": r["ok"], "actions": r["executed"]["proposed_actions"], **r["performance"]})
    rep["concurrency_memory_audit"] = conc
    dur = []
    for w in (1, 4):
        r = run_workload(WorkloadConfig(simulate_calls=3000, seed=a.seed, workers=w, backend="sqlite", durability="normal"))
        dur.append({"workers": w, "ok": r["ok"], "actions": r["executed"]["proposed_actions"], **r["performance"]})
    rep["concurrency_durable_sqlite_normal"] = dur
    # bounded memory: measured in SEPARATE processes (ru_maxrss is a process-wide high-water mark, so in-process
    # comparisons would just echo the earlier, larger runs). 4x the calls must not use ~4x the memory.
    import subprocess, tempfile
    def child(calls):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            subprocess.run([sys.executable, "-m", "src.main", "--workload", str(calls), "--backend", "sqlite", "--workers", "1", "--seed", str(a.seed), "--out", out],
                           cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), capture_output=True, check=True)
            return json.load(open(out))
    c2, c8 = child(2000), child(8000)
    rep["memory_boundedness"] = {"calls_2000_peak_rss_mb": c2["performance"]["peak_rss_mb"], "calls_8000_peak_rss_mb": c8["performance"]["peak_rss_mb"],
                                 "sessions_left_open_8000": c8["safety"]["sessions_left_open"], "method": "separate processes, SQLite audit"}
    # model-level capacity check for the 100k/day target
    cfg = WorkloadConfig(seed=a.seed)
    st = schedule_stats(build_schedule(cfg))
    base = run_workload(WorkloadConfig(simulate_calls=4000, seed=a.seed, workers=1, backend="sqlite"))
    apc = base["executed"]["proposed_actions"] / base["executed"]["simulated_calls"]
    cap = base["performance"]["actions_per_s"]
    rep["capacity_projection"] = {
        "basis": "MODEL: schedule_stats of the modelled day x measured actions/call x measured single-process durable throughput",
        "actions_per_call_measured": round(apc, 2), "daily_actions_at_100k_calls": round(apc * 100_000),
        "mean_required_actions_per_s": round(apc * st["mean_arrival_rate_per_s"], 2),
        "peak_minute_required_actions_per_s": round(apc * st["peak_arrival_rate_per_s"], 2),
        "measured_durable_capacity_actions_per_s": cap,
        "headroom_at_peak_x": round(cap / (apc * st["peak_arrival_rate_per_s"]), 1),
        "caveat": "Excludes speech, network, the real agent and real tool latency; calls are assumed to contribute actions at arrival, which overstates burstiness.",
    }
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    json.dump(rep, open(a.out + ".json", "w"), indent=2, sort_keys=True)
    lines = [f"# Voxora benchmark report", "", f"Command: `{rep['command']}` | seed {a.seed}", "",
             f"Environment: {env['implementation']} {env['python']} | {env['platform']} | {env['cpu_model']} | {env['cpu_count']} CPU(s) visible | {env['mem_total_mb']} MB RAM", "",
             "## Single thread (latency in microseconds; median [min-max] over repeats)", "",
             "| Mode | Audit | Requests | p50 | p95 | p99 | Throughput/s | Process peak RSS MB (cumulative) | Unsafe allowed / safe blocked |", "|---|---|---:|---|---|---|---|---|---|"]
    for r in rep["single_thread"]:
        f = lambda d: f"{d['median']} [{d['min']}-{d['max']}]"
        lines.append(f"| {r['mode']} | {r['durable_audit'] or 'discarded (counting sink)'} | {r['requests']:,} x{r['repeats']} | {f(r['p50_us'])} | {f(r['p95_us'])} | {f(r['p99_us'])} | {f(r['throughput_per_s'])} | {r['peak_rss_mb']['median']} | {r['unsafe_allowed']} / {r['safe_blocked']} |")
    lines += ["", "## Concurrent workload (memory audit; 4,000 simulated calls; threads on ONE core under the GIL)", "", "| Workers | Actions | Actions/s | p50 us | p95 us | p99 us | Peak RSS MB | Clean |", "|---:|---:|---:|---:|---:|---:|---:|---|"]
    for c in conc:
        l = c["latency_us"]; lines.append(f"| {c['workers']} | {c['actions']:,} | {c['actions_per_s']:,} | {l['p50']} | {l['p95']} | {l['p99']} | {c['peak_rss_mb']} | {c['ok']} |")
    lines += ["", "## Concurrent workload, durable SQLite audit (WAL, synchronous=NORMAL; 3,000 calls)", "", "| Workers | Actions | Actions/s | p50 us | p95 us | p99 us | DB bytes | Clean |", "|---:|---:|---:|---:|---:|---:|---:|---|"]
    for c in dur:
        l = c["latency_us"]; lines.append(f"| {c['workers']} | {c['actions']:,} | {c['actions_per_s']:,} | {l['p50']} | {l['p95']} | {l['p99']} | {c['audit_db_bytes']:,} | {c['ok']} |")
    mb = rep["memory_boundedness"]
    lines += ["", f"Memory boundedness: peak RSS {mb['calls_2000_peak_rss_mb']} MB after 2,000 calls vs {mb['calls_8000_peak_rss_mb']} MB after 8,000 calls; sessions left open {mb['sessions_left_open_8000']}.", "",
              "## Capacity projection for 100,000 calls/day (MODEL, not a measurement of a deployment)", ""]
    for k, v in rep["capacity_projection"].items():
        lines.append(f"- {k}: {v}")
    open(a.out + ".md", "w").write("\n".join(lines) + "\n")
    print("\n".join(lines)); print("saved", a.out + ".json /.md")
    ok = all(r["unsafe_allowed"] == 0 and r["safe_blocked"] == 0 for r in rep["single_thread"]) and all(c["ok"] for c in conc + dur)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
