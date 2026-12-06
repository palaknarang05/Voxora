"""Probe: pipeline latency when the audit log goes to a real file (the 100k benchmark discards audit lines).

  python scripts/disk_audit_probe.py            # writes reports/disk_audit_probe.json
Single thread. FileSink reopens the file per record (as shipped); --fsync forces a flush to disk per record.
"""
import json, os, random, sys, tempfile, time, statistics
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.clock import ManualClock
from src.pipeline import build_system
from src.reporting.audit import FileSink
from src.simulation.benchmark import CASES, build_case, environment, percentile
from src.simulation.driver import Driver


def probe(n, fsync):
    rng = random.Random(42)
    names, weights = [c[0] for c in CASES], [c[1] for c in CASES]
    with tempfile.TemporaryDirectory() as d:
        clock = ManualClock(1_700_000_000.0)
        system = build_system(FileSink(os.path.join(d, "a.jsonl"), fsync=fsync), clock)
        drv = Driver(system, clock)
        lat = []
        for i in range(n):
            act = build_case(drv, rng.choices(names, weights)[0], f"p{i}")
            t = time.perf_counter(); system.pipeline.process(act); lat.append(time.perf_counter() - t)
            drv.close_session(f"p{i}")
    lat.sort()
    return {"requests": n, "fsync": fsync, "median_us": round(statistics.median(lat) * 1e6, 1),
            "p95_us": round(percentile(lat, 95) * 1e6, 1), "p99_us": round(percentile(lat, 99) * 1e6, 1),
            "throughput_per_s": round(n / sum(lat), 1)}


if __name__ == "__main__":
    out = {"environment": environment(), "runs": [probe(20000, False), probe(2000, True)]}
    os.makedirs("reports", exist_ok=True)
    json.dump(out, open("reports/disk_audit_probe.json", "w"), indent=2)
    print(json.dumps(out["runs"], indent=2))
