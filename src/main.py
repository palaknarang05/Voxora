"""Command line entry point.

  python -m src.main                      run the demo (default, ~1 second)
  python -m src.main --benchmark 10000    benchmark engine and pipeline
  python -m src.main --benchmark 100000 --mode pipeline --out reports/bench.json
  python -m src.main --serve [--host 127.0.0.1] [--port 8080]   REST API (env: VSAFETY_ADMIN_KEY, VSAFETY_AUDIT_PATH)
"""
from __future__ import annotations

import argparse
import sys

from src.demo import run_demo


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="voice-agent-safety")
    p.add_argument("--benchmark", type=int, metavar="N", help="run N verification requests instead of the demo")
    p.add_argument("--mode", choices=["engine", "pipeline", "both"], default="both")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out", help="write benchmark JSON here (mode suffix added when --mode both)")
    p.add_argument("--serve", action="store_true", help="run the REST API instead of the demo")
    p.add_argument("--host"); p.add_argument("--port", type=int)
    p.add_argument("--audit-path", default="reports/demo_audit.jsonl", help="demo audit log (JSONL)")
    args = p.parse_args(argv)

    if args.serve:
        from src.api import serve
        serve(args.host, args.port)
        return 0
    if args.benchmark is None:
        return run_demo(args.audit_path)

    from src.simulation.benchmark import print_result, run_benchmark, save
    modes = ["engine", "pipeline"] if args.mode == "both" else [args.mode]
    for m in modes:
        res = run_benchmark(args.benchmark, args.seed, m)
        print_result(res)
        if args.out:
            path = args.out if len(modes) == 1 else args.out.replace(".json", f"_{m}.json")
            save(res, path)
            print(f"  saved: {path}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
