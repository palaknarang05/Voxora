"""Command line entry point.

  python -m src.main                      run the demo (default, ~1 second)
  python -m src.main --benchmark 10000    benchmark engine and pipeline
  python -m src.main --benchmark 100000 --mode pipeline --out reports/bench.json
  python -m src.main --serve [--host 127.0.0.1] [--port 8080]   REST API (env: VOXORA_ADMIN_KEY, VOXORA_AUDIT_PATH)
  python -m src.main --generate 2000 [--seed 7] [--show 5]       generated hostile-agent calls checked by an independent oracle
        add --workers 8 (threads on one shared system), --fault audit|checks (fault injection)
  python -m src.main --workload 2000 [--daily 100000] [--workers 4] [--backend memory|sqlite] [--hostile 0.08]   daily-traffic simulation
  python -m src.verify                                           what `make run` executes: demo + invariants + workload + recovery + benchmark, exit 1 on any failure
  python -m src.main --races                                    concurrent attacks on single-use guarantees
  python -m src.main --verify-audit reports/demo_audit.jsonl    verify a saved audit log and run tamper experiments on a copy
"""
from __future__ import annotations

import argparse
import sys

from src.demo import run_demo


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="voxora")
    p.add_argument("--benchmark", type=int, metavar="N", help="run N verification requests instead of the demo")
    p.add_argument("--mode", choices=["engine", "pipeline", "both"], default="both")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out", help="write benchmark JSON here (mode suffix added when --mode both)")
    p.add_argument("--serve", action="store_true", help="run the REST API instead of the demo")
    p.add_argument("--host"); p.add_argument("--port", type=int)
    p.add_argument("--audit-path", default="reports/demo_audit.jsonl", help="demo audit log (JSONL)")
    p.add_argument("--generate", type=int, metavar="N", help="run N generated calls checked by the independent oracle")
    p.add_argument("--workers", type=int, default=1, help="threads for --generate (shared system)")
    p.add_argument("--fault", choices=["audit", "checks"], help="inject audit-write or invariant-check failures during --generate")
    p.add_argument("--show", type=int, default=0, help="print N explained sample decisions from --generate")
    p.add_argument("--races", action="store_true", help="run concurrent single-use / isolation attacks")
    p.add_argument("--workload", type=int, metavar="N", help="simulate N calls (a stratified sample of --daily calls) through the real pipeline")
    p.add_argument("--daily", type=int, default=100_000, help="calls in the modelled day (default 100000)")
    p.add_argument("--hostile", type=float, default=0.08, help="fraction of hostile calls in --workload")
    p.add_argument("--backend", choices=["memory", "sqlite"], default="memory", help="audit backend for --workload")
    p.add_argument("--durability", choices=["normal", "full"], default="normal", help="sqlite fsync policy for --workload")
    p.add_argument("--tool-failures", type=float, default=0.02); p.add_argument("--audit-failures", type=float, default=0.01)
    p.add_argument("--verify-audit", metavar="PATH", help="verify a JSONL audit log")
    args = p.parse_args(argv)

    if args.verify_audit:
        from src.reporting.audit import chain_head, read_lines, verify_chain
        from src.reporting.integrity import tamper_experiments
        try:
            lines = read_lines(args.verify_audit)
        except OSError as exc:
            print(f"cannot read {args.verify_audit}: {type(exc).__name__}", file=sys.stderr)
            return 2
        ok, msg = verify_chain(lines)
        print(f"{args.verify_audit}: {'OK' if ok else 'BROKEN'} - {msg}")
        if ok:
            print("head: %d records, %s" % chain_head(lines))
            for what, detected, m in tamper_experiments(lines):
                print(f"  {'DETECTED    ' if detected else 'NOT DETECTED'} {what} -> {m}")
        return 0 if ok else 1
    if args.workload:
        from src.simulation.workload import WorkloadConfig, print_workload, run_workload
        res = run_workload(WorkloadConfig(daily_calls=args.daily, simulate_calls=args.workload, seed=args.seed,
                                          hostile_fraction=args.hostile, workers=max(1, args.workers), backend=args.backend,
                                          durability=args.durability, tool_failure_rate=args.tool_failures,
                                          audit_failure_rate=args.audit_failures))
        print_workload(res)
        if args.out:
            import json as _json, os as _os
            _os.makedirs(_os.path.dirname(args.out) or ".", exist_ok=True)
            _json.dump(res, open(args.out, "w"), indent=2, sort_keys=True)
            print(f"  saved: {args.out}")
        return 0 if res["ok"] else 1
    if args.races:
        from src.simulation.agent_sim import race_checks
        rep = race_checks()
        print("\n".join(rep.race_summary))
        print(f"audit: hash chain {'OK' if rep.chain_ok else 'BROKEN'} ({rep.chain_msg})")
        for prob in rep.race_problems + rep.audit_problems:
            print("PROBLEM:", prob)
        return 0 if (rep.chain_ok and not rep.race_problems and not rep.audit_problems) else 1
    if args.generate:
        from src.simulation.agent_sim import print_report, run_generated
        rep = run_generated(args.generate, args.seed, workers=args.workers, sample_every=7 if args.show else 0, fault=args.fault)
        print_report(rep, args.show)
        return 0 if rep.ok else 1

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
