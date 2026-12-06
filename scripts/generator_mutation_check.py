"""How many injected bugs does the generated-scenario run (plus race checks) detect ON ITS OWN?

Same mutants as scripts/mutation_check.py, but instead of the unit-test suite only the generator is run:
2 normal seeds, 1 audit-fault run, 1 check-fault run and the race checks. Mutants that sit behind
defence-in-depth layers or in the API cannot be reached through the pipeline and are expected to be missed.

  python scripts/generator_mutation_check.py --start 1 --end 27
"""
import argparse, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mutation_check import MUTANTS, ROOT  # noqa: E402

CODE = """
import sys
from src.simulation.agent_sim import run_generated, race_checks
bad = 0
for seed in (1, 2):
    bad += not run_generated(250, seed).ok
bad += not run_generated(150, 3, fault="audit").ok
bad += not run_generated(150, 4, fault="checks").ok
bad += not race_checks(8, 6).ok
sys.exit(1 if bad else 0)
"""

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--start", type=int, default=1); ap.add_argument("--end", type=int, default=len(MUTANTS))
    a = ap.parse_args()
    detected = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "reports", ".git"))
        for i, (label, rel, old, new) in enumerate(MUTANTS, 1):
            if not a.start <= i <= a.end:
                continue
            path = os.path.join(work, rel)
            orig = open(path, encoding="utf-8").read()
            if old not in orig:
                print(f"{i:02d} {label}: PATTERN NOT FOUND"); return 1
            open(path, "w", encoding="utf-8").write(orig.replace(old, new, 1))
            try:
                killed = subprocess.run([sys.executable, "-c", CODE], cwd=work, capture_output=True, timeout=180).returncode != 0
            except subprocess.TimeoutExpired:
                killed = True
            finally:
                open(path, "w", encoding="utf-8").write(orig)
            detected += killed
            print(f"{i:02d} {label:72s} {'DETECTED' if killed else 'not detected'}", flush=True)
    print(f"detected by generator+races alone: {detected} of {a.end - a.start + 1}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
