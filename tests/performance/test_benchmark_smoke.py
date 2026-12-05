"""Smoke tests for the benchmark harness. These do NOT assert speed (hardware
dependent); they assert that the harness is correct and reproducible."""
import json
import os
import tempfile
import unittest

from src.simulation.benchmark import CASES, percentile, run_benchmark, save


class TestBenchmarkHarness(unittest.TestCase):
    def test_no_unsafe_case_allowed_and_no_safe_case_blocked(self):
        for mode in ("engine", "pipeline"):
            r = run_benchmark(1500, seed=3, mode=mode)
            self.assertEqual(r["unsafe_cases_allowed"], 0, mode)
            self.assertEqual(r["safe_cases_blocked"], 0, mode)
            self.assertEqual(r["allow"] + r["block"], 1500)

    def test_workload_is_reproducible_for_a_seed(self):
        a, b = run_benchmark(800, seed=9), run_benchmark(800, seed=9)
        self.assertEqual((a["allow"], a["block"]), (b["allow"], b["block"]))
        c = run_benchmark(800, seed=10)
        self.assertNotEqual((a["allow"], a["block"]), (c["allow"], c["block"]))

    def test_pipeline_mode_executes_only_allowed_tool_calls_and_audits_everything(self):
        r = run_benchmark(1000, seed=5, mode="pipeline")
        self.assertLessEqual(r["tool_operations_executed"], r["allow"])
        self.assertGreaterEqual(r["audit_records_written"], 1000 + r["tool_operations_executed"])

    def test_percentiles_and_output_file(self):
        vals = sorted(range(1, 101))
        self.assertEqual(percentile(vals, 50), 50)
        self.assertEqual(percentile(vals, 95), 95)
        self.assertEqual(percentile(vals, 99), 99)
        r = run_benchmark(200, seed=1)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json"); save(r, p)
            self.assertEqual(json.load(open(p))["requests"], 200)
        lat = r["latency_us"]
        self.assertTrue(lat["median"] <= lat["p95"] <= lat["p99"] <= lat["max"])

    def test_case_weights_cover_safe_and_unsafe(self):
        self.assertTrue(any(c[2] for c in CASES) and any(not c[2] for c in CASES))
        self.assertEqual(sum(c[1] for c in CASES), 100)

    def test_invalid_mode_rejected(self):
        with self.assertRaises(ValueError):
            run_benchmark(10, mode="turbo")


if __name__ == "__main__":
    unittest.main()
