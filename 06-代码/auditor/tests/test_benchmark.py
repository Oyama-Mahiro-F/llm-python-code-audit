# -*- coding: utf-8 -*-
"""批量跑批/汇总模块单测(不调用 Docker)。"""
import json
import tempfile
import unittest
from pathlib import Path

from auditor import benchmark


class TestBenchmark(unittest.TestCase):
    def _write_report(self, path: Path, alert_id: str, verdict: str,
                      filename: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "summary": {"run_id": path.parent.name, "total": 1},
            "findings": [{
                "alert_id": alert_id,
                "cwe": "CWE-89",
                "source_alert": {"path": filename},
                "verdict": {"verdict": verdict, "mode": "A"},
                "overhead": {"llm_calls": 1, "sandbox_runs": 1},
            }],
        }
        path.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")

    def test_collect_merges_reports_and_labels(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            r1 = root / "r1" / "audit_report.json"
            r2 = root / "r2" / "audit_report.json"
            self._write_report(r1, "A-001", "TP", "vuln.py")
            self._write_report(r2, "A-001", "TP", "safe.py")
            cases_path = root / "cases.json"
            cases_path.write_text(json.dumps({
                "dataset": "unit",
                "cases": [
                    {"case_id": "c1", "project": "p1", "alerts": ["a1.json"],
                     "report": "r1/audit_report.json",
                     "ground_truth": {"labels": {
                         "A-001": {"label": "vulnerable", "path": "vuln.py"}}}},
                    {"case_id": "c2", "project": "p2", "alerts": ["a2.json"],
                     "report": "r2/audit_report.json",
                     "ground_truth": {"labels": {
                         "A-001": {"label": "clean", "path": "safe.py"}}}},
                ],
            }, ensure_ascii=False), encoding="utf-8")

            _, cases = benchmark.load_cases(cases_path)
            out = root / "out"
            out.mkdir()
            # 直接复用已存在的 report,不跑 Docker
            rc = benchmark.collect(cases, out, "unit")
            self.assertEqual(rc, 0)
            self.assertTrue((out / "metrics.md").exists())
            metrics = json.loads((out / "metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics["total"], 2)
            self.assertEqual(metrics["confusion"]["tp"], 1)
            self.assertEqual(metrics["confusion"]["fp"], 1)
            self.assertEqual(metrics["precision"], 0.5)

    def test_load_cases_resolves_relative_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "p").mkdir()
            (root / "a.json").write_text("{}", encoding="utf-8")
            p = root / "cases.json"
            p.write_text(json.dumps({
                "cases": [{"case_id": "c", "project": "p",
                           "alerts": ["a.json"]}],
            }), encoding="utf-8")
            _, cases = benchmark.load_cases(p)
            self.assertEqual(Path(cases[0]["project"]), root / "p")
            self.assertEqual(Path(cases[0]["alerts"][0]), root / "a.json")


if __name__ == "__main__":
    unittest.main()
