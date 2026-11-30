# -*- coding: utf-8 -*-
"""指标模块单测(不依赖 Docker / 数据集)。"""
import json
import tempfile
import unittest
from pathlib import Path

from auditor import metrics


def _finding(alert_id, verdict, path, cwe="CWE-89"):
    return metrics.normalize_finding({
        "alert_id": alert_id,
        "cwe": cwe,
        "source_alert": {"path": path},
        "verdict": {"verdict": verdict, "mode": "A"},
        "overhead": {"llm_calls": 1, "sandbox_runs": 1, "wall_time_s": 0.5},
    }, case_id="case1")


class TestMetrics(unittest.TestCase):
    def setUp(self):
        self.gt = metrics.GroundTruth(
            dataset="unit",
            by_alert={
                "case1:A-001": {"label": "vulnerable", "cwe": "CWE-89"},
                "case1:A-002": {"label": "clean", "cwe": "CWE-89"},
                "case1:A-003": {"label": "vulnerable", "cwe": "CWE-78"},
                "case1:A-004": {"label": "clean", "cwe": "CWE-79"},
            },
        )
        self.findings = [
            _finding("A-001", "TP", "vuln1.py", "CWE-89"),
            _finding("A-002", "TP", "safe1.py", "CWE-89"),
            _finding("A-003", "Unconfirmed", "vuln2.py", "CWE-78"),
            _finding("A-004", "FP", "safe2.py", "CWE-79"),
        ]

    def test_confusion_and_rates(self):
        r = metrics.evaluate(self.findings, self.gt)
        self.assertEqual(r["confusion"], {"tp": 1, "fp": 1, "fn": 1, "tn": 1})
        self.assertEqual(r["precision"], 0.5)
        self.assertEqual(r["recall"], 0.5)
        self.assertEqual(r["f1"], 0.5)
        self.assertEqual(r["false_positive_rate"], 0.5)
        self.assertEqual(r["unconfirmed_rate"], 0.25)
        self.assertEqual(r["suppression_correctness"], 1.0)
        self.assertEqual(r["dynamic_confirmation_rate"], 0.25)
        self.assertEqual(r["total"], 4)
        self.assertEqual(r["known_truth"], 4)

    def test_group_by_cwe(self):
        r = metrics.evaluate(self.findings, self.gt)
        self.assertEqual(r["by_cwe"]["CWE-89"]["tp"], 1)
        self.assertEqual(r["by_cwe"]["CWE-89"]["fp"], 1)
        self.assertEqual(r["by_cwe"]["CWE-78"]["fn"], 1)
        self.assertEqual(r["by_cwe"]["CWE-79"]["tn"], 1)

    def test_file_level_ground_truth_fallback(self):
        f = metrics.normalize_finding({
            "alert_id": "X-001",
            "source_alert": {"path": "/src/vuln.py"},
            "verdict": {"verdict": "TP"},
        })
        gt = metrics.GroundTruth(
            dataset="files",
            by_file={"vuln.py": "vulnerable", "safe.py": "clean"})
        r = metrics.evaluate([f], gt)
        self.assertEqual(r["confusion"]["tp"], 1)
        self.assertEqual(r["precision"], 1.0)

    def test_unknown_truth_is_excluded(self):
        f = metrics.normalize_finding({
            "alert_id": "X-001",
            "source_alert": {"path": "missing.py"},
            "verdict": {"verdict": "TP"},
        })
        r = metrics.evaluate([f], metrics.GroundTruth(dataset="empty"))
        self.assertEqual(r["known_truth"], 0)
        self.assertEqual(r["unknown_truth"], 1)
        self.assertIsNone(r["precision"])
        self.assertTrue(r["warnings"])

    def test_write_outputs(self):
        r = metrics.evaluate(self.findings, self.gt)
        with tempfile.TemporaryDirectory() as td:
            paths = metrics.write_outputs(r, td)
            self.assertTrue(Path(paths["metrics"]).exists())
            self.assertTrue(Path(paths["markdown"]).exists())
            self.assertTrue(Path(paths["csv"]).exists())
            self.assertTrue((Path(td) / "charts" / "verdicts.svg").exists())
            doc = json.loads(Path(paths["metrics"]).read_text(encoding="utf-8"))
            self.assertEqual(doc["total"], 4)


if __name__ == "__main__":
    unittest.main()
