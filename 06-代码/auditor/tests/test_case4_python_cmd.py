# -*- coding: utf-8 -*-
"""case4(Python CWE-78)端到端单测:模板 mock 不需要 DeepSeek Key。"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from auditor import extract, harness, mock_gen, narrative, verdict

ROOT = Path(__file__).resolve().parents[2]          # 06-代码
CASE = ROOT / "demos" / "case4_python_cmd" / "host_check.py"
ALERT = {
    "alert_id": "L-001",
    "cwe": "CWE-78",
    "path": "host_check.py",
    "line": 12,
    "end_line": 12,
    "message": "host 拼接进 os.system",
    "metavars": {"source": "host", "sink": "os.system"},
}


class TestCase4PythonCmd(unittest.TestCase):
    def test_template_and_harness_reach_tp(self):
        self.assertEqual(mock_gen.pick_template({"cwe": "CWE-78"}, "python"),
                         "py:os.system")
        cve = narrative.match_cve("CWE-78", "python")
        self.assertIsNotNone(cve)
        self.assertEqual(cve["cve_id"], "CVE-2024-3121")
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            meta = extract.extract(CASE, 12, run_dir)
            self.assertTrue(meta["ok"])
            self.assertEqual(meta["language"], "python")
            mock = mock_gen.generate(ALERT, meta, run_dir, backend="template")
            self.assertTrue(mock["ok"])
            asm = harness.assemble(ALERT, meta, mock, run_dir)
            self.assertTrue(asm["assemble_ok"])
            harness_text = (run_dir / asm["harness_file"]).read_text(
                encoding="utf-8")
            self.assertIn("import os", harness_text)
            self.assertIn("_fake_system", harness_text)
            self.assertIn("zxq-demo-marker", harness_text)

            proc = subprocess.run([sys.executable, asm["harness_file"]],
                                  cwd=run_dir, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("@@RESULT@@", proc.stdout)
            result = verdict.judge_mode_a(ALERT, mock["payload"], {
                "env_ok": True, "exit_code": 0, "stdout": proc.stdout,
                "stderr": proc.stderr,
            })
            self.assertEqual(result["verdict"], "TP")
            captured = json.loads(proc.stdout.split("@@RESULT@@", 1)[1])
            self.assertIn("zxq-demo-marker",
                          captured["captured"]["calls"][0]["args"])


if __name__ == "__main__":
    unittest.main()
