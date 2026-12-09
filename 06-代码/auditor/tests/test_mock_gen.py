# -*- coding: utf-8 -*-
"""mock_gen(LLM 路径)与泛化判定器的单元测试。全部离线:replay/dry 后端,不烧 API。

运行:cd 06-代码 && .venv/Scripts/python.exe -m unittest discover -s auditor/tests -v
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from auditor import mock_gen, verdict  # noqa: E402

ALERT_89 = {"alert_id": "A-001", "cwe": "CWE-89",
            "message": "SQL 注入告警", "line": 20}
ALERT_78 = {"alert_id": "A-078", "cwe": "CWE-78",
            "message": "os.system 命令注入告警", "line": 8}
ALERT_UNSUPPORTED = {"alert_id": "A-999", "cwe": "CWE-999",
                     "message": "未内置模板的 CWE 告警", "line": 12}
EXTRACT = {"ok": True, "sink_function": "run_command",
           "snippet_path": "unused"}

GOOD_MOCK_78 = {
    "imports": ["import os"],
    "mock_code": ("CAPTURED = {'sink_api': 'os.system', 'calls': []}\n"
                  "\n"
                  "def _fake_system(cmd):\n"
                  "    CAPTURED['calls'].append({'args': str(cmd)})\n"
                  "    return 0\n"
                  "\n"
                  "def _install_mock():\n"
                  "    import os\n"
                  "    os.system = _fake_system\n"),
    "payload": mock_gen.MARKER + "; echo pwned",
    "rationale": "掉包 os.system,只记录命令不执行",
}
BAD_MOCK_CALL = {
    "imports": ["import os"],
    "mock_code": ("CAPTURED = {'sink_api': 'os.system', 'calls': []}\n"
                  "def _install_mock():\n"
                  "    import os\n"
                  "    os.system('ls')  # 危险:桩里真调用了\n"),
    "payload": mock_gen.MARKER,
}
BROKEN_PY = {
    "imports": ["import sqlite3"],
    "mock_code": "CAPTURED = {oops!!!\n\ndef _install_mock():\n    pass\n",
    "payload": mock_gen.MARKER,
}


def _replay_file(tmp: Path, key: str, item: dict) -> str:
    p = tmp / "mock_replay.json"
    p.write_text(json.dumps({key: json.dumps(item, ensure_ascii=False)}),
                 encoding="utf-8")
    return str(p)


class TestMockGenTemplate(unittest.TestCase):
    def test_template_default_still_works(self):
        with tempfile.TemporaryDirectory() as td:
            info = mock_gen.generate(ALERT_89, EXTRACT, td)
            self.assertTrue(info["ok"])
            self.assertEqual(info["generated_by"], "template")
            self.assertIn("sanitized", info["mock_code"])
            self.assertEqual(mock_gen.MARKER in info["payload"], True)

    def test_template_unsupported_cwe_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            info = mock_gen.generate(ALERT_UNSUPPORTED, EXTRACT, td)
            self.assertFalse(info["ok"])
            self.assertIn("no_template_for", info["error"])

    def test_new_python_templates_validate_and_generate(self):
        new_cwes = [
            "CWE-78", "CWE-95", "CWE-706", "CWE-939",
            "CWE-79", "CWE-327", "CWE-502",
        ]
        for cwe in new_cwes:
            with self.subTest(cwe=cwe), tempfile.TemporaryDirectory() as td:
                alert = {"alert_id": f"T-{cwe}", "cwe": cwe,
                         "message": f"{cwe} 测试告警", "line": 5}
                info = mock_gen.generate(alert, EXTRACT, td)
                self.assertTrue(info["ok"], f"{cwe}: {info.get('error')}")
                self.assertEqual(info["generated_by"], "template")
                self.assertIn(mock_gen.MARKER, info["payload"])
                err = mock_gen._validate(
                    info["mock_code"], info["payload"], info["imports"], "python"
                )
                self.assertIsNone(err, f"{cwe} failed _validate: {err}")

    def test_new_python_templates_capture_and_sanitized(self):
        # 1. CWE-78: subprocess shell=False list -> sanitized=True; os.system -> TP capture
        ns78 = {}
        exec(mock_gen.TEMPLATES["py:os.system"]["mock_code"], ns78)
        ns78["_fake_os_cmd"](f"{mock_gen.MARKER}; id")
        ns78["_fake_subproc_run"](["echo", mock_gen.MARKER], shell=False)
        self.assertEqual(len(ns78["CAPTURED"]["calls"]), 2)
        self.assertIn(mock_gen.MARKER, ns78["CAPTURED"]["calls"][0]["args"])
        self.assertTrue(ns78["CAPTURED"]["calls"][1]["sanitized"])

        # 2. CWE-327: md5/sha1 -> sanitized=False; sha256 -> sanitized=True
        ns327 = {}
        exec(mock_gen.TEMPLATES["py:hashlib.weak"]["mock_code"], ns327)
        ns327["_fake_sha1"](mock_gen.MARKER.encode())
        ns327["_fake_new"]("sha256", mock_gen.MARKER.encode())
        self.assertFalse(ns327["CAPTURED"]["calls"][0]["sanitized"])
        self.assertTrue(ns327["CAPTURED"]["calls"][1]["sanitized"])

        # 3. CWE-502: yaml.load without SafeLoader -> False; with SafeLoader -> True
        ns502 = {}
        exec(mock_gen.TEMPLATES["py:pickle.loads"]["mock_code"], ns502)
        class SafeLoader:
            pass
        ns502["_fake_yaml_load"](mock_gen.MARKER)
        ns502["_fake_yaml_load"](mock_gen.MARKER, Loader=SafeLoader)
        self.assertFalse(ns502["CAPTURED"]["calls"][0]["sanitized"])
        self.assertTrue(ns502["CAPTURED"]["calls"][1]["sanitized"])

        # 4. CWE-95 / 706 / 939 / 79 capture check
        for key, fn_name in [
            ("py:builtins.eval", "_fake_code_exec"),
            ("py:importlib.import_module", "_fake_import_module"),
            ("py:urllib.request.urlopen", "_fake_url_req"),
        ]:
            ns = {}
            exec(mock_gen.TEMPLATES[key]["mock_code"], ns)
            ns[fn_name](mock_gen.MARKER)
            self.assertEqual(len(ns["CAPTURED"]["calls"]), 1)
            self.assertIn(mock_gen.MARKER, ns["CAPTURED"]["calls"][0]["args"])

        ns79 = {}
        exec(mock_gen.TEMPLATES["py:markupsafe.Markup"]["mock_code"], ns79)
        ns79["_FakeMarkup"](f"<b>{mock_gen.MARKER}</b>")
        self.assertIn(mock_gen.MARKER, ns79["CAPTURED"]["calls"][0]["args"])


class TestMockGenLLM(unittest.TestCase):
    def test_llm_good_response_cwe78(self):
        with tempfile.TemporaryDirectory() as td:
            rf = _replay_file(Path(td), "A-078::attempt1", GOOD_MOCK_78)
            info = mock_gen.generate(ALERT_78, EXTRACT, td, backend="replay",
                                     replay_file=rf)
            self.assertTrue(info["ok"], info.get("llm_error"))
            self.assertEqual(info["generated_by"], "llm(replay)")
            # replay 为离线回放、零 API 成本,不计入 LLM 调用预算
            self.assertEqual(info["llm_calls"], 0)
            self.assertIn("import os", info["imports"])
            self.assertEqual(
                (Path(td) / "mock_patch.py").exists(), True)
            compile(info["mock_code"], "<mock>", "exec")

    def test_llm_bad_python_falls_back_to_template_for_cwe89(self):
        with tempfile.TemporaryDirectory() as td:
            rf = _replay_file(Path(td), "A-001::attempt1", BROKEN_PY)
            info = mock_gen.generate(ALERT_89, EXTRACT, td, backend="replay",
                                     replay_file=rf)
            self.assertTrue(info["ok"])
            self.assertEqual(info["generated_by"], "llm->fallback-template")
            self.assertIn("语法错误", info["fallback_reason"])

    def test_llm_bad_python_no_fallback_for_unsupported_cwe(self):
        with tempfile.TemporaryDirectory() as td:
            rf = _replay_file(Path(td), "A-999::attempt1", BROKEN_PY)
            info = mock_gen.generate(ALERT_UNSUPPORTED, EXTRACT, td, backend="replay",
                                     replay_file=rf)
            self.assertFalse(info["ok"])
            self.assertIn("no_template", info["error"])

    def test_blocklist_rejects_mock_that_calls_dangerous_api(self):
        with tempfile.TemporaryDirectory() as td:
            rf = _replay_file(Path(td), "A-999::attempt1", BAD_MOCK_CALL)
            info = mock_gen.generate(ALERT_UNSUPPORTED, EXTRACT, td, backend="replay",
                                     replay_file=rf)
            self.assertFalse(info["ok"])
            self.assertIn("危险调用形态", info["error"])

    def test_validation_allows_patch_assignment_form(self):
        # `os.system = _fake` 是拦截本身,不得被黑名单误杀
        self.assertIsNone(mock_gen._validate(
            GOOD_MOCK_78["mock_code"], GOOD_MOCK_78["payload"],
            GOOD_MOCK_78["imports"]))

    def test_unbalanced_or_missing_marker_rejected(self):
        bad = dict(GOOD_MOCK_78)
        bad["payload"] = "no marker here"
        reason = mock_gen._validate(bad["mock_code"], bad["payload"],
                                    bad["imports"])
        self.assertIn("标记串", reason)


class TestVerdictGeneric(unittest.TestCase):
    RUN_OK = {"env_ok": True, "exit_code": 0,
              "stdout": '@@RESULT@@{"captured": {"calls": []}, "error": null}'}

    def _run_with_calls(self, calls):
        stdout = ('@@RESULT@@'
                  + json.dumps({"captured": {"calls": calls},
                                "error": None}, ensure_ascii=False))
        return {"env_ok": True, "exit_code": 0, "stdout": stdout,
                "stderr": ""}

    def test_payload_in_cmd_field_is_tp(self):
        run = self._run_with_calls([
            {"args": f"ls {mock_gen.MARKER}; echo pwned"}])
        v = verdict.judge_mode_a(ALERT_78, mock_gen.MARKER + "; echo pwned",
                                 run)
        self.assertEqual(v["verdict"], "TP")

    def test_sanitized_flag_is_fp(self):
        run = self._run_with_calls([
            {"args": f"ls {mock_gen.MARKER}", "sanitized": True}])
        v = verdict.judge_mode_a(ALERT_78, mock_gen.MARKER, run)
        self.assertEqual(v["verdict"], "FP")

    def test_no_reach_is_unconfirmed(self):
        run = self._run_with_calls([{"args": "ls harmless"}])
        v = verdict.judge_mode_a(ALERT_78, mock_gen.MARKER, run)
        self.assertEqual(v["verdict"], "Unconfirmed")

    def test_sqlite_template_params_still_recognized(self):
        # 模板兼容:参数化绑定(params 非空)视为净化 → FP
        run = self._run_with_calls([
            {"sql": f"SELECT * WHERE name = '{mock_gen.MARKER}'",
             "params": "(username,)"}])
        v = verdict.judge_mode_a(ALERT_89, mock_gen.MARKER, run)
        self.assertEqual(v["verdict"], "FP")


if __name__ == "__main__":
    unittest.main()
