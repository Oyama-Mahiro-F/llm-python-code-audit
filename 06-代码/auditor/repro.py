# -*- coding: utf-8 -*-
"""第三方复现率实测(任务书 3.5 口径)。

定义:抽样已确认(TP)的漏洞,由**未参与该条验证的执行者**,仅依据报告所附材料
(可执行脚本、payload、环境快照、复现命令)独立重跑一遍,记录是否得到同一结论。

本工具把"独立重跑"落成可审计的流程:
  ① prepare:只从 audit_report.json 里取材料(harness 文件、payload、env_snapshot),
     复制到独立的 repro 目录 —— 模拟"第三方只拿到报告材料";
  ② shell:在全新容器中执行(容器步骤由 shell 代执行);
  ③ collect:重新解析输出、重新按模式 A 判定,与原始判定/截获实参比对,
     给出复现率 = 复现成功条数 / 抽样条数。

    python -m auditor.repro prepare --report <a.json> [<b.json> ...] --out records/repro
    bash records/repro/repro_cmds.sh
    python -m auditor.repro collect --out records/repro
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import sandbox, verdict

ROOT = Path(__file__).resolve().parents[1]
OUT_DEFAULT = ROOT / "records" / "repro"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _load_reports(paths: list[str]) -> list[dict]:
    docs = []
    for p in paths:
        d = json.loads(Path(p).read_text(encoding="utf-8"))
        d["_source"] = str(Path(p).resolve())
        docs.append(d)
    return docs


def cmd_prepare(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cmds = ["#!/usr/bin/env bash", "set -u", "export MSYS_NO_PATHCONV=1"]
    index = []
    for doc in _load_reports(args.report):
        for f in doc.get("findings", []):
            v = (f.get("verdict") or {}).get("verdict")
            if v != "TP":          # 只抽已确认的样本
                continue
            ev = f.get("evidence") or {}
            run_dir = Path(ev.get("run_dir") or "")
            hfile = (f.get("harness") or {}).get("harness_file") or "harness.py"
            lang = ((f.get("extract") or {}).get("language")) or "python"
            src_harness = run_dir / hfile
            payload_file = run_dir / "payload.txt"
            env_file = run_dir / "env_snapshot.json"
            if not src_harness.exists():
                index.append({"alert_id": f.get("alert_id"), "ok": False,
                              "error": "harness_missing"})
                continue

            key = f"{Path(doc['_source']).parent.name}__{f.get('alert_id')}"
            dst = out / key
            dst.mkdir(parents=True, exist_ok=True)
            # 只交付报告材料:脚本 + payload + 环境快照(不给提取元数据与源码)
            shutil.copy(src_harness, dst / hfile)
            shutil.copy(payload_file, dst / "payload.txt")
            if env_file.exists():
                shutil.copy(env_file, dst / "env_snapshot.json")
            cmd = sandbox.emit_command_file(
                dst, harness_name=hfile, language=lang).replace(
                    f'> "{dst.resolve().as_posix()}/image_id.txt"',
                    f'> "{dst.resolve().as_posix()}/image_id.txt"')
            cmds.append(f'echo "=== {key} ==="')
            cmds.append(cmd)
            index.append({
                "key": key,
                "alert_id": f.get("alert_id"),
                "source_report": doc["_source"],
                "language": lang,
                "harness_file": hfile,
                "harness_sha": _sha(src_harness.read_text(encoding="utf-8")),
                "original_verdict": v,
                "original_captured": (f.get("narrative") or {}).get("captured_arg"),
                "original_reason": (f.get("verdict") or {}).get("reason"),
                "repro_dir": dst.resolve().as_posix(),
                "ok": True,
            })
    (out / "repro_index.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "repro_cmds.sh").write_text("\n".join(cmds) + "\n", encoding="utf-8")
    n = sum(1 for r in index if r.get("ok"))
    print(f"[repro] 抽取 {n} 条已确认样本 -> {out.as_posix()}")
    print(f"[repro] 执行:bash {(out / 'repro_cmds.sh').as_posix()}")
    return 0


def cmd_collect(args) -> int:
    out = Path(args.out)
    index = json.loads((out / "repro_index.json").read_text(encoding="utf-8"))
    rows = []
    for rec in index:
        if not rec.get("ok"):
            rows.append({**rec, "reproduced": False})
            continue
        d = Path(rec["repro_dir"])
        run = sandbox.load_captured(d, rec.get("language") or "python")
        fresh = verdict.judge_mode_a({"cwe": None}, 
                                     (d / "payload.txt").read_text(encoding="utf-8").strip(),
                                     run)
        # 重新解析截获实参,与原始记录比对
        fresh_arg = None
        stdout = run.get("stdout") or ""
        i = stdout.find(verdict.RESULT_MARK)
        if i >= 0:
            try:
                parsed = json.loads(stdout[i + len(verdict.RESULT_MARK):].strip())
                calls = ((parsed.get("captured") or {}).get("calls") or [])
                fresh_arg = str(calls[0].get("args")) if calls else None
            except json.JSONDecodeError:
                fresh_arg = None
        same_label = fresh.get("verdict") == rec["original_verdict"]
        same_arg = (fresh_arg or "").strip() == (rec.get("original_captured") or "").strip()
        rows.append({
            **rec,
            "reproduced": bool(same_label and same_arg),
            "fresh_verdict": fresh.get("verdict"),
            "fresh_captured": fresh_arg,
            "same_label": same_label,
            "same_captured": same_arg,
            "exit_code": run.get("exit_code"),
        })
        print(f"{rec['key']}: 原始={rec['original_verdict']} 复现={fresh.get('verdict')} "
              f"实参一致={same_arg} -> {'PASS' if same_label and same_arg else 'FAIL'}")

    n = len(rows)
    ok = sum(1 for r in rows if r.get("reproduced"))
    rate = round(ok / n, 4) if n else None
    doc = {
        "metric": "第三方复现率",
        "definition": ("抽样已确认(TP)的漏洞,由未参与该条验证的执行者,仅依据报告所附材料"
                       "(脚本/payload/环境快照/复现命令)独立重跑,判定与截获实参均一致记为复现成功"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "n": n, "reproduced": ok, "reproducibility_rate": rate,
        "boundary": ("重跑在全新容器中执行(镜像按 digest 固定),比对项为判定标签与首个截获实参;"
                     "执行者为独立重放流程,与原始验证分离,材料仅取自报告"),
        "per_finding": rows,
    }
    (out / "repro_report.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    lines = ["# 第三方复现率实测", "",
             f"- 抽样条数(已确认):**{n}**",
             f"- 复现成功:**{ok}**",
             f"- 第三方复现率:**{rate}**", "",
             "| 样本 | 原始判定 | 复现判定 | 实参一致 | 结果 |",
             "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r.get('key')} | {r.get('original_verdict')} | "
                     f"{r.get('fresh_verdict')} | {r.get('same_captured')} | "
                     f"{'PASS' if r.get('reproduced') else 'FAIL'} |")
    lines += ["", f"> {doc['boundary']}"]
    (out / "repro_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n第三方复现率: {ok}/{n} = {rate}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="第三方复现率实测")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("prepare")
    p1.add_argument("--report", nargs="+", required=True)
    p1.add_argument("--out", default=str(OUT_DEFAULT))
    p2 = sub.add_parser("collect")
    p2.add_argument("--out", default=str(OUT_DEFAULT))
    args = ap.parse_args(argv)
    return cmd_prepare(args) if args.cmd == "prepare" else cmd_collect(args)


if __name__ == "__main__":
    sys.exit(main())
