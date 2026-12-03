# -*- coding: utf-8 -*-
"""Vul4Py 子集批量跑批(多阶段,容器步骤由 shell 代执行)。

审计单元:修复 commit 触及的 .py 文件(见 dataset_vul4py)。
真值:CWE(OSV 标签)+ 文件级位置。

**为什么分阶段**:本开发会话禁止 Python 子进程访问 Docker(实测 E_ACCESSDENIED),
因此容器步骤一律固化为 shell 脚本,由 shell 执行;Python 只做不做容器的那部分逻辑。

    python -m auditor.batch_vul4py scan          # ① 生成 semgrep_all.sh
    bash  records/batch_vul4py/semgrep_all.sh    # ② shell 执行 SAST 容器
    python -m auditor.batch_vul4py prepare        # ③ 归一化 + LLM(可选)+ 编排 prepare
    bash  records/batch_vul4py/sandbox_all.sh    # ④ shell 执行验证容器
    python -m auditor.batch_vul4py collect        # ⑤ 回收判定 + 汇总
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "dataset_work" / "vul4py"
OUT_DEFAULT = ROOT / "records" / "batch_vul4py"
OUT = OUT_DEFAULT   # 可在 main() 中按 --out-dir 覆盖(两次消融运行分开存放)
RAW = ROOT / "dataset_raw" / "vul4py"
SEMGREP_IMAGE = "semgrep/semgrep:latest"
PY = sys.executable


def _run(args: list[str], timeout: int = 1200) -> tuple[int, str]:
    p = subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def entries() -> list[dict]:
    p = RAW / "fetch_results.json"
    if not p.exists():
        return []
    return [r for r in json.loads(p.read_text(encoding="utf-8")) if r.get("ok")]


def _empty_alerts(path: Path, note: str) -> None:
    path.write_text(json.dumps({"tool": "semgrep", "ok": False, "note": note,
                                "alerts": []}, ensure_ascii=False, indent=1),
                    encoding="utf-8")


def cmd_scan(args) -> int:
    """① 生成 SAST 容器命令(每条一个 docker run,输出 raw JSON)。"""
    OUT.mkdir(parents=True, exist_ok=True)
    lines = ["#!/usr/bin/env bash", "set -u", "export MSYS_NO_PATHCONV=1",
             'echo "semgrep batch start"']
    for e in entries():
        vid = e["vuln_id"]
        files_dir = (ROOT / e["audit_dir"]).resolve().as_posix()
        raw = (OUT / f"{vid}.semgrep.json").as_posix()
        lines.append(f'echo "--- {vid} ---"')
        lines.append(
            f'docker run --rm -v "{files_dir}:/src" -e SEMGREP_SEND_METRICS=off '
            f'{SEMGREP_IMAGE} semgrep scan --json --config p/default /src '
            f'> "{raw}" 2> "{OUT.as_posix()}/{vid}.semgrep.err"')
    lines.append('echo "semgrep batch done"')
    sh = OUT / "semgrep_all.sh"
    sh.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[scan] 生成 {sh.as_posix()}({len(entries())} 条)")
    return 0


def cmd_prepare(args) -> int:
    """③ 归一化 → (可选)LLM 通道 → 编排 prepare,并汇总沙箱命令。"""
    rows, cmds = [], ["#!/usr/bin/env bash", "set -u", "export MSYS_NO_PATHCONV=1"]
    for i, e in enumerate(entries(), 1):
        vid = e["vuln_id"]
        files_dir = ROOT / e["audit_dir"]
        rec = {"vuln_id": vid, "cwes": e.get("cwes"), "repo": e["repo"],
               "audit_files": e["audit_files"]}
        raw = OUT / f"{vid}.semgrep.json"
        alert_path = OUT / f"{vid}.alerts.json"
        if not raw.exists() or raw.stat().st_size == 0:
            _empty_alerts(alert_path, "semgrep_raw_empty(容器未执行或失败)")
            rec["sast_alerts"] = 0
        else:
            code, out = _run([PY, "-m", "auditor.sast_scan", "normalize",
                              "--raw", str(raw), "--out", str(alert_path),
                              "--config", "p/default"])
            rec["sast_alerts"] = (
                len(json.loads(alert_path.read_text(encoding="utf-8"))["alerts"])
                if code == 0 and alert_path.exists() else 0)
            if code != 0:
                _empty_alerts(alert_path, f"normalize_failed:{out[:120]}")

        sources = [str(alert_path)]
        if args.with_llm:
            llm_out = OUT / f"{vid}.llm.json"
            code, out = _run([PY, "-m", "auditor.llm_discover",
                              "--project", str(files_dir), "--out", str(llm_out),
                              "--backend", "deepseek", "--max-functions", "4",
                              "--record-dir", str(OUT / "llm_replay")],
                             timeout=1200)
            n_llm = 0
            if code == 0 and llm_out.exists():
                n_llm = len(json.loads(llm_out.read_text(encoding="utf-8"))["alerts"])
            rec["llm_alerts"] = n_llm
            if n_llm:
                sources.append(str(llm_out))

        run_id = f"v_{vid}"
        code, out = _run([PY, "-m", "auditor.orchestrator", "prepare",
                          "--alerts", *sources, "--project", str(files_dir),
                          "--run-id", run_id, "--out", str(OUT),
                          "--mock-backend", args.mock_backend])
        rec["prepare_ok"] = code == 0
        sh = OUT / f"run_{run_id}" / "sandbox_cmds.sh"
        if code == 0 and sh.exists():
            cmds.append(f'echo "=== {vid} ==="')
            cmds.append(sh.read_text(encoding="utf-8").strip())
        rows.append(rec)
        print(f"[{i}/{len(entries())}] {vid}: sast={rec['sast_alerts']} "
              f"llm={rec.get('llm_alerts', '-')} prepare={rec['prepare_ok']}")

    (OUT / "sandbox_all.sh").write_text("\n".join(cmds) + "\n", encoding="utf-8")
    (OUT / "batch_index.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[prepare] 下一步:bash {(OUT / 'sandbox_all.sh').as_posix()}")
    return 0


def cmd_coverage(args) -> int:
    """全量候选覆盖率统计:每个漏洞是否有候选、按 CWE 汇总。"""
    rows = json.loads((RAW / "fetch_results.json").read_text(encoding="utf-8"))
    ok = [r for r in rows if r.get("ok")]
    detail, by_cwe = [], {}
    n_with = 0
    total_alerts = 0
    for r in ok:
        vid = r["vuln_id"]
        ap = OUT / f"{vid}.alerts.json"
        alerts = []
        if ap.exists():
            alerts = json.loads(ap.read_text(encoding="utf-8")).get("alerts", [])
        n = len(alerts)
        total_alerts += n
        if n:
            n_with += 1
        for c in (r.get("cwes") or ["(未标注)"]):
            d = by_cwe.setdefault(c, {"vulns": 0, "with_alert": 0, "alerts": 0})
            d["vulns"] += 1
            d["alerts"] += n
            if n:
                d["with_alert"] += 1
        detail.append({"vuln_id": vid, "cwes": r.get("cwes"),
                       "audit_files": r.get("audit_files"),
                       "n_alerts": n,
                       "cwe_of_alerts": sorted({a.get("cwe") for a in alerts if a.get("cwe")})})
    cov = round(n_with / len(ok), 4) if ok else None
    doc = {
        "dataset": "Vul4Py v2 全量",
        "n_attempted": len(rows),
        "n_usable": len(ok),
        "n_with_candidate": n_with,
        "candidate_coverage": cov,
        "total_alerts": total_alerts,
        "by_cwe": by_cwe,
        "definition": ("候选覆盖率 = 至少产出一条候选的漏洞数 / 可用漏洞数。"
                       "分母是漏洞数,不是告警数,与分诊精确率无关。"),
        "per_vuln": detail,
    }
    (OUT / "coverage_report.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    lines = ["# Vul4Py 全量 · 候选覆盖率", "",
             f"- 出发样本:**{len(rows)}** 条,可用(取得源码):**{len(ok)}** 条",
             f"- 有候选的漏洞:**{n_with}** 条",
             f"- 候选覆盖率:**{cov}**",
             f"- 候选告警总数:{total_alerts}", "",
             "| CWE | 漏洞数 | 有候选 | 告警数 |", "|---|---|---|---|"]
    for c, d in sorted(by_cwe.items(), key=lambda kv: -kv[1]["vulns"]):
        lines.append(f"| {c} | {d['vulns']} | {d['with_alert']} | {d['alerts']} |")
    lines += ["", f"> {doc['definition']}"]
    (OUT / "coverage_report.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")
    print(f"[coverage] {n_with}/{len(ok)} = {cov}; 告警总数 {total_alerts}")
    return 0


def cmd_collect(args) -> int:
    index = json.loads((OUT / "batch_index.json").read_text(encoding="utf-8"))
    summary = []
    for rec in index:
        vid = rec["vuln_id"]
        run_id = f"v_{vid}"
        sources = [str(OUT / f"{vid}.alerts.json")]
        if (OUT / f"{vid}.llm.json").exists():
            sources.append(str(OUT / f"{vid}.llm.json"))
        files_dir = ROOT / WORK / vid / "files"
        _run([PY, "-m", "auditor.orchestrator", "collect",
              "--alerts", *sources, "--project", str(files_dir),
              "--run-id", run_id, "--out", str(OUT)])
        report_p = OUT / f"run_{run_id}" / "audit_report.json"
        counts = {"TP": 0, "FP": 0, "Unconfirmed": 0}
        findings = []
        if report_p.exists():
            rep = json.loads(report_p.read_text(encoding="utf-8"))
            counts = rep.get("summary", {}).get("counts", counts)
            findings = rep.get("findings", [])
        tp_truth = False
        for f in findings:
            if (f.get("verdict") or {}).get("verdict") != "TP":
                continue
            loc = (f.get("narrative") or {}).get("location") or {}
            name = Path(str(loc.get("file") or "")).name
            if name and name in rec.get("audit_files", []):
                tp_truth = True
        summary.append({"vuln_id": vid, "cwes": rec.get("cwes"), "repo": rec["repo"],
                        "sast_alerts": rec.get("sast_alerts"),
                        "llm_alerts": rec.get("llm_alerts"),
                        "counts": counts, "tp_on_truth_file": tp_truth})
        print(f"{vid}: {counts} truth_TP={tp_truth}")

    agg = {
        "n_vulns": len(summary),
        "total_candidates": sum((r["sast_alerts"] or 0) + (r["llm_alerts"] or 0)
                                for r in summary),
        "TP": sum(r["counts"].get("TP", 0) for r in summary),
        "FP": sum(r["counts"].get("FP", 0) for r in summary),
        "Unconfirmed": sum(r["counts"].get("Unconfirmed", 0) for r in summary),
        "vulns_with_tp_on_truth": sum(1 for r in summary if r["tp_on_truth_file"]),
    }
    doc = {"aggregate": agg, "per_vuln": summary,
           "note": ("审计单元=修复 commit 触及的 .py 文件;真值=CWE 标签 + 文件位置。"
                    "未确认不计入误报(已知局限:跨文件依赖/类方法/环境)。")}
    (OUT / "batch_summary.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n=== 汇总 ===")
    print(json.dumps(agg, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Vul4Py 子集批量跑批(多阶段)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p0 = sub.add_parser("scan")
    p0.add_argument("--out-dir", default=None)
    p = sub.add_parser("prepare")
    p.add_argument("--with-llm", action="store_true")
    p.add_argument("--mock-backend", default="template")
    p.add_argument("--out-dir", default=None)
    pc = sub.add_parser("collect")
    pc.add_argument("--out-dir", default=None)
    pv = sub.add_parser("coverage")
    pv.add_argument("--out-dir", default=None)
    args = ap.parse_args(argv)
    global OUT
    if getattr(args, "out_dir", None):
        OUT = (ROOT / args.out_dir).resolve() if not Path(args.out_dir).is_absolute() else Path(args.out_dir)
    return {"scan": cmd_scan, "prepare": cmd_prepare,
            "collect": cmd_collect, "coverage": cmd_coverage}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
