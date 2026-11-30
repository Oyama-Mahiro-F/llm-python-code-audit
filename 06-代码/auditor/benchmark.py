# -*- coding: utf-8 -*-
"""数据集批量跑批(老师反馈第 4 条 / D2–D3)。

两种用法:

1. **有 Docker 的标准环境**:按 cases.json 逐个案例调用
   ``auditor.orchestrator run``,再汇总指标::

       python -m auditor.benchmark run --cases metrics/cases.example.json \\
           --out metrics/demo_run --mock-backend template

2. **只汇总已跑完的报告**(无 Docker 也可)::

       python -m auditor.benchmark collect --cases metrics/cases.example.json \\
           --out metrics/demo_run

cases.json 里每个案例::

    {"case_id": "case1_php_sqli",
     "project": "demos/case1_php_sqli",
     "alerts": ["records/demos/case1_php_sqli/llm_candidates.json"],
     "run_id": "case1_php_sqli",
     "ground_truth": {"labels": {"L-001": {"label": "vulnerable",
                                           "cwe": "CWE-89",
                                           "path": "user_login.php"}}}}

路径相对 cases.json 所在目录;``ground_truth`` 也可给一个 JSON 文件路径。
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import metrics

CODE_ROOT = Path(__file__).resolve().parents[1]


def _resolve(base: Path, value: str | Path) -> Path:
    p = Path(value)
    return p if p.is_absolute() else (base / p).resolve()


def load_cases(path: str | Path) -> tuple[dict, list[dict]]:
    p = Path(path).resolve()
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases.json 必须包含非空 cases 列表")
    out = []
    for c in cases:
        if not isinstance(c, dict) or not c.get("case_id"):
            raise ValueError("每个 case 必须包含 case_id")
        case = dict(c)
        case["_base"] = str(p.parent)
        case["project"] = str(_resolve(p.parent, c["project"]))
        alerts = c.get("alerts") or []
        if isinstance(alerts, str):
            alerts = [alerts]
        case["alerts"] = [str(_resolve(p.parent, a)) for a in alerts]
        case["run_id"] = str(c.get("run_id") or c["case_id"])
        case["report"] = (str(_resolve(p.parent, c["report"]))
                          if c.get("report") else None)
        out.append(case)
    return data, out


def _case_report_path(case: dict, out_root: Path,
                      prefer_out: bool = False) -> Path:
    if case.get("report") and not prefer_out:
        return Path(case["report"])
    return out_root / case["case_id"] / "audit_report.json"


def _run_one(case: dict, out_root: Path, args) -> int:
    case_out = out_root / case["case_id"]
    if args.skip_existing and _case_report_path(
            case, out_root, prefer_out=True).exists():
        print(f"[benchmark] skip {case['case_id']} (report exists)")
        return 0
    cmd = [sys.executable, "-m", "auditor.orchestrator", "run",
           "--alerts", *case["alerts"], "--project", case["project"],
           "--run-id", case["run_id"], "--out", str(case_out),
           "--mock-backend", args.mock_backend,
           "--verdict-mode", args.verdict_mode]
    if args.judge_backend and args.verdict_mode == "B":
        cmd += ["--judge-backend", args.judge_backend]
    print(f"[benchmark] {case['case_id']}: {' '.join(cmd)}")
    if args.dry_run:
        return 0
    try:
        proc = subprocess.run(cmd, cwd=str(CODE_ROOT), text=True,
                              encoding="utf-8", errors="replace",
                              capture_output=True, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print(f"[benchmark] {case['case_id']}: timeout")
        return 1
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr)
    return proc.returncode


def _merge_ground_truth(cases: list[dict]) -> tuple[dict, list[str]]:
    combined = {"dataset": "", "labels": {}, "files": {}}
    warnings: list[str] = []
    for case in cases:
        cid = case["case_id"]
        gt = case.get("ground_truth")
        if not gt:
            warnings.append(f"{cid}: 未提供 ground_truth")
            continue
        if isinstance(gt, str):
            gt_path = _resolve(Path(case["_base"]), gt)
            parsed = metrics.load_ground_truth(gt_path)
            for key, value in parsed.by_alert.items():
                combined["labels"][f"{cid}:{key}"] = value
            for name, label in parsed.by_file.items():
                combined["files"][name] = label
        elif isinstance(gt, dict):
            labels = gt.get("labels") or gt.get("alerts") or {}
            if isinstance(labels, list):
                labels = {x.get("alert_id"): x for x in labels
                          if isinstance(x, dict) and x.get("alert_id")}
            for key, value in labels.items():
                combined["labels"][f"{cid}:{key}"] = value
            files = gt.get("files") or {}
            if isinstance(files, dict):
                combined["files"].update(files)
        else:
            warnings.append(f"{cid}: ground_truth 结构不支持")
    return combined, warnings


def collect(cases: list[dict], out_root: Path, dataset: str,
            *, write_metrics: bool = True, prefer_out: bool = False) -> int:
    findings = []
    for case in cases:
        report = _case_report_path(case, out_root, prefer_out=prefer_out)
        if not report.exists():
            print(f"[benchmark] missing report: {report}", file=sys.stderr)
            continue
        _, raws = metrics.load_report(report)
        for raw in raws:
            raw = dict(raw)
            raw["case_id"] = case["case_id"]
            findings.append(raw)
    if not findings:
        print("[benchmark] no findings collected", file=sys.stderr)
        return 1

    counts = {"TP": 0, "FP": 0, "Unconfirmed": 0}
    for raw in findings:
        v = (raw.get("verdict") or {}).get("verdict", "Unconfirmed")
        counts[v] = counts.get(v, 0) + 1
    combined_report = {
        "summary": {
            "run_id": dataset,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total": len(findings),
            "counts": counts,
            "note": "由 auditor.benchmark 汇总;逐条 verdict 见 findings",
        },
        "findings": findings,
    }
    (out_root / "audit_report.json").write_text(
        json.dumps(combined_report, ensure_ascii=False, indent=2),
        encoding="utf-8")

    gt, warnings = _merge_ground_truth(cases)
    gt["dataset"] = dataset
    (out_root / "ground_truth.json").write_text(
        json.dumps(gt, ensure_ascii=False, indent=2), encoding="utf-8")
    for w in warnings:
        print(f"[benchmark] warning: {w}", file=sys.stderr)

    if not write_metrics:
        return 0
    normalized = [metrics.normalize_finding(r, case_id=r.get("case_id"))
                  for r in findings]
    gt_obj = metrics.load_ground_truth(out_root / "ground_truth.json")
    result = metrics.evaluate(normalized, gt_obj, dataset_name=dataset)
    paths = metrics.write_outputs(result, out_root)
    print(f"[benchmark] total={result['total']} "
          f"tp={result['confusion']['tp']} fp={result['confusion']['fp']} "
          f"precision={result['precision']} recall={result['recall']}")
    print(f"[benchmark] {paths['markdown'].resolve().as_posix()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="数据集批量跑批 / 指标汇总")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--cases", required=True, help="cases.json")
        p.add_argument("--out", required=True, help="输出根目录")

    p_run = sub.add_parser("run", help="逐个案例调用 orchestrator run 后汇总")
    common(p_run)
    p_run.add_argument("--mock-backend", default="template",
                       choices=["template", "deepseek", "replay", "dry"])
    p_run.add_argument("--verdict-mode", default="A", choices=["A", "B"])
    p_run.add_argument("--judge-backend", default=None,
                       choices=["deepseek", "replay", "dry"])
    p_run.add_argument("--timeout", type=int, default=600)
    p_run.add_argument("--skip-existing", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")

    p_col = sub.add_parser("collect", help="只汇总已有 audit_report.json")
    common(p_col)

    args = ap.parse_args(argv)
    dataset, cases = load_cases(args.cases)
    name = dataset.get("dataset") or Path(args.cases).stem
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    if args.cmd == "run":
        codes = [_run_one(c, out, args) for c in cases]
        if args.dry_run:
            return 0
        rc = collect(cases, out, name, prefer_out=True)
        return rc or (1 if any(c != 0 for c in codes) else 0)
    return collect(cases, out, name)


if __name__ == "__main__":
    sys.exit(main())
