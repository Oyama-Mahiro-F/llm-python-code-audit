# -*- coding: utf-8 -*-
"""数据集评测指标(任务书 3.5 / 老师反馈第 4 条)。

输入:
  - 一到多份 ``audit_report.json``(或 ``_prepare_states.json``);
  - 告警级/文件级 ground-truth JSON;
  - 可选的第三方复现记录。

输出:
  ``metrics.json`` / ``metrics.md`` / ``findings.csv`` / ``charts/*.svg``。

设计口径:
  * **采纳集** = verdict 为 ``TP`` 或 ``accepted(unverified)``(后者用于 none 基线);
  * **TP/FP/FN/TN** 按告警级真值计算,未知真值的告警不进入比率分母并单列;
  * **未确认** 不进入误报统计,单独报告占比;
  * 精确率/召回率等派生指标全部由原始 record 计算,不手工填写。

用法::

    python -m auditor.metrics --report records/audit_report.json \\
        --ground-truth metrics/ground_truth.json --out metrics/demo

    python -m auditor.metrics --report records/run_a records/run_b \\
        --ground-truth metrics/ground_truth.json --out metrics/all

ground-truth 支持两种写法::

    {"alerts": {"A-001": {"label": "vulnerable", "cwe": "CWE-89"}},
     "files": {"safe.py": "clean"}}

    {"vulnerable_files": ["vuln.py"], "clean_files": ["safe.py"]}

第二种与 ``records/e2/ground_truth.json`` 兼容。
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from xml.sax.saxutils import escape

ACCEPTED_VERDICTS = {"TP", "accepted(unverified)", "accepted"}
DYNAMIC_VERDICTS = {"TP", "FP", "Unconfirmed"}
VULNERABLE_LABELS = {"vulnerable", "vuln", "1", "true", "positive", "tp", "漏洞"}
CLEAN_LABELS = {"clean", "safe", "0", "false", "negative", "fp", "安全"}


# --------------------------------------------------------------------------- 基础类型
@dataclass
class Finding:
    alert_id: str
    verdict: str
    case_id: str | None = None
    path: str = ""
    cwe: str | None = None
    language: str | None = None
    mode: str | None = None
    llm_calls: int = 0
    sandbox_runs: int = 0
    wall_time_s: float | None = None
    raw: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.case_id}:{self.alert_id}" if self.case_id else self.alert_id

    @property
    def accepted(self) -> bool:
        return self.verdict in ACCEPTED_VERDICTS

    @property
    def dynamic(self) -> bool:
        return self.verdict in DYNAMIC_VERDICTS


@dataclass
class GroundTruth:
    dataset: str = ""
    by_alert: dict[str, dict] = field(default_factory=dict)
    by_file: dict[str, str] = field(default_factory=dict)
    source: str | None = None


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _basename(path: str | None) -> str:
    if not path:
        return ""
    return Path(str(path).replace("\\", "/")).name


def _normalize_label(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("label", value.get("truth", value.get("gt", "")))
    text = str(value or "").strip().lower()
    if text in VULNERABLE_LABELS:
        return "vulnerable"
    if text in CLEAN_LABELS:
        return "clean"
    return "unknown"


def _normalize_verdict(value: Any) -> str:
    text = str(value or "Unconfirmed").strip()
    low = text.lower()
    if low in {"tp", "true_positive", "true-positive"}:
        return "TP"
    if low in {"fp", "false_positive", "false-positive"}:
        return "FP"
    if low in {"unconfirmed", "uncertain", "unknown"}:
        return "Unconfirmed"
    if low.startswith("accepted"):
        return "accepted(unverified)"
    return text


def _path_of(raw: dict) -> str:
    src = raw.get("source_alert") or {}
    ext = raw.get("extract") or {}
    return str(src.get("path") or ext.get("file") or raw.get("path") or "")


def _lang_of(raw: dict) -> str | None:
    ext = raw.get("extract") or {}
    return ext.get("language") or raw.get("language")


def normalize_finding(raw: dict, case_id: str | None = None) -> Finding:
    verdict_obj = raw.get("verdict") or {}
    overhead = raw.get("overhead") or {}
    return Finding(
        alert_id=str(raw.get("alert_id") or raw.get("id") or "unknown"),
        verdict=_normalize_verdict(verdict_obj.get("verdict")),
        case_id=case_id,
        path=_path_of(raw),
        cwe=raw.get("cwe") or (raw.get("source_alert") or {}).get("cwe"),
        language=_lang_of(raw),
        mode=verdict_obj.get("mode") or raw.get("mode"),
        llm_calls=int(overhead.get("llm_calls") or 0),
        sandbox_runs=int(overhead.get("sandbox_runs") or 0),
        wall_time_s=(float(overhead["wall_time_s"])
                     if overhead.get("wall_time_s") is not None else None),
        raw=raw,
    )


# --------------------------------------------------------------------------- 读入
def load_report(path: str | Path) -> tuple[str, list[dict]]:
    """返回 (case_id, findings 原始列表);兼容 audit_report 与 _prepare_states。"""
    p = Path(path)
    data = _read_json(p)
    if isinstance(data, list):
        return p.parent.name.replace("run_", ""), data
    if not isinstance(data, dict):
        raise ValueError(f"unsupported report structure: {p}")
    summary = data.get("summary") or {}
    case_id = summary.get("run_id") or p.parent.name.replace("run_", "")
    findings = data.get("findings") or data.get("states") or []
    if not isinstance(findings, list):
        raise ValueError(f"findings is not a list: {p}")
    return str(case_id), findings


def collect_reports(paths: Iterable[str | Path]) -> list[tuple[str, list[dict]]]:
    out: list[tuple[str, list[dict]]] = []
    for item in paths:
        p = Path(item)
        if p.is_dir():
            files = sorted(p.rglob("audit_report.json"))
            if not files:
                files = sorted(p.rglob("_prepare_states.json"))
            out.extend(load_report(f) for f in files)
        else:
            out.append(load_report(p))
    return out


def load_ground_truth(path: str | Path) -> GroundTruth:
    p = Path(path)
    data = _read_json(p)
    gt = GroundTruth(dataset=str(data.get("dataset") or p.stem),
                     source=p.as_posix())

    def add_alert(key: str, value: Any) -> None:
        label = _normalize_label(value)
        extra = value if isinstance(value, dict) else {}
        gt.by_alert[str(key)] = {
            "label": label,
            "cwe": extra.get("cwe"),
            "path": extra.get("path"),
        }

    alerts = data.get("alerts")
    if isinstance(alerts, dict):
        for k, v in alerts.items():
            add_alert(k, v)
    elif isinstance(alerts, list):
        for item in alerts:
            if isinstance(item, dict):
                key = item.get("alert_id") or item.get("id")
                if key:
                    add_alert(str(key), item)

    labels = data.get("labels")
    if isinstance(labels, dict):
        for k, v in labels.items():
            add_alert(k, v)

    files = data.get("files")
    if isinstance(files, dict):
        for k, v in files.items():
            gt.by_file[_basename(str(k))] = _normalize_label(v)

    for f in data.get("vulnerable_files", []) or []:
        gt.by_file[_basename(str(f))] = "vulnerable"
    for f in data.get("clean_files", []) or []:
        gt.by_file[_basename(str(f))] = "clean"
    return gt


def resolve_truth(f: Finding, gt: GroundTruth) -> tuple[str, str]:
    """返回 (label, source_key);找不到时 label=unknown。"""
    for key in (f.key, f.alert_id):
        if key in gt.by_alert:
            return gt.by_alert[key]["label"], key
    name = _basename(f.path)
    if name and name in gt.by_file:
        return gt.by_file[name], name
    return "unknown", ""


# --------------------------------------------------------------------------- 指标
def _ratio(num: float, den: float) -> float | None:
    return round(num / den, 6) if den else None


def _group_metrics(rows: list[dict]) -> dict:
    known = [r for r in rows if r["truth"] != "unknown"]
    tp = sum(1 for r in known if r["truth"] == "vulnerable" and r["accepted"])
    fp = sum(1 for r in known if r["truth"] == "clean" and r["accepted"])
    fn = sum(1 for r in known if r["truth"] == "vulnerable" and not r["accepted"])
    tn = sum(1 for r in known if r["truth"] == "clean" and not r["accepted"])
    return {
        "n": len(known),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _f1(_ratio(tp, tp + fp), _ratio(tp, tp + fn)),
    }


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return round(2 * precision * recall / (precision + recall), 6)


def _group_by(rows: list[dict], key: str) -> dict[str, dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        groups[str(r.get(key) or "unknown")].append(r)
    return {k: _group_metrics(v) for k, v in sorted(groups.items())}


def evaluate(findings: list[Finding], gt: GroundTruth,
             reproduction: dict | None = None,
             dataset_name: str | None = None) -> dict:
    rows: list[dict] = []
    for f in findings:
        truth, source_key = resolve_truth(f, gt)
        rows.append({
            "case_id": f.case_id,
            "alert_id": f.alert_id,
            "path": f.path,
            "cwe": f.cwe,
            "language": f.language,
            "verdict": f.verdict,
            "mode": f.mode,
            "truth": truth,
            "truth_source": source_key,
            "accepted": f.accepted,
            "llm_calls": f.llm_calls,
            "sandbox_runs": f.sandbox_runs,
            "wall_time_s": f.wall_time_s,
        })

    known = [r for r in rows if r["truth"] != "unknown"]
    tp = sum(1 for r in known if r["truth"] == "vulnerable" and r["accepted"])
    fp = sum(1 for r in known if r["truth"] == "clean" and r["accepted"])
    fn = sum(1 for r in known if r["truth"] == "vulnerable" and not r["accepted"])
    tn = sum(1 for r in known if r["truth"] == "clean" and not r["accepted"])
    unconfirmed = sum(1 for r in rows if r["verdict"] == "Unconfirmed")
    rejected = [r for r in rows if r["verdict"] == "FP"]
    suppression_ok = sum(1 for r in rejected if r["truth"] == "clean")
    suppression_bad = sum(1 for r in rejected if r["truth"] == "vulnerable")
    dynamic = [r for r in rows if r["verdict"] in DYNAMIC_VERDICTS]
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    reproduction_rate = None
    if reproduction:
        attempted = int(reproduction.get("attempted") or 0)
        succeeded = int(reproduction.get("succeeded") or 0)
        reproduction_rate = _ratio(succeeded, attempted)

    result = {
        "dataset": dataset_name or gt.dataset,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ground_truth": gt.source,
        "total": len(rows),
        "known_truth": len(known),
        "unknown_truth": len(rows) - len(known),
        "coverage": _ratio(len(known), len(rows)),
        "verdict_distribution": dict(Counter(r["verdict"] for r in rows)),
        "truth_distribution": dict(Counter(r["truth"] for r in rows)),
        "accepted": sum(1 for r in rows if r["accepted"]),
        "unconfirmed": unconfirmed,
        "rejected_fp": len(rejected),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": precision,
        "recall": recall,
        "f1": _f1(precision, recall),
        "false_positive_rate": _ratio(fp, fp + tn),
        "dynamic_confirmation_rate": _ratio(tp, len(dynamic)),
        "unconfirmed_rate": _ratio(unconfirmed, len(rows)),
        "suppression_correctness": _ratio(suppression_ok,
                                          suppression_ok + suppression_bad),
        "third_party_reproduction_rate": reproduction_rate,
        "reproduction": reproduction,
        "cost": {
            "llm_calls": sum(r["llm_calls"] for r in rows),
            "sandbox_runs": sum(r["sandbox_runs"] for r in rows),
            "wall_time_s": round(sum(r["wall_time_s"] or 0 for r in rows), 2),
            "avg_llm_calls": _ratio(sum(r["llm_calls"] for r in rows), len(rows)),
            "avg_sandbox_runs": _ratio(sum(r["sandbox_runs"] for r in rows), len(rows)),
        },
        "by_cwe": _group_by(known, "cwe"),
        "by_language": _group_by(known, "language"),
        "by_case": _group_by(known, "case_id"),
        "rows": rows,
        "warnings": [],
    }
    if not gt.by_alert and not gt.by_file:
        result["warnings"].append("ground-truth 为空,比率指标不可用")
    if result["unknown_truth"]:
        result["warnings"].append(
            f"{result['unknown_truth']} 条告警未匹配真值,已从比率分母排除")
    if len([r for r in rows if r["alert_id"]]) != len(set(f.key for f in findings)):
        result["warnings"].append("存在重复告警键,请检查多份 report 的 case_id")
    return result


# --------------------------------------------------------------------------- 输出
def _fmt(v: Any) -> str:
    if v is None:
        return "—"
    if isinstance(v, float):
        return f"{v:.4f}".rstrip("0").rstrip(".")
    return str(v)


def _bar_svg(path: Path, title: str, items: list[tuple[str, float]],
             width: int = 640, height: int = 300) -> None:
    """零依赖 SVG 柱状图(用于没有 matplotlib 的评测环境)。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    max_v = max((v for _, v in items), default=1) or 1
    left, top, bottom = 70, 50, 50
    plot_w, plot_h = width - left - 30, height - top - bottom
    bar_w = plot_w / max(len(items), 1) * 0.55
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="{left}" y="28" font-family="sans-serif" font-size="16" '
        f'font-weight="bold">{escape(title)}</text>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{width - 20}" '
        f'y2="{top + plot_h}" stroke="#888"/>',
    ]
    for i, (label, value) in enumerate(items):
        cx = left + (i + 0.5) * plot_w / max(len(items), 1)
        h = plot_h * value / max_v
        x = cx - bar_w / 2
        y = top + plot_h - h
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{h:.1f}" '
            f'fill="#3572b0"/>')
        parts.append(
            f'<text x="{cx:.1f}" y="{y - 6:.1f}" text-anchor="middle" '
            f'font-family="sans-serif" font-size="12">{escape(_fmt(value))}</text>')
        parts.append(
            f'<text x="{cx:.1f}" y="{top + plot_h + 22}" text-anchor="middle" '
            f'font-family="sans-serif" font-size="12">{escape(label)}</text>')
    parts.append("</svg>")
    path.write_text("\n".join(parts), encoding="utf-8")


def write_outputs(result: dict, out_dir: str | Path, *, charts: bool = True) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    metrics = {k: v for k, v in result.items() if k != "rows"}
    (out / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")

    with (out / "findings.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "case_id", "alert_id", "path", "cwe", "language", "verdict",
            "mode", "truth", "truth_source", "accepted", "llm_calls",
            "sandbox_runs", "wall_time_s"])
        writer.writeheader()
        writer.writerows(result["rows"])

    lines = [
        "# 数据集评测报告", "",
        f"- 数据集:{result['dataset']}",
        f"- 生成时间:{result['generated_at']}",
        f"- 真值文件:{result['ground_truth'] or '(未提供)'}",
        f"- 告警数:{result['total']}(已知真值 {result['known_truth']},"
        f"未知 {result['unknown_truth']},覆盖率 {_fmt(result['coverage'])})",
        "",
        "## 总览", "",
        "| 指标 | 值 |", "|---|---|",
        f"| 精确率 | {_fmt(result['precision'])} |",
        f"| 召回率 | {_fmt(result['recall'])} |",
        f"| F1 | {_fmt(result['f1'])} |",
        f"| 误报率 | {_fmt(result['false_positive_rate'])} |",
        f"| 动态验证确认率 | {_fmt(result['dynamic_confirmation_rate'])} |",
        f"| 未确认占比 | {_fmt(result['unconfirmed_rate'])} |",
        f"| 抑制正确率 | {_fmt(result['suppression_correctness'])} |",
        f"| 第三方复现率 | {_fmt(result['third_party_reproduction_rate'])} |",
        "",
        "## 混淆矩阵", "",
        "| TP | FP | FN | TN |", "|---|---|---|---|",
        f"| {result['confusion']['tp']} | {result['confusion']['fp']} "
        f"| {result['confusion']['fn']} | {result['confusion']['tn']} |",
        "",
        "## 按 CWE", "",
        "| CWE | n | TP | FP | FN | TN | 精确率 | 召回率 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for cwe, g in result["by_cwe"].items():
        lines.append(
            f"| {cwe} | {g['n']} | {g['tp']} | {g['fp']} | {g['fn']} "
            f"| {g['tn']} | {_fmt(g['precision'])} | {_fmt(g['recall'])} |")
    lines += ["", "## 按案例", "",
              "| 案例 | n | TP | FP | FN | TN | 精确率 | 召回率 |",
              "|---|---|---|---|---|---|---|---|"]
    for case, g in result["by_case"].items():
        lines.append(
            f"| {case} | {g['n']} | {g['tp']} | {g['fp']} | {g['fn']} "
            f"| {g['tn']} | {_fmt(g['precision'])} | {_fmt(g['recall'])} |")
    lines += ["", "## 成本", "",
              f"- LLM 调用:{result['cost']['llm_calls']}",
              f"- 沙箱执行:{result['cost']['sandbox_runs']}",
              f"- 端到端耗时:{result['cost']['wall_time_s']} s", ""]
    if result["warnings"]:
        lines += ["## 数据质量提示", ""]
        lines += [f"- {w}" for w in result["warnings"]]
        lines.append("")

    lines += ["## 逐条结果", "",
              "| 案例 | 告警 | 路径 | CWE | 真值 | 判定 | 采纳 |",
              "|---|---|---|---|---|---|---|"]
    for r in result["rows"]:
        lines.append(
            f"| {r['case_id'] or '—'} | {r['alert_id']} | {r['path']} "
            f"| {r['cwe'] or '—'} | {r['truth']} | {r['verdict']} "
            f"| {'是' if r['accepted'] else '否'} |")
    (out / "metrics.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    if charts:
        counts = result["verdict_distribution"]
        _bar_svg(out / "charts" / "verdicts.svg", "判定分布",
                 [(k, float(counts.get(k, 0)))
                  for k in ("TP", "FP", "Unconfirmed")])
        _bar_svg(out / "charts" / "precision_recall.svg", "精确率 / 召回率",
                 [("precision", result["precision"] or 0.0),
                  ("recall", result["recall"] or 0.0),
                  ("F1", result["f1"] or 0.0)])
    return {"out": out, "metrics": out / "metrics.json",
            "markdown": out / "metrics.md", "csv": out / "findings.csv"}


# --------------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="数据集评测指标")
    ap.add_argument("--report", required=True, nargs="+",
                    help="audit_report.json / _prepare_states.json / 目录,可多个")
    ap.add_argument("--ground-truth", required=True,
                    help="告警级或文件级 ground-truth JSON")
    ap.add_argument("--out", required=True, help="输出目录")
    ap.add_argument("--name", default=None, help="数据集名称(默认取真值文件)")
    ap.add_argument("--reproduction", default=None,
                    help="第三方复现记录 JSON:{attempted, succeeded}")
    ap.add_argument("--no-charts", action="store_true", help="不生成 SVG 图表")
    args = ap.parse_args(argv)

    reports = collect_reports(args.report)
    if not reports:
        print("[metrics] no report found", file=sys.stderr)
        return 1
    findings: list[Finding] = []
    for case_id, raws in reports:
        for raw in raws:
            findings.append(normalize_finding(raw, case_id=case_id))
    gt = load_ground_truth(args.ground_truth)
    reproduction = None
    if args.reproduction:
        reproduction = _read_json(Path(args.reproduction))
    result = evaluate(findings, gt, reproduction=reproduction,
                      dataset_name=args.name)
    paths = write_outputs(result, args.out, charts=not args.no_charts)
    print(f"[metrics] total={result['total']} tp={result['confusion']['tp']} "
          f"fp={result['confusion']['fp']} fn={result['confusion']['fn']} "
          f"precision={_fmt(result['precision'])} recall={_fmt(result['recall'])}")
    print(f"[metrics] {paths['markdown'].resolve().as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
