# -*- coding: utf-8 -*-
"""SARD PHP 抽样接入(受控集)。

背景核实(2026-12-03,经 SARD 官方 API):
  language=PHP 命中 291048 条(CWE-89 有 94527、CWE-78 有 624);
  **Python 命中 0 条**(与 C 45437 / Java 32356 对照确认,排除参数写法导致的假阴性)。
因此开题中"SARD Python 子集"的前提不成立,受控集改用 **SARD 的 PHP 子集**——
系统的 PHP 模板正好覆盖 CWE-89 与 CWE-78。

    python -m auditor.sard_pull pull --cwe CWE-89,CWE-78 --per 5
    python -m auditor.sard_pull prepare
    bash records/sard/sandbox_all.sh
    python -m auditor.sard_pull collect
"""
from __future__ import annotations

import argparse
import io
import json
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "dataset_raw" / "sard"
WORK = ROOT / "dataset_work" / "sard"
OUT = ROOT / "records" / "sard"
PY = sys.executable
API = "https://samate.nist.gov/SARD/api/test-cases/search"
CTX = ssl.create_default_context()


def _api(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "audit-course/1.0"})
    return json.load(urllib.request.urlopen(req, timeout=45, context=CTX))


def _run(args: list[str], timeout: int = 900) -> tuple[int, str]:
    p = subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def cmd_pull(args) -> int:
    RAW.mkdir(parents=True, exist_ok=True)
    records = []
    for cwe in [c.strip() for c in args.cwe.split(",") if c.strip()]:
        url = (f"{API}?language[]=PHP&flaw[]={urllib.parse.quote(cwe)}"
               f"&limit={args.per}")
        try:
            d = _api(url)
        except Exception as exc:
            print(f"{cwe}: 查询失败 {type(exc).__name__}"); continue
        cases = d.get("testCases") or []
        print(f"{cwe}: 命中 {d.get('total')} 条,取前 {len(cases)} 条")
        for tc in cases:
            ident = tc.get("identifier")
            dl = tc.get("download")
            if not ident or not dl:
                continue
            case_dir = WORK / ident / "files"
            case_dir.mkdir(parents=True, exist_ok=True)
            zpath = RAW / f"{ident}.zip"
            try:
                if not zpath.exists():
                    req = urllib.request.Request(dl, headers={"User-Agent": "audit-course/1.0"})
                    data = urllib.request.urlopen(req, timeout=90, context=CTX).read()
                    zpath.write_bytes(data)
                with zipfile.ZipFile(io.BytesIO(zpath.read_bytes())) as z:
                    php = [n for n in z.namelist() if n.lower().endswith((".php", ".phtml"))]
                    for n in php:
                        target = case_dir / Path(n).name
                        target.write_bytes(z.read(n))
            except Exception as exc:
                print(f"  {ident}: 下载/解压失败 {type(exc).__name__}: {str(exc)[:80]}")
                continue
            sarif = tc.get("sarif") or {}
            loc_lines = []
            for run in sarif.get("runs", []):
                for res in run.get("results", []):
                    for loc in (res.get("locations") or []):
                        pl = (loc.get("physicalLocation") or {})
                        art = (pl.get("artifactLocation") or {}).get("uri")
                        line = (pl.get("region") or {}).get("startLine")
                        loc_lines.append({"file": art, "line": line})
            files = sorted(p.name for p in case_dir.glob("*.php"))
            records.append({"case": ident, "cwe": cwe, "files": files,
                            "gt_locations": loc_lines,
                            "download": dl,
                            "link": tc.get("link")})
            print(f"  {ident}: {files}")
    (RAW / "sard_cases.json").write_text(
        json.dumps(records, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[pull] {len(records)} 条 -> {(RAW / 'sard_cases.json').as_posix()}")
    return 0


def cmd_prepare(args) -> int:
    cases = json.loads((RAW / "sard_cases.json").read_text(encoding="utf-8"))
    OUT.mkdir(parents=True, exist_ok=True)
    cmds = ["#!/usr/bin/env bash", "set -u", "export MSYS_NO_PATHCONV=1"]
    index = []
    for c in cases:
        cc = c["case"]
        files_dir = ROOT / "dataset_work" / "sard" / cc / "files"
        # SAST 容器命令
        raw = OUT / f"{cc}.semgrep.json"
        cmds.append(f'echo "--- {cc} ---"')
        cmds.append(
            f'docker run --rm -v "{files_dir.as_posix()}:/src" '
            f'-e SEMGREP_SEND_METRICS=off semgrep/semgrep:latest '
            f'semgrep scan --json --config p/default /src > "{raw.as_posix()}" '
            f'2> "{OUT.as_posix()}/{cc}.semgrep.err"')
        index.append({"case": cc, "cwe": c["cwe"], "files": c["files"],
                      "gt_locations": c.get("gt_locations")})
    (OUT / "semgrep_all.sh").write_text("\n".join(cmds) + "\n", encoding="utf-8")
    (OUT / "sard_index.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[prepare] {len(index)} 条;先执行 bash {(OUT / 'semgrep_all.sh').as_posix()}")
    return 0


def cmd_scan_after(args) -> int:
    """SAST 归一化 + 编排 prepare(模板后端),生成 sandbox_all.sh。"""
    index = json.loads((OUT / "sard_index.json").read_text(encoding="utf-8"))
    cmds = ["#!/usr/bin/env bash", "set -u", "export MSYS_NO_PATHCONV=1"]
    rows = []
    for rec in index:
        cc = rec["case"]
        files_dir = ROOT / "dataset_work" / "sard" / cc / "files"
        raw = OUT / f"{cc}.semgrep.json"
        alert_p = OUT / f"{cc}.alerts.json"
        if not raw.exists() or raw.stat().st_size == 0:
            alert_p.write_text(json.dumps({"alerts": [], "ok": False,
                                           "note": "semgrep_raw_empty"},
                                          ensure_ascii=False), encoding="utf-8")
            n = 0
        else:
            code, _ = _run([PY, "-m", "auditor.sast_scan", "normalize",
                            "--raw", str(raw), "--out", str(alert_p)])
            n = (len(json.loads(alert_p.read_text(encoding="utf-8"))["alerts"])
                 if code == 0 and alert_p.exists() else 0)
        rec["sast_alerts"] = n
        run_id = f"s_{cc}"
        code, out = _run([PY, "-m", "auditor.orchestrator", "prepare",
                          "--alerts", str(alert_p), "--project", str(files_dir),
                          "--run-id", run_id, "--out", str(OUT),
                          "--mock-backend", "template"])
        sh = OUT / f"run_{run_id}" / "sandbox_cmds.sh"
        if code == 0 and sh.exists():
            cmds.append(f'echo "=== {cc} ==="')
            cmds.append(sh.read_text(encoding="utf-8").strip())
        rows.append(rec)
        print(f"{cc}: sast={n} prepare={code == 0}")
    (OUT / "sandbox_all.sh").write_text("\n".join(cmds) + "\n", encoding="utf-8")
    (OUT / "sard_index.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[scan_after] 下一步 bash {(OUT / 'sandbox_all.sh').as_posix()}")
    return 0


def cmd_collect(args) -> int:
    index = json.loads((OUT / "sard_index.json").read_text(encoding="utf-8"))
    rows = []
    for rec in index:
        cc = rec["case"]
        run_id = f"s_{cc}"
        files_dir = ROOT / "dataset_work" / "sard" / cc / "files"
        _run([PY, "-m", "auditor.orchestrator", "collect",
              "--alerts", str(OUT / f"{cc}.alerts.json"),
              "--project", str(files_dir), "--run-id", run_id, "--out", str(OUT)])
        rp = OUT / f"run_{run_id}" / "audit_report.json"
        counts = {}
        if rp.exists():
            counts = json.loads(rp.read_text(encoding="utf-8")).get(
                "summary", {}).get("counts", {})
        rows.append({**rec, "counts": counts})
        print(f"{cc}({rec['cwe']}): {counts}")
    agg = {"n_cases": len(rows),
           "with_candidate": sum(1 for r in rows if (r.get("sast_alerts") or 0) > 0),
           "TP": sum(r["counts"].get("TP", 0) for r in rows),
           "FP": sum(r["counts"].get("FP", 0) for r in rows),
           "Unconfirmed": sum(r["counts"].get("Unconfirmed", 0) for r in rows)}
    doc = {"aggregate": agg, "per_case": rows,
           "note": ("SARD PHP 受控集;真值=CWE 标签 + SARIF 报告的代码位置;"
                    "mock 后端为模板(PHP CWE-89/78 均有内置模板)")}
    (OUT / "sard_summary.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n=== SARD 汇总 ===")
    print(json.dumps(agg, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SARD PHP 受控集")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("pull")
    p1.add_argument("--cwe", default="CWE-89,CWE-78")
    p1.add_argument("--per", type=int, default=5)
    sub.add_parser("prepare")
    sub.add_parser("scan_after")
    sub.add_parser("collect")
    args = ap.parse_args(argv)
    return {"pull": cmd_pull, "prepare": cmd_prepare,
            "scan_after": cmd_scan_after, "collect": cmd_collect}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
