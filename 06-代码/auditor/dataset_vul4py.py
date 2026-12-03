# -*- coding: utf-8 -*-
"""Vul4Py 子集接入(真实漏洞数据集 → 审计单元)。

口径(写进报告):
  1. 真值来源:Vul4Py v2(dataset/vul4py.csv,100 条,repo_url + fix_commit);
     CWE 标签经 **OSV API** 取得(dataset_raw/vul4py/vul4py_cwe.json)。
  2. 审计单元 = **修复 commit 触及的源文件**(`git diff --name-only HEAD~1 HEAD`
     中后缀为 .py 的文件)。理由:漏洞就在这次修复里被改动的位置,这是最小且
     可自动构造的真值单元,避免对整个仓库做无标注扫描。
  3. 浅拉取:`git fetch --depth 2 <fix_commit>`,只取该 commit 及其父 —— 不需要
     完整历史,也不需要完整仓库其余版本。
  4. 与系统能力的匹配:本系统模板覆盖 CWE-89/78/22;故子集取 CWE-78 与 CWE-22
     (Vul4Py 中无带标签的 CWE-89)。不在子集内的样本如实排除并记录。

    python -m auditor.dataset_vul4py fetch --ids CVE-2023-26145,...
    python -m auditor.dataset_vul4py manifest
"""
from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]        # 06-代码
RAW = ROOT / "dataset_raw" / "vul4py"
REPOS = RAW / "repos"
WORK = ROOT / "dataset_work" / "vul4py"
TARGET_CWES = {"CWE-78", "CWE-22"}


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None,
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout)


def load_meta() -> list[dict]:
    p = RAW / "vul4py_cwe.json"
    if not p.exists():
        return []
    return json.loads(p.read_text(encoding="utf-8"))


def fetch_one(rec: dict, timeout: int = 600) -> dict:
    """浅拉取 fix commit(+父),把触及的 .py 文件复制到 workspaces/<id>/files/。"""
    vid, repo, sha = rec["vuln_id"], rec["repo"], rec["fix"]
    dst = REPOS / vid
    files_dir = WORK / vid / "files"
    info = {"vuln_id": vid, "repo": repo, "fix_commit": sha,
            "cwes": rec.get("cwes", []), "ok": False}

    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        r = _run(["git", "init", "-q", str(dst)])
        if r.returncode != 0:
            info["error"] = f"git_init_failed:{r.stderr[:200]}"
            return info
        _run(["git", "-C", str(dst), "remote", "add", "origin", repo])
        r = _run(["git", "-C", str(dst), "fetch", "--depth", "2", "-q",
                  "origin", sha], timeout=timeout)
        if r.returncode != 0:
            info["error"] = f"fetch_failed:{r.stderr[-300:]}"
            return info
        r = _run(["git", "-C", str(dst), "checkout", "-q", "--detach",
                  "FETCH_HEAD"])
        if r.returncode != 0:
            info["error"] = f"checkout_failed:{r.stderr[-300:]}"
            return info

    # 触及的文件(修复 commit 相对父 commit)
    r = _run(["git", "-C", str(dst), "diff", "--name-only", "HEAD~1", "HEAD"])
    touched = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    py = [f for f in touched if f.endswith(".py")]
    info["touched_files"] = touched
    info["py_files"] = py
    if not py:
        info["error"] = "no_python_file_touched"
        return info

    files_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    for rel in py:
        src = dst / rel
        if not src.exists():
            continue
        target = files_dir / Path(rel).name
        shutil.copy(src, target)
        copied.append(target.name)
    info["audit_files"] = copied
    info["audit_dir"] = files_dir.as_posix()
    info["ok"] = bool(copied)
    if not copied:
        info["error"] = "touched_py_files_missing_in_tree"
    return info


def cmd_fetch(args) -> int:
    meta = load_meta()
    if not meta:
        print("缺少 dataset_raw/vul4py/vul4py_cwe.json,先跑 OSV 标注步骤")
        return 1
    if args.ids:
        wanted = {s.strip() for s in args.ids.split(",") if s.strip()}
        chosen = [r for r in meta if r["vuln_id"] in wanted]
    elif args.all:
        chosen = list(meta)
    else:
        chosen = [r for r in meta if set(r.get("cwes", [])) & TARGET_CWES]
    print(f"待抓取 {len(chosen)} 条(子集口径:CWE {sorted(TARGET_CWES)})")
    results = []
    for i, rec in enumerate(chosen, 1):
        try:
            info = fetch_one(rec, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            info = {"vuln_id": rec["vuln_id"], "repo": rec["repo"],
                    "fix_commit": rec["fix"], "cwes": rec.get("cwes", []),
                    "ok": False, "error": "timeout"}
        results.append(info)
        flag = "OK " if info.get("ok") else "FAIL"
        err = "" if info.get("ok") else f" ({info.get('error', '')[:70]})"
        print(f"[{i}/{len(chosen)}] {flag} {info['vuln_id']} "
              f"{info.get('audit_files') or ''}{err}")
    (RAW / "fetch_results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    ok = sum(1 for r in results if r.get("ok"))
    print(f"完成:{ok}/{len(results)} 条可用")
    return 0 if ok else 1


def cmd_manifest(args) -> int:
    p = RAW / "fetch_results.json"
    if not p.exists():
        print("先执行 fetch")
        return 1
    results = json.loads(p.read_text(encoding="utf-8"))
    ok = [r for r in results if r.get("ok")]
    manifest = {
        "dataset": "Vul4Py-v2 子集(CWE-78/22,修复 commit 触及的 .py 文件)",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "https://github.com/tabudz/vul4py (MIT);CWE 标签经 OSV API",
        "license": "Vul4Py: MIT(各被审计项目保留其原始许可证)",
        "ground_truth_mode": ("文件级:修复 commit 触及的 .py 文件为漏洞所在单元;"
                              "CWE 取自 OSV 标签"),
        "filter_rules": (f"仅保留 CWE∈{sorted(TARGET_CWES)} 且修复 commit 触及 .py "
                         f"文件的条目"),
        "n_total": len(results),
        "n_usable": len(ok),
        "entries": ok,
        "excluded": [{k: r.get(k) for k in ("vuln_id", "cwes", "error")}
                     for r in results if not r.get("ok")],
    }
    out = ROOT / "records" / "dataset_manifest_vul4py.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=1),
                   encoding="utf-8")
    print(f"[manifest] {len(ok)}/{len(results)} 可用 -> {out.as_posix()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Vul4Py 子集接入")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("fetch")
    p1.add_argument("--ids", help="逗号分隔的 vuln_id;省略则按 CWE 子集自动选")
    p1.add_argument("--all", action="store_true", help="全量 100 条(覆盖率统计用)")
    p1.add_argument("--timeout", type=int, default=600, help="单仓库抓取超时(秒)")
    sub.add_parser("manifest")
    args = ap.parse_args(argv)
    return cmd_fetch(args) if args.cmd == "fetch" else cmd_manifest(args)


if __name__ == "__main__":
    sys.exit(main())
