# 数据集评测（D2–D3）

本目录放 **完整数据集跑批与指标计算** 的入口、示例和输出约定。代码在
`auditor/benchmark.py`（跑批/汇总）与 `auditor/metrics.py`（指标）。

## 1. 跑批

`cases.example.json` 是四个演示案例的示例。每个 case 包含：

| 字段 | 含义 |
|---|---|
| `case_id` | 案例唯一名（汇总时作为前缀） |
| `project` | 被审计项目目录（相对 cases.json） |
| `alerts` | 候选告警 JSON（可多个来源；相对 cases.json） |
| `run_id` | 编排器运行编号 |
| `ground_truth` | 告警级真值，或指向真值 JSON 的路径 |
| `report` | 可选：已跑完的 `audit_report.json`，用于只汇总；`run` 时不会使用它 |

有 Docker / Semgrep 的标准环境：

```bash
cd 06-代码
.venv/Scripts/python.exe -m auditor.benchmark run \
    --cases metrics/cases.example.json --out metrics/demo_run \
    --mock-backend template
```

只汇总已有报告（无 Docker 也可）：

```bash
.venv/Scripts/python.exe -m auditor.benchmark collect \
    --cases metrics/cases.example.json --out metrics/demo_collect
```

若 `ground_truth` 是文件路径，文件内支持：

```json
{
  "dataset": "SARD-python",
  "labels": {
    "A-001": {"label": "vulnerable", "cwe": "CWE-89", "path": "x.py"},
    "A-002": {"label": "clean", "cwe": "CWE-89", "path": "safe.py"}
  },
  "files": {"safe.py": "clean"}
}
```

也兼容 `vulnerable_files` / `clean_files` 文件级真值（与 E2 的
`records/e2/ground_truth.json` 一致）。

## 2. 输出

`--out` 目录：

- `audit_report.json`：所有案例合并后的报告；
- `ground_truth.json`：合并后的告警级真值；
- `metrics.json` / `metrics.md`：总览、混淆矩阵、按 CWE/案例分组、成本；
- `findings.csv`：逐条结果（可直接进 Excel/报告表格）；
- `charts/verdicts.svg`、`charts/precision_recall.svg`：零依赖 SVG 图。

## 3. 指标口径

| 指标 | 定义 |
|---|---|
| 精确率 | 采纳且真值为漏洞 / 全部采纳 |
| 召回率 | 采纳且真值为漏洞 / 全部真值漏洞 |
| 误报率 | 采纳且真值为安全 / 全部真值安全 |
| 动态验证确认率 | TP / 进入动态验证的告警（TP+FP+Unconfirmed） |
| 未确认占比 | Unconfirmed / 全部候选 |
| 抑制正确率 | 判 FP 且真值安全 / 全部判 FP |
| 第三方复现率 | 外部 `--reproduction` 记录的 succeeded/attempted |

> 注意：`verdict=FP` 表示系统**已排除**该告警，不是“采纳了一个误报”。
> 因此混淆矩阵里 FP 只统计“被判 TP/采纳、但真值为安全”的告警；被判 FP 的
> 安全样本计入 TN。

## 4. 完整数据集的边界

`cases.example.json` 只是演示集；跑 Vul4Py / SARD 时，把每个项目/告警文件
按同样 schema 写进 cases.json 即可。报告里必须如实写清：数据集名称、许可证、
抽样规则、真值构造方式、未确认样本，以及“演示集无区分度”的边界。
