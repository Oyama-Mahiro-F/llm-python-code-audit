# 第三方复现率实测

- 抽样条数(已确认):**14**
- 复现成功:**14**
- 第三方复现率:**1.0**

| 样本 | 原始判定 | 复现判定 | 实参一致 | 结果 |
|---|---|---|---|---|
| case1_php_sqli__L-001 | TP | TP | True | PASS |
| case2_php_cmd__A-001 | TP | TP | True | PASS |
| case3_python_path__L-001 | TP | TP | True | PASS |
| run_v_CVE-2024-4941__A-002 | TP | TP | True | PASS |
| run_v_CVE-2024-4941__A-004 | TP | TP | True | PASS |
| run_v_CVE-2024-51998__A-001 | TP | TP | True | PASS |
| run_s_183659-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183660-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183661-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183662-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183663-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183665-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183666-v1.0.0__A-001 | TP | TP | True | PASS |
| run_s_183667-v1.0.0__A-001 | TP | TP | True | PASS |

> 重跑在全新容器中执行(镜像按 digest 固定),比对项为判定标签与首个截获实参;执行者为独立重放流程,与原始验证分离,材料仅取自报告
