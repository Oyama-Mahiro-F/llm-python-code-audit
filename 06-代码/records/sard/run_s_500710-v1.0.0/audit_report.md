# 审计报告

- 运行编号:s_500710-v1.0.0
- 告警总数:1
- 判定分布:TP=0, FP=0, 未确认=1

## A-001 · PHP CWE-697 / CWE-697
- 判定:**Unconfirmed**(模式 A)
- 具体描述:PHP CWE-697(CWE-697):sample.php:33,所属函数 (脚本顶层)()。污点源:外部输入(候选来自SAST 规则扫描)。动态验证未得出确定结论(harness 运行失败(exit=255),疑似环境/组装问题:...)→ 未确认,不计入误报。
- 复现命令:docker run --rm -v D:/university_learning/4.1/信息安全工程概论/06-代码/records/sard/run_s_500710-v1.0.0/A-001:/work -w /work php:8.2-cli php harness.php
