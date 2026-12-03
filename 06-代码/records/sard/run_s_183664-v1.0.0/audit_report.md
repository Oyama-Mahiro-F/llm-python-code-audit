# 审计报告

- 运行编号:s_183664-v1.0.0
- 告警总数:1
- 判定分布:TP=0, FP=0, 未确认=1

## A-001 · PHP OS 命令注入 / CWE-78
- 判定:**Unconfirmed**(模式 A)
- 具体描述:PHP OS 命令注入(CWE-78):CWE_78__array-GET__no_sanitizing__find_size-sprintf_%s_simple_quote.php:56,所属函数 (脚本顶层)()。污点源:外部输入(候选来自SAST 规则扫描)。沙箱截获的实际实参:`find / size '127'`,payload `127.0.0.1; echo zxq-demo-marker` 已到达危险操作点。动态验证未得出确定结论(payload 未能触发危险操作点调用;可能构造不当,不等同于漏洞不存在)→ 未确认,不计入误报。CVE 参照:CVE-2019-9194(elFinder < 2.1.48 的 PHP connector 存在命令注入;CWE-78;NVD 链接见下方)
- 截获实参:`find / size '127'`
- CVE 参照:[CVE-2019-9194](https://nvd.nist.gov/vuln/detail/CVE-2019-9194) — elFinder < 2.1.48 的 PHP connector 存在命令注入
- 复现命令:docker run --rm -v D:/university_learning/4.1/信息安全工程概论/06-代码/records/sard/run_s_183664-v1.0.0/A-001:/work -w /work php:8.2-cli php harness.php
