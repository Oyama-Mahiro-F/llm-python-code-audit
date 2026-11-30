# case4:Python 命令注入(CWE-78)

> 第四个可演示案例。前三个案例覆盖 PHP SQL 注入 / PHP 命令注入 / Python 路径穿越;
> 本案例补上 **Python 命令注入**,并复用模板 mock(不依赖 DeepSeek Key)。

## 代码事实

- `demos/case4_python_cmd/host_check.py` 的 `ping_host(host)`:
  - 第 11 行:`cmd = "ping -c 1 " + host`
  - 第 12 行:`return os.system(cmd)`
- `host` 在真实服务中来自 HTTP 查询参数;未做白名单/转义。
- payload:`127.0.0.1; echo zxq-demo-marker`;shell 元字符 `;` 后即任意命令。
- 为什么是漏洞:外部输入原样拼进 shell 命令并交给 `os.system`,未使用参数化
  的进程调用(如 `subprocess.run([...], shell=False)`)。

## 同类真实漏洞

- [CVE-2024-3121](https://nvd.nist.gov/vuln/detail/CVE-2024-3121):lollms 5.9.0
  的 `create_conda_env` 在 `subprocess.Popen` 中使用 `shell=True`,
  `env_name` / `python_version` 可注入任意命令。
- CWE-78(OS Command Injection);本项目按 CWE+语言匹配 CVE,匹配不到时留空不臆造。

## 复现

```bash
cd 06-代码
PY=.venv/Scripts/python.exe

# 方式 A(标准环境,推荐):一体化跑完提取、mock、沙箱、判定
$PY -m auditor.orchestrator run \
    --alerts demos/case4_python_cmd/llm_candidates.json \
    --project demos/case4_python_cmd \
    --run-id demo_case4_python_cmd \
    --out records/demos/case4_python_cmd --mock-backend template

# 方式 B(受限环境,两阶段):prepare → 执行 sandbox_cmds.sh → collect
$PY -m auditor.orchestrator prepare \
    --alerts demos/case4_python_cmd/llm_candidates.json \
    --project demos/case4_python_cmd \
    --run-id demo_case4_python_cmd \
    --out records/demos/case4_python_cmd --mock-backend template
bash records/demos/case4_python_cmd/run_demo_case4_python_cmd/sandbox_cmds.sh
$PY -m auditor.orchestrator collect \
    --alerts demos/case4_python_cmd/llm_candidates.json \
    --project demos/case4_python_cmd \
    --run-id demo_case4_python_cmd \
    --out records/demos/case4_python_cmd

# 查看报告(含具体描述与 CVE 参照)
cat records/demos/case4_python_cmd/audit_report.md
```

预期:1 条候选 → 沙箱截获 `ping -c 1 127.0.0.1; echo zxq-demo-marker` →
模式 A 判 **TP**(1/1,FP=0,未确认=0)。

## 设计约定

- 本案例为自建的最小复现,不是任何真实项目源码;真实 CVE 仅作同类漏洞参照。
- 模板 mock 拦截 `os.system`,只记录命令字符串,不执行任何命令。
- 运行记录未入库时,前端/Pages 不展示该案例;在标准环境跑一次后即可出现。
