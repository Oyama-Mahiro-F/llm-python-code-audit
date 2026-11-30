# Vul4Py 子集跑批 · mock 后端消融(真实数据)

- 数据集:Vul4Py v2 子集 8 条(CWE-78/22,修复 commit 触及的 .py 文件)
- 审计单元:文件级;真值 = OSV CWE 标签 + 文件位置
- 候选:SAST(Semgrep p/default) 14 条 + LLM 通道 0 条(预算限 4 函数/条)

| mock 后端 | 候选 | TP | FP | 未确认 | 真值文件上取得 TP 的漏洞数 |
|---|---|---|---|---|---|
| template(仅内置模板) | 14 | 0 | 0 | 14 | 0 |
| deepseek(LLM 生成 mock) | 14 | 3 | 0 | 11 | 2 |

## 结论(可直接写进报告)

1. **LLM 生成 mock 是覆盖真实代码的关键**:同一批 14 条候选,模板后端 0 条能进入沙箱(13 条因"该 CWE 无内置模板"直接失败),换成 LLM 生成后 **TP 由 0 增至 3**,
   且这 3 条全部落在真值文件上(2 个漏洞被确认为真实漏洞)。
2. **未确认仍占多数,且不计入误报**——如实反映"单文件局部提取"对真实工程的局限:

| 未确认归因(deepseek 运行) | 条数 |
|---|---|
| C. harness 执行失败(真实代码依赖/接口) | 5 |
| B1. 无模板(应已被 LLM 覆盖) | 1 |
| A. 提取失败(定位不到函数) | 1 |
| F. 其他: payload 执行抛错(FileNotFoundError: [Errno 2] No such  | 1 |
| F. 其他: payload 执行抛错(TypeError: string argument without an | 1 |
| F. 其他: payload 执行抛错(TypeError: find_processors() takes 0  | 1 |
| F. 其他: payload 执行抛错(AttributeError: 'str' object has no a | 1 |

3. **本子集的边界**:Vul4Py 100 条中带 CWE 标签且属注入类(CWE-78/22)的仅 8 条,其中 4 条 SAST 有候选、4 条两通道均未产候选(候选覆盖率 50%,需在报告中单列);CWE-89 在 Vul4Py 中无带标签样本,故 SQL 注入类结论仍来自自建案例。
