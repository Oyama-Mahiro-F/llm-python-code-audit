# Vul4Py 子集跑批 · mock 后端消融(真实数据)

- 数据集:Vul4Py v2 子集 8 条(CWE-78/22,修复 commit 触及的 .py 文件)
- 审计单元:文件级;真值 = OSV CWE 标签 + 文件位置
- 候选:SAST(Semgrep p/default) 14 条 + LLM 通道 0 条(预算限 4 函数/条)

| mock 后端 | 内置模板数 | 候选 | TP | FP | 未确认 | 真值文件上取得 TP 的漏洞数 |
|---|---|---|---|---|---|---|
| template(初版 5 模板) | 5 | 14 | 0 | 0 | 14 | 0 |
| template_v2(扩充 12 模板) | 12 | 14 | **2** | 0 | 12 | **1**（CVE-2024-4941 ×2） |
| deepseek(LLM 生成 mock) | 12(保底) | 14 | **3** | 0 | 11 | **2**（CVE-2024-4941 ×2 + CVE-2024-51998 ×1） |

## 结论(可直接写进报告)

1. **三档消融体现“扩充模板”与“LLM 动态生成”的递进价值**:同一批 14 条候选,初版 5 类模板后端 0 条确认(13 条因缺模板未进沙箱);补齐 7 类 Python 模板(CWE-78/79/95/327/502/706/939,共 12 类模板,运行产物见 `records/batch_vul4py_template_v2/`)后,缺模板归零、13 条全进容器,零 API 成本跑出 **2 条 TP**(均命中 CVE-2024-4941 真值文件);再切换至 DeepSeek 生成后,模型能读源码按需补齐 `imports`(如 `pkgutil`)与桩接口,进一步将确认数由 **2 增至 3**(新增确认 CVE-2024-51998,共命中 2 个真实漏洞)。
2. **未确认仍占多数,且不计入误报**——如实反映"单文件局部提取"对真实工程的局限(`template_v2` 12 条未确认归因:缺依赖/导入报错 5、载荷签名或属性不符 6、提取失败 1、缺模板 0):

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
