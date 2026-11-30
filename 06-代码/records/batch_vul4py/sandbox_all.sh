#!/usr/bin/env bash
set -u
export MSYS_NO_PATHCONV=1
echo "=== CVE-2023-26145 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
echo "sandbox step done"
echo "=== CVE-2023-32309 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
echo "sandbox step done"
echo "=== CVE-2023-41040 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
echo "sandbox step done"
echo "=== CVE-2024-47164 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-001/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-001:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-001/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-001/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-001/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-003/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-003:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-003/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-003/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-003/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-004/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-004:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-004/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-004/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-004/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-005/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-005:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-005/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-005/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-005/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-006/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-006:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-006/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-006/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-47164/A-006/exit_code.txt"
echo "sandbox step done"
echo "=== CVE-2024-4941 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-001/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-001:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-001/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-001/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-001/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-002/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-002:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-002/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-002/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-002/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-003/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-003:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-003/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-003/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-003/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-004/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-004:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-004/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-004/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-4941/A-004/exit_code.txt"
echo "sandbox step done"
echo "=== CVE-2024-51998 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-001/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-001:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-001/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-001/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-001/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-002/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-002:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-002/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-002/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-002/exit_code.txt"
docker image inspect --format "{{.Id}}" python:3.12-slim > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-003/image_id.txt" 2>/dev/null; docker run --rm -v "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-003:/work" -w /work python:3.12-slim python harness.py > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-003/stdout.txt" 2> "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-003/stderr.txt"; echo $? > "D:/university_learning/4.1/信息安全工程概论/06-代码/records/batch_vul4py/run_v_CVE-2024-51998/A-003/exit_code.txt"
echo "sandbox step done"
echo "=== CVE-2025-58180 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
echo "sandbox step done"
echo "=== CVE-2025-58438 ==="
#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
echo "sandbox step done"
