#!/usr/bin/env bash
# 由 auditor.orchestrator prepare 生成;执行容器内 harness。
set -u
# Git Bash 会把 /work 改写为 Windows 路径,此变量在 Linux 上无副作用
export MSYS_NO_PATHCONV=1
echo "sandbox step done"
