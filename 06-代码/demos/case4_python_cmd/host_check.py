# -*- coding: utf-8 -*-
"""Demo 4: Python OS command injection (CWE-78).

``host`` 在真实服务中来自 HTTP 查询参数;本文件是自包含的最小复现,
不是任何真实项目的源码。
"""
import os


def ping_host(host):
    cmd = "ping -c 1 " + host
    return os.system(cmd)


if __name__ == "__main__":
    ping_host("127.0.0.1")
