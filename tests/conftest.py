# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief pytest 全局配置：把仓库根目录加入 sys.path。

仓库当前没有 pyproject.toml / setup.cfg / pytest.ini 等 pytest 配置文件，
这些文件不在本次改动范围内，因此这里用显式插入 sys.path 的方式保证
`import bmmpy` 在任意工作目录下执行 pytest 都能被解析。
"""

import os
import sys

# 仓库根目录 = 本文件所在 tests/ 目录的上一级
_REPO_ROOT: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
