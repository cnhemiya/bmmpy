# 环境、依赖与工具安装

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`SPEC.md` §1｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 1 环境与工具

### 1.1 版本要求

| 项 | 要求 | 说明 |
| :-- | :-- | :-- |
| Python | **>= 3.10**（`pyproject.toml` `requires-python`） | 开发机实测 3.11.2。`black` 的 `target-version` 与 `mypy` 均按 **py310** 口径，**禁止使用 3.11+ 才有的 API** |
| 构建后端 | `setuptools>=77,<85`、`packaging>=24.2,<27` | 见 `[build-system].requires` |

### 1.2 安装

```bash
# 开发环境（含格式/静态检查/测试工具与 win32 存根）
python3 -m pip install -e ".[dev]"

# 运行时依赖（已含在上面，单独装时）
python3 -m pip install "typeguard>=4,<5" "numpy>=1.24,<3" "opencv-python>=4.6,<5"

# 仅 Windows、且需要鼠标键盘/剪贴板功能时
python3 -m pip install -e ".[input]"        # → pywin32>=306; sys_platform == 'win32'
```

`dev` extras 实含：`black>=24`、`flake8>=7`、`mypy>=1.8`、`pytest>=7.2`、`types-pywin32>=306`。

> **为什么 `pywin32` 是 extras 而不是主依赖**：实测 `pip download pywin32` 在 Linux 返回 `ERROR: No matching distribution found`——该发行版无 Linux 包；且 `import bmmpy` 不会加载 `bmmpy.bmminput`，对多数用户非必需。故 `bmminput` 已改为**惰性导入**（见 `R10`）。

### 1.3 本仓库的三个环境陷阱（**会导致错误结论，务必先读**）

**① 仓库被永久注入 `sys.path`。** `~/.local/lib/python3.11/site-packages/bmmpy.pth` 的内容是本仓库绝对路径，后果：

```
在任意目录（含 /tmp）执行 import bmmpy.bmmhttp → 成功，来源 = 真实仓库
PYTHONNOUSERSITE=1 python3 -c "import bmmpy"   → ImportError（注入被断开）
```

做 `/tmp` 副本实验（变异注入、HEAD 对照）时，若副本缺 `bmmpy/__init__.py` 与 `bmmpy/adbhelper/__init__.py`（二者本就是 0 字节），副本退化为 namespace package，`import bmmpy` **静默回落到真实仓库**——**改的是副本、测的是原件**，全程不报错，却能让任意多个变异"看起来都没被测试抓到"。

其**反向形态**同样存在：`cp -a` 会把原件的 `__pycache__/*.pyc` 一并复制，而 `.pyc` 内记录的 `co_filename` 仍是**原件绝对路径**，于是 traceback 显示真实仓库路径，让人误判"测的是原件"（实际执行的却是副本代码）。副本建好后必须 `find <副本> -name __pycache__ -type d -exec rm -rf {} +`，并用 `python3 -B` 禁止写字节码。（`tests/conftest.py` 以 `os.path.abspath(__file__)` 推导仓库根，副本内可正确自解析——**不要**在其中写死绝对路径。）

**② 本机环境已违反自身依赖约束。** 实测：`typeguard` 装的是 **2.2.2** 而 pin 是 `>=4,<5`；`opencv-python` **未安装**；`setuptools` 是 **66.1.1** 而构建要求 `>=77`。三者后果：

| 后果 | 影响 |
| :-- | :-- |
| `@typechecked` 行为与 CI 不一致 | 本地测试通过不代表运行时类型检查生效（`typeguard` 2.x 与 4.x API 不同） |
| `bmmimage` 相关不可测 | 该模块 import 即失败，任何"已通过"结论都不覆盖它 |
| `pip wheel --no-build-isolation` 失败 | 必须用默认构建隔离（`python3 -m pip wheel --no-deps -w /tmp/x .` 实测可用） |

**③ 没有 CI。** 仓库内无 `.github/`、无 `.gitlab-ci.yml`。§5 的门禁**完全依赖人工执行**，"没跑"与"跑过且通过"在仓库里看不出区别——所以提交前必须自行贴出四条命令的真实输出。

### 1.4 门禁基线（当前实测，改动后**只许变好不许变坏**）

| 检查 | 命令 | 当前基线 |
| :-- | :-- | :-- |
| 测试 | `python3 -m pytest tests/ -q` | **1270 passed** |
| 风格 | `python3 -m flake8 --max-line-length=100 --extend-ignore=E203,W503 bmmpy tests scripts` | **0 违规** |
| 格式 | `python3 -m black --check bmmpy tests scripts` | **20 files unchanged**（幂等） |
| 类型 | `python3 -m mypy` | **3 errors**（全在 `bmminput.py`，缺 `types-pywin32`） |
| 类型（CI 口径） | `mypy` + win32 存根 | **`Success: no issues found in 11 source files`** |
| 编译 | `python3 -m compileall -q bmmpy/` | **rc=0** |
| 规范库自检 | `python3 scripts/spec_guard.py --full` | 死链／文字死链／悬空编号／重复定义／基线数字漂移全 0 |
| 打包 | `python3 -m pip wheel --no-deps -w <tmpdir> .` | 产出 `bmmpy-0.3.0-py3-none-any.whl`（须与 pyproject 的 version 一致） |
| 覆盖率 | `python3 -m coverage run --source=bmmpy -m pytest tests/ -q && python3 -m coverage report -m --include="bmmpy/*"` | **总 83%**；`adbutils` 97／`bmmhttp` 97／`bmmfile` 97／`bmminput` 90／`bmmstring`·`bmmhash`·`bmmdatetime` 100 |

> **`mypy` 的 3 条不是"可忽略的存量"**：它们是缺 `types-pywin32` 导致的存根缺失。装上后即归零。**禁止**用 `ignore_missing_imports` 把它们抹掉——那会同时掩盖真实的依赖缺失。
