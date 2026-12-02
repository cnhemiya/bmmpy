# AGENTS.md — bmmpy 项目 AI 上下文

> 本文件面向 **AI 编码助手**，是索引与决策台账，不是教程。人类规范见 [`SPEC.md`](SPEC.md)。
> **开始任何改动前，先读完本文件的 §0–§2 与 §5。**

## 0 一句话状态

`bmmpy` 是 Python 工具库（哈希／字符串／文件／HTTP／图像／键鼠输入／adb 助手），MulanPSL-2.0，版本 `0.3.0`，`requires-python >= 3.10`。它刚经历一轮完整的安全审计与重构：**124 条发现、八批修复、六轮独立复核、一轮测试补强**，安全底线已由测试锁死。当前 **`1270 passed`**、`flake8 0`、全仓 AST 红线扫描**全 0**、总覆盖率 **83%**（`keycode.py`／`bmmimage.py` 有意不测，理由见 `docs/spec/module-map.md` 表末）。

- 远端：`github → git@github.com:cnhemiya/bmmpy.git`，分支 `master`
- **没有 CI**：所有门禁靠人工执行并贴出真实输出
- **工作区干净**：审计与重构的全部改动已提交并推送到 `github`／`origin`(gitee)／`my` 三个远程，随 `v0.3.0` 发布

## 1 文档地图（先查这里，别急着读源码）

| 文件 | 内容 | 你要做的事 |
| :-- | :-- | :-- |
| [`SPEC.md`](SPEC.md) | **总索引**（V4.0）：文档地图、**编号体系**、当前基线、**维护规约**。细则在 `docs/spec/` 10 篇 | 会话开始读它的 §1 与 §4；想知道某编号在哪篇查它的 §3 |
| [`docs/spec/`](docs/spec/) | **规范细则**（V4.0 起由 `SPEC.md`／`BEHAVIOR.md` 拆分而来）：`security-redlines`（红线 `R1`–`R16`）、`environment-setup`（环境陷阱＋门禁基线）、`review-process`（变异注入四条硬要求）、`git-workflow`、`code-standards`、`module-map`、`behavior-contracts`（`C-xx`＋兼容性基线）、`behavior-changes`（`AC-xx`）、`known-limitations`（`KL-xx`）、`issue-ledger`（`OPEN`／`NEWP`／`TBD` 台账） | 按需只读一篇，不要整目录通读 |
| `AGENTS.md`（本文） | 索引、决策台账、AI 防错清单 | 会话开始读一遍；提交前对 §5 checklist |
| `pyproject.toml` | 依赖与全部工具配置，**注释里写了每条配置的实测依据**（为什么 `mypy platform=win32`、为什么 `pywin32` 是 extras、为什么没有 `[tool.flake8]`） | 改配置前先读注释，别凭常识 |
| `tests/` | 9 个测试文件 1270 用例，**安全防护的活文档**：每个测试文件头部列出它锁死的缺陷编号 | 想知道"某条防护为什么存在"就读对应测试文件头 |

**同一事实只在一处描述。** 若你要在多处写同一件事，改为引用编号（`R5`、`AC-03`、`KL-02`…）。

## 2 必跑命令（复制即用，全部要在仓库根执行）

```bash
# 四道门禁 + 类型（CI 口径需 win32 存根）
python3 -m pytest tests/ -q
python3 -m flake8 --max-line-length=100 --extend-ignore=E203,W503 bmmpy tests scripts   # 口径必须含 tests
python3 -m black --check bmmpy tests scripts
python3 -m mypy
python3 -m compileall -q bmmpy/
python3 -m pip wheel --no-deps -w /tmp/wheel .                                  # 不要加 --no-build-isolation

# 红线 AST 扫描（整段脚本在 docs/spec/security-redlines.md，当前基线：全部 0）

# 规范库自检（死链 / 悬空编号 / 基线数字漂移；加 --full 与实测对账）
python3 scripts/spec_guard.py

# 覆盖率（补测批次已并入基线，只许升不许降）
python3 -m coverage run --source=bmmpy -m pytest tests/ -q && python3 -m coverage report -m --include="bmmpy/*"
# 对比与改动范围自证（三条铁律在 docs/spec/git-workflow.md）
git --no-pager diff --no-ext-diff --ignore-cr-at-eol --numstat
```

**基线（只许变好）**：`1270 passed` / `flake8 0` / `black 21 files unchanged` / `mypy 3 errors`（全在 `bmminput.py`，缺 `types-pywin32`；挂上存根后 `Success: 11 source files`）/ `compileall OK` / wheel 可构建。

## 3 模块地图

| 模块 | 职责 | 关键约束（详见 `docs/spec/behavior-contracts.md`） |
| :-- | :-- | :-- |
| `adbhelper/adbutils.py` | adb 封装（45 个公有成员） | `shell=False` 唯一出口 `__run`；两条通路严格分离（本机 adb 通路可 `shlex.split`，设备 shell 通路必须整串单 argv）；序列号白名单 + 主机级命令 **argv 形状**表；三档超时不可撤销；日志脱敏 |
| `bmmhttp.py` | HTTP 取数／下载 | 协议白名单（`urlsplit().scheme`，禁前缀匹配）；原子落盘 `O_EXCL` + **写入前 `fchmod`** + `os.replace`；不跟随符号链接；取数失败不得截断目标 |
| `bmmfile.py` | 文件遍历／批量命令 | 无 `os.system`；`get_last_exec_status()` → `ExecStatus` 可观测出口；超时 300s |
| `bmminput.py` | Windows 键鼠／剪贴板 | **惰性导入**（`_require_win32()` 唯一入口，非 Windows 可导入、调用才抛中文 `ImportError`）；剪贴板 `try/finally` 恒释放；行尾已规范化为 LF（`chore(git)` 纯行尾 commit） |
| `bmmimage.py` | OpenCV 图像 | 依赖 `opencv-python`；**本机未安装该库，此模块不可测**，任何"已通过"不覆盖它 |
| `bmmhash.py`／`bmmstring.py`／`bmmdatetime.py` | 哈希／字符串／日期 | 小模块 |
| `adbhelper/keycode.py` | 键码表 | 安全批次未涉及 |
| `__init__.py`（两处） | **0 字节** | 见 §4.1，**不要"顺手修好"** |

## 4 决策台账（**已定，不要重复提案**）

### 4.1 明确不做

| 项 | 裁决 | 若你想改，正确动作 |
| :-- | :-- | :-- |
| `bmmpy/__init__.py` 与 `adbhelper/__init__.py` 保持 0 字节、`dir(bmmpy)` 公共名为 0 | **用户裁决：不改动（有意决策，非遗漏）**。`from bmmpy import md5_string` 永久 `ImportError` 是契约 | 不要提"补 re-export 改善 API"。要改必须先取得用户明确同意 |
| `replace_string_by_dict` 的顺序级联替换语义 | **用户裁决：不需要改**（`S-04`），测试只锁定当前真实行为 | 不要当 bug 修 |
| `docs/bmmpy.pth` | **用户裁决：保留** | 不要删 |
| `setuptools>=77,<85` 构建要求（本机只有 66.1.1，`--no-build-isolation` 会失败） | **用户裁决：不改** | 用默认构建隔离验证即可 |
| `bmminput.py` 的 CRLF 行尾 | **用户裁决：接受转 LF**，不设 `eol=crlf` 例外。CRLF 只是未收敛遗留，**不是要长期守护的目标** | 别为保 CRLF 去改 `.gitattributes` |
| 已冻结的遗留项（`SSRF` 重定向、`H-03`~`H-10`、`R-05/08/11~13`、`R-27`/`P-07` 注解、`P-03` 键名空格、`R-07`） | **用户裁决：不再继续修** | 只登记不实施；要动必须先问 |

### 4.2 待真机/Windows 取证（`docs/spec/issue-ledger.md` `TBD-01`~`TBD-10`）

**在结论明确前，相关代码路径的放宽一律不予采纳。** 典型：adb 是否支持 `--` 终止符、厂商序列号真实字符集、Windows 下 `O_EXCL` 对 junction 的行为、`host` 档不含 IPv6 字面量。

### 4.3 仍存在的真实风险（已登记，未授权修复）

- `OPEN-02`：协议白名单不校验 **30x 重定向后的目标** → SSRF 仍可达。
- `OPEN-05`：`adbCmd` 是完全开放直通口，合法序列号下 `adbCmd("shell rm -rf /data")` 照发。
- `KL-01`~`KL-05`：目录写权限要求、硬链接断开、`.part` 碰撞可被用作阻断、`HTTPError` 错误体不关闭、`bmminput` 命名空间收窄。
- **`NEWP-01`~`NEWP-14`（测试补强批次新发现）**，台账与逐条状态见 `docs/spec/issue-ledger.md`。**已修并经复验**：`NEWP-01/02/03`（`AC-07`）、`NEWP-07`（docstring + `doctest` 元测试）、`NEWP-09/10/11` 与 **`F-02`**（`AC-08`）。**有意不修**（用户未裁决，用例锁定现状）：`NEWP-04/05/06/08/12/14`。
  - **新登记的破坏点要留意**：`NEWP-13` —— `AC-07` 修复后，调用方原先的自救写法 `find_sub_dirs(glob.escape(path))` 因**双重转义**也失效了（现返回 `[]`）。修 bug 时**必须排查"现在能工作的那些 workaround"**，它们常因 bug 的形状而成立。
- **`NEWP-08` 提醒**：涉及 `@typechecked` 的断言**不得硬编码 `TypeError`**——本机 `typeguard==2.2.2` 抛 `TypeError`，而 pin 的 `>=4,<5` 抛 `TypeCheckError`（非 `TypeError` 子类）。稳健写法见 `tests/test_pure_helpers.py` 的 `_typecheck_exceptions()`。

## 5 提交前 checklist

```
[ ] 四道门禁 + compileall + wheel 全部贴了真实输出，且优于或等于 §2 基线
[ ] docs/spec/security-redlines.md 的 AST 扫描全部为 0（红线无违反）
[ ] 未新增异常类型；若新增，已写入 docs/spec/behavior-changes.md 的 AC-xx 并给出调用方自查项
[ ] 改动涉及的对外行为已同步 docs/spec/（行为有变化就必须改文档，否则不予合并）
[ ] python3 scripts/spec_guard.py 通过（无死链／悬空编号／数字漂移）
[ ] 新防护有对应测试；且做过变异注入证明"改坏会红"（四条硬要求见 docs/spec/review-process.md）
[ ] 无 # type: ignore / cast() / 生产码 assert 消错；无裸 except:
[ ] 无新临时文件、无 .part 残留、无 __pycache__ 进入 git status
[ ] 若改了 bmminput.py：用 --ignore-cr-at-eol 看真实 diff，且 CRLF/行尾处理符合 §4.1 裁决
[ ] commit 拆分合理（行尾规范化单独成 commit），message 说明"为什么+怎么验"
[ ] 未对 master 强推
```

## 6 AI 防错清单（本项目历史上真实踩过的坑）

1. **别数关键字**。用 `ast`。历史上 6 次误判全来自 grep 计数：`"ansi"`／`"MacOS"`／`beartype` 只在注释里；`os.system` 在 docstring 里；`with` 计数命中的是写盘的 `os.fdopen`，误判 `urlopen` 已受管理。
2. **脚本报红/报绿先怀疑脚本**。自查：正则是否失配、`eval` 里有没有漏实例前缀导致 `NameError` 被吞、谓词参数签名对不对、桩对象是否支持被测代码用到的协议（加 `with` 后所有假响应都要有 `__enter__`/`__exit__`）。
3. **`/tmp` 副本实验必须自证测的是副本**（`docs/spec/review-process.md`）：`~/.local/.../bmmpy.pth` 把真实仓库永久挂进 `sys.path`，副本缺 `__init__.py` 就静默回落原件，改的是副本、测的是原件。
4. **别凭记忆描述旧行为**。`git show HEAD:<path>` 导出到 `/tmp` 并排跑。有次任务书里的"原行为是静默返回 `None`"是错的（实际抛 `URLError`），照此实现直接把显式失败改成了静默失败。
5. **别在并行任务写文件时测门禁**，会读到中间态；`black` 只在最后统一跑一次。**`black` 自评 7 次全部不可靠**，必须实跑。
6. **不要为了数字归零而放宽检查**（加 `ignore_missing_imports`、调低 `line-length`、删用例、标 `xfail`）。"先修再挂"不等于"把计数器清零"。
7. **不要执行 `adb`、不要连设备、不要发真实外网请求**。验证一律用 argv／`subprocess`／`urlopen` 桩捕获 + 回环地址。
8. **注释里写"与原实现保持一致"必须实测证实**（历史上 7 处此类表述有 5 处不实）。
9. **新防护没有能翻红的测试 = 防护不存在**。加完代码要回答"谁在守它，改坏了谁会红"。**没被变异验证过的用例等于没测**——本会话就抓到过一条"假通过"用例：取样时把最内层目录当成父目录传入，等于拿空目录断言"查不到"，断言不成立却恰好绿，只有变异注入能让它现形。
9. **`R15` 的判据是可观测性，不是返回值形态**。返回 `[]`／`None` 本身不违规，违规的是"失败态与成功态无法区分"。别把它当"禁止返回空容器"来读（`AC-08` 就是合规示例）。
10. **区分"跨平台符号"与"平台专属符号"**：`ctypes.Structure`／`byref`／`c_ulong` 跨平台可用，只有 `windll` 和 pywin32 需要惰性导入——过度延迟会让非 Windows 连结构定义都失败。
