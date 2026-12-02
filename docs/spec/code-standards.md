# 代码规范与设计约束

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`SPEC.md` §2、§3｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 2 代码规范

1. **PEP 8 为基线**，行长 **100**（`black line-length = 100`）。
2. `flake8` **不读 `pyproject.toml`**，本仓库也无 `.flake8`／`setup.cfg`。参数**必须写在命令行**：
   ```bash
   python3 -m flake8 --max-line-length=100 --extend-ignore=E203,W503 bmmpy tests scripts
   ```
   口径**必须含 `tests`**。写进 `[tool.flake8]` 是死配置，只会误导后人。
3. **完整类型注解**（PEP 585 内建泛型：`list[str]`、`dict[str, str]`，不用 `typing.List`）。现存技术债：`adbutils` 47 个方法、`bmminput` 9 个函数无注解（`TBD`／`R-27`／`P-07`）——**新增代码必须全注解**，不得以"存量也没有"为由免注解。
4. **Docstring 用 Google 风格、中文**。含 `Args`／`Returns`／`Raises`。
5. **禁止裸 `except:`**；禁止用 `except Exception` 吞掉不该吞的异常。当前基线：全仓裸 `except:` **0**、`bmminput.py` 的 `except Exception` **0**。
6. **禁止用 `# type: ignore`、`typing.cast()`、生产代码里的 `assert` 来消除静态检查错误**。要消错就改代码；确属存根缺失的，按 §1.4 的 CI 口径挂 `types-pywin32`。
7. **行尾**：`.gitattributes` 已定 `* text=auto eol=lf`。`bmmpy/bmminput.py` 与 `README.md` 的 **index 侧仍是 CRLF**，属未收敛遗留；已裁决**接受转 LF**，不设 `eol=crlf` 例外（见 §5.2）。
8. `mypy` 已固定 `platform = "win32"`（`pyproject.toml` `[tool.mypy]`）。**新增 Linux 专用分支代码时注意**：该设置下 `if sys.platform == "linux"` 分支、`fcntl`、`termios` 等会被按 Windows 视角检查。原因与实测对照见 `pyproject.toml` 的 `[tool.mypy]` 注释。

## 3 约束（设计层面必须遵守）

1. **对外 API 兼容基线**：`adbhelper.adbutils.AdbUtils` 的方法名、参数签名、返回类型（`str`）不得变；非零退出码不得改为抛异常。基线 41 个公有成员，现 0 丢失／0 签名变化。新增成员只能是 property（现有 4 个：3 只读 + `timeout` 可写带校验）。
2. **禁止凭空新增异常类型**。若必须新增（如 `ValueError` 拦协议），属于**对外行为变更**，须：① 写入 `behavior-changes.md` 的 `AC-xx`；② 显式报备调用方自查项（例：`URLError ⊂ OSError`，与 `ValueError` 无继承关系，旧 `except urllib.error.URLError` 会漏接）。
3. **失败必须可观测**（`behavior-contracts.md` `C-01`）：判据优先级 **异常 > 返回值 > 可观测快照**；`last_error`／`last_stderr` 只作诊断，**不可**作成败判据。
4. **可疑输入一律 fail-closed**，并留可见痕迹（`<未发出请求>` 前缀 + WARNING 日志）。**不得**降级为"少带一个参数继续执行"。
5. **未登记即拒绝**：白名单／形状表一类结构，未登记项默认不可用（arity 未登记一律 fail-closed）。放宽必须有权威来源（本机包、man page、上游文档），**不得凭记忆**。
6. **待真机确认的条目，在结论明确前一律不予放宽**（`issue-ledger.md` `TBD-01`~`TBD-10`）。
