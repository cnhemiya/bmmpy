# 对外行为契约与兼容性基线

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`BEHAVIOR.md` §2、§3、§7｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 1 目的与范围

记录 `bmmpy` 在安全修复后**对外可观察的行为契约**、**已接受的对外行为变更**与**已知限制**——即"调用方升级后必须知道什么"。本文不重复描述正常功能，只描述**边界、差异与坑**。

每条结论均附可复现的实测数据；不依赖任何外部文档。

- **适用范围**：`bmmpy.bmmfile`、`bmmpy.bmmhttp`、`bmmpy.adbhelper.adbutils`、`bmmpy.bmminput`
- **验证环境**：Python 3.11.2 / Linux / 非 root / 无 adb 设备 / 无 Windows。凡标注「待真机确认」者，在 Linux 上无法取证。

---

## 2 术语

| 术语 | 含义 |
| :-- | :-- |
| 静默失败 | 操作未成功，但调用方无法从返回值、异常或任何可观测出口得知 |
| 可观测出口 | 调用方可读取以判断成败的字段或函数（如 `last_returncode`、`get_last_exec_status()`） |
| fail-closed | 遇到可疑/畸形输入时**拒绝执行**，而非降级执行 |
| 原子落盘 | 目标文件要么保持原内容不变、要么变为完整的新内容，不存在中间态 |

## 3 对外行为契约

新增代码必须遵守，修改既有代码不得违反。

### C-01 失败必须可观测，但不得凭空新增异常

原行为静默的接口，保持不抛异常、**改提供可观测出口**；原行为抛异常的接口，**必须继续抛出同类型异常**——禁止把显式失败改成静默返回。

| 模块 | 可观测出口 | 失败时是否抛异常 |
| :-- | :-- | :-- |
| `adbhelper.adbutils.AdbUtils` | `last_returncode` / `last_stderr` / `device_blocked` | 否。返回 `str`／`None`；`screenResolution`／`deviceList` 等返回 `list`，解析失败返回 `[]` 并以 `<解析失败>` 留痕（`AC-08`） |
| `bmmfile.exec_cmd_in_files` | `get_last_exec_status()` → `ExecStatus` | 否 |
| `bmmhttp.download_data` / `get_data_by_re` | `last_error`（补充诊断，**非**判据） | **是**（与原实现同类型） |

> 判据优先级：**异常 > 返回值 > 可观测快照**。`last_error` / `last_stderr` 仅用于诊断，不可作为成败判据——`last_error` 在「成功但降级」（见 `AC-05`）时也非 `None`。

### C-02 外部数据永不参与命令字符串拼接

所有子进程调用统一为 `shell=False` + argv 列表；调用方传入的数据（文件路径、包名、坐标、文本、设备序列号）必须是**独立的 argv 元素**，或被安全转义后嵌入。全库仅保留**一个**子进程执行出口（`adbutils` 内的 `__run`），由 AST 级测试持续锁死。

### C-03 可疑输入 fail-closed，且拒绝必须可见

畸形/可疑输入一律**拒绝发出请求**，并通过 `last_stderr` 以固定前缀 `<未发出请求>` 留痕，同时写 WARNING 日志。

**日志脱敏是硬要求**：`sendText` 明文、URL token、设备序列号等调用方载荷**不得出现在日志中**（实测形态 `e***<len=13>`、`<cmd:? len=16>`、`<arg:len=13>`，只保留长度与类型）。`last_stderr` 保留子进程 stderr 原文（诊断必需），但日志路径会对序列号做掩码。

## 7 兼容性基线

**裁决**：`adbhelper.adbutils.AdbUtils` 保持**对外 API 完全兼容**——方法名、参数签名、返回类型（`str`）不得变；非零退出码不得改为抛异常。

对基线版本的 41 个公有成员做快照比对：**0 丢失 / 0 签名变化**；新增 4 个成员均为 property（3 只读、1 可写）：

| 新增成员 | 读写性 | 类型 | 用途 |
| :-- | :-- | :-- | :-- |
| `last_returncode` | 只读 | `int \| None` | 最近一次子进程退出码；`None` 表示**根本没执行**（超时/拒绝/启动失败） |
| `last_stderr` | 只读 | `str` | 最近一次 stderr 或拒绝原因（含 `<未发出请求>` 前缀） |
| `device_blocked` | 只读 | `bool` | 设备序列号被判定为可疑（`fset is None`） |
| `timeout` | **可写**（setter 带校验） | `float \| None` | 超时覆盖值；`None` 表示**各命令档位默认值，不是无限等待** |

> `timeout` 的 setter 是**防护性接口，不是逃生舱**：写入 `None`/`0`/负数/`inf`/`nan`/`bool`/非数值时**拒绝生效并保留旧值**，同时留 WARNING 与 `last_stderr` 痕迹；**任何路径都不会给 `subprocess.run` 传 `None`**，无法用它撤销超时防护。合法档位 `DEFAULT_TIMEOUT=30` / `MEDIUM_TIMEOUT=120` / `LONG_TIMEOUT=300` 秒；长任务实际超时取 `max(档位下限, 覆盖值)`——上调全局放宽，下调只影响默认档。

### 7.1 `adbDeviceID` 的**值层面**差异（签名相同，读回值不同）

| 写入值 | 原实现读回 | 现在读回 |
| :-- | :-- | :-- |
| `u.adbDeviceID = "emulator-5554"` | `emulator-5554` | `-s emulator-5554` |
| `u.adbDeviceID = None` | `None` | `""` |
| `u.adbDeviceID = "   "` | `"   "` | `""` |
| `AdbUtils(adb_device_id="emulator-5554")` | `-s emulator-5554` | `-s emulator-5554`（**与原实现相同**） |

> 根因：原实现自相矛盾——构造函数用 `"-s %s" % adb_device_id` **加前缀**，setter **直接赋值不加前缀**，同一属性两条路径两种语义。现统一为一条路径，代价是 setter 路径读回值改变。这是**有意修复，不是回归**。

> **可观测性告警**：`adbDeviceID` 返回值**无法区分**"未设置"与"被判可疑"（两者同为 `""`）。判断必须用 `device_blocked`：
> ```python
> if u.device_blocked:          # 序列号被判可疑，所有设备命令已被拒绝
>     ...
> elif u.adbDeviceID == "":     # 真正的"未设置设备"，命令会发往默认设备
>     ...
> ```

### 7.2 主机级命令白名单的匹配粒度

序列号被判可疑时，闸门不止校验**命令词**，还校验 **argv 形状**（`_HOST_ARG_SHAPES` 表驱动：`none` / `arg:<kind>` / `optional:<kind>` / `flag:<旗标>`）。因此 `adbCmd("devices -s OTHER shell x")`、`adbCmd("devices\nshell rm -rf /")` 一类"命令词合法但夹带多余 token"的形态被拒绝，而 `devices -l`、`connect host:port`、`keygen <路径>`、`disconnect` 等合法用法仍放行。**未登记的 arity 一律 fail-closed。**
