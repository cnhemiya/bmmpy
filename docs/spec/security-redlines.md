# 开发红线（安全）

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`SPEC.md` §4｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 4 开发红线（**安全**，违反即不予合并）

每条附**验证方法**。红线由真实事故固化，不是偏好。

| # | 红线 | 事故来源 | 怎么验 |
| :-- | :-- | :-- | :-- |
| **R1** | 禁止 `os.system`／`os.popen`／`os.startfile`／`subprocess.Popen` | `bmmfile.exec_cmd_in_files` 曾用 `os.system(cmd+'"'+f+'"')`，实测 `unzip "x"; touch PWNED; ""` **真实创建文件** | 见下方 §4.1 AST 扫描，必须 **0** |
| **R2** | 禁止 `shell=True` | 同上；改 `shell=False`+argv 后，"本机任意命令执行"降级为至多"参数注入" | `subprocess.run` 的 `shell=True` 关键字实参数，必须 **0** |
| **R3** | 外部数据（路径、包名、坐标、文本、序列号）**永不拼接进命令字符串**，必须是独立 argv 元素或经安全转义后嵌入 | `shlex.split` 会把 `shlex.quote` 的引号**剥掉**——设备命令必须作为**单个 argv** 传递，预 split 会让设备侧注入复活 | `adbutils` 分两条通路：本机 adb 通路可 `shlex.split`；设备 shell 通路绝不可 |
| **R4** | 全库子进程执行出口**唯一**（`adbutils` 的 `__run`） | 分散出口意味着漏审面 | AST 统计 `subprocess.run` 出现次数与所属函数 |
| **R5** | 写目标文件必须**原子落盘**：先取数 → 同目录临时文件（`O_CREAT\|O_EXCL`）→ **写入任何字节之前**收紧权限 → 写 → `flush` → `fsync` → `os.replace` | 原地写导致网络失败时目标已被截成 **0 字节**（实测 HEAD 11/11 条失败路径全清零） | 用例断言"失败后目标文件逐字节不变"+ `.part` 零残留 |
| **R6** | 临时文件**必须先 `fchmod` 后写数据** | 先写后置权限留下"内容完整、权限 `0644`"窗口（CWE-377／CWE-276），覆盖 `0600` 文件时同机用户可读 | 采样 `fsync`／`os.replace` 时刻权限，`size>0` 时不得含 group/other 读位 |
| **R7** | **不得跟随符号链接写目标**；临时路径碰撞时**不得删除他人文件** | 原实现 `open("wb+")` 跟随链接 = **任意路径文件覆盖原语**（CWE-59／CWE-61）；无 `O_EXCL` 时预埋 `.part` 符号链接可被写穿 | 符号链接用例：`victim` 完好、链接被替换而非写穿；碰撞时抛 `FileExistsError` 且不删别人文件 |
| **R8** | 网络请求必须过**协议白名单**，用 `urlsplit().scheme.lower()` 判定，**禁止前缀匹配**；判定必须在发请求之前 | `file://` 可读本机任意文件（实测落盘 7 字节）；`startswith("http")` 会放行 `httpse://`、`httpx://` | 断言拒绝形态下 `urlopen` 调用数 **0**；必须含"伪前缀"用例族 |
| **R9** | 重定向后的目标不在白名单内时视为**已知未收口风险**，须按 `OPEN-02` 处理，不得当作已防护 | 30x 跳内网元数据地址（`169.254.169.254`）仍可达 | 见 `issue-ledger.md` `OPEN-02` |
| **R10** | 平台专属依赖（`ctypes.windll`、`pywin32`）**必须惰性导入**，模块导入本身不得依赖平台 | `bmminput` 顶层导入导致非 Windows 上 `import` 必崩（Linux 的 `ctypes` 不导出 `windll`） | AST 统计模块顶层 win32 导入数必须 **0**；非 Windows 下 `import` 成功、调用才抛 `ImportError` |
| **R11** | 惰性化时须区分可得性：跨平台符号（`ctypes.Structure`/`byref`/`c_ulong`）**不得**一并延迟 | 过度延迟会让非 Windows 上连结构定义都失败 | 用例断言这些名字仍可直接使用 |
| **R12** | 每个子进程调用**必须有超时**，且不得被调用方参数撤销 | `timeout=None` 曾可一键撤销全部超时防护 | `timeout` setter 须拒绝 `None`/`0`/负/`inf`/`nan`/`bool`/非数值并保留旧值；任何路径不给 `subprocess.run` 传 `None` |
| **R13** | 日志**必须脱敏**：`sendText` 明文、URL token、设备序列号不得落原文（只留长度与类型） | 直通口曾把明文载荷写进日志 | 捕获日志断言不含原样载荷 |
| **R14** | 前导 `-` 必须按参数语义拒绝（`shlex.quote` **不**保护 `-`） | `installApp("-g")` → `adb install -g` **静默授予全部运行时权限** | 参数注入逐位轮换用例 + argv 形状断言 |
| **R15** | 不得把已有异常改成**静默**失败。判据是**可观测性**，不是返回值形态：失败若能被调用方检出（`last_stderr` 留痕／`last_returncode`／明确区别于成功态的空容器 + 留痕），则返回 `None`／`[]` **允许**；若失败态与成功态**无法区分**，则**禁止** | 曾在错误前提下把"抛 `URLError`"改成静默 `None`，方向正好相反。**反面教训**：本条若按"返回值是不是 `None`/`[]`"字面执行，会把 `AC-08`（解析失败返回 `[]` + `<解析失败>` 留痕）也误判为违规——那是正确的修复 | 与基线版本逐路径对照异常类型须逐字一致；若刻意改变，必须在 `behavior-changes.md` 登记 `AC-xx`，且失败态有可检出的留痕出口 |
| **R16** | 注释／docstring **不得声称"与原实现保持一致"除非实测证实** | 复核发现 7 处此类表述，其中 5 处不实（含 `shell()` 的 `>` 实为本机 sh 执行） | 出现该措辞时必须附实测数据；否则删除该措辞 |

### 4.1 红线 AST 扫描（可复制执行）

```bash
python3 - <<'PY'
import ast, glob
fs = sorted(glob.glob("bmmpy/**/*.py", recursive=True))
def scan(label, pred):
    h = []
    for f in fs:
        for x in ast.walk(ast.parse(open(f, encoding="utf-8").read())):
            if pred(x):
                h.append(f"{f}:{getattr(x,'lineno','?')}")
    print(f"  {label:<34} {len(h)} {'OK' if not h else 'VIOLATION ' + ', '.join(h[:3])}")
# R1
scan("R1 os.system/popen/Popen", lambda x: isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute)
     and ((isinstance(x.func.value, ast.Name) and x.func.value.id == "os"
           and x.func.attr in ("system", "popen", "startfile")) or x.func.attr == "Popen"))
# R2
scan("R2 shell=True 实参", lambda x: isinstance(x, ast.Call)
     and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in x.keywords))
# 裸 except（§2.5）
scan("§2 裸 except:", lambda x: isinstance(x, ast.ExceptHandler) and x.type is None)
# R10
bi = ast.parse(open("bmmpy/bmminput.py", encoding="utf-8").read())
top = [n.lineno for n in bi.body if isinstance(n, (ast.Import, ast.ImportFrom))
       and "win32" in ast.unparse(n) or (isinstance(n, ast.ImportFrom)
       and any(a.name == "windll" for a in n.names))]
print(f"  {'R10 bmminput 顶层 win32 导入':<34} {len(top)} {'OK' if not top else 'VIOLATION ' + str(top)}")
# R8：urlopen 必须全在 with 上下文里
bh = ast.parse(open("bmmpy/bmmhttp.py", encoding="utf-8").read())
inctx = {id(it.context_expr) for w in ast.walk(bh) if isinstance(w, ast.With)
         for it in w.items if isinstance(it.context_expr, ast.Call)}
bare = [x.lineno for x in ast.walk(bh) if isinstance(x, ast.Call)
        and isinstance(x.func, ast.Attribute) and x.func.attr == "urlopen" and id(x) not in inctx]
print(f"  {'R8/OPEN-01 urlopen 裸调用':<34} {len(bare)} {'OK' if not bare else 'VIOLATION ' + str(bare)}")
PY
```

**当前基线：以上全部为 0。**

> **为什么必须用 AST 而不是 `grep`**：本会话有 **6 次**关键词计数造成误判——`"ansi"`／`"MacOS"`／`beartype` 只存在于注释；`os.system` 出现在 docstring；`with` 计数误判 `urlopen` 已受管理（实际命中的是写盘的 `os.fdopen`）。**凡数关键字得出的安全结论，必须过 AST 复核。**
