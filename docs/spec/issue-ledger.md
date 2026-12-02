# 问题台账：未收口项、测试补强新发现、待真机确认

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`BEHAVIOR.md` §6、§8｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 6 尚未收口的安全项

已识别并实测确认、**未授权修复**。修复前应视为现存约束。

| 编号 | 位置 | 问题 | 影响 | 临时缓解 |
| :-- | :-- | :-- | :-- | :-- |
| OPEN-02 | `bmmhttp.py` | 协议白名单只校验**请求 URL**，不校验 30x 重定向后的目标 | `http://外网 → http://169.254.169.254/` 这类内网跳转仍可达（SSRF） | 下载 URL 必须来自可信配置，不接受终端用户输入 |
| OPEN-04 | `bmmpy/__init__.py`、`bmmpy/adbhelper/__init__.py` | 两文件均 0 字节 | **用户裁决：不改动（有意决策，非遗漏）**。`from bmmpy import md5_string` 永久 `ImportError`；`dir(bmmpy)` 公共名为 0 | 显式 `from bmmpy.bmmhash import md5_string` |
| OPEN-05 | `adbhelper/adbutils.py` | `adbCmd` 是完全开放的直通口：合法序列号下 `adbCmd("shell rm -rf /data")` 照常发出 | 本库不阻止对设备的破坏性操作（既有设计保留） | 勿将设备序列号与本库暴露给不可信调用方 |

> 依据维护规约（见 [`SPEC.md`](../../SPEC.md) §5.3）：**条目一经写入不得删除**。已修复的改为标注状态并保留，让调用方能追溯"当年封掉了什么"。

| OPEN-01 | `bmmhttp.py` | 响应对象与底层 fd 未受管理（`urlopen` 裸调用） | ✅ **已修**（2026-12-03）：`urlopen` 已置于 `with` 内；AST 复扫"裸 `urlopen` 调用"为 0。残留边界见 `KL-04` | 无需处理 |
| OPEN-03 | `bmminput.py` | 非 Windows 平台 `import bmmpy.bmminput` 即失败（顶层导入 `win32api`） | ✅ **已修**（2026-12-03）：改惰性导入（`_require_win32()` 唯一入口），非 Windows 可导入、调用才抛中文 `ImportError`。残留边界见 `KL-05` | 无需处理 |

### 6.1 测试补强批次（2026-12-03）新发现，**尚未裁决**

以下条目由此前**零覆盖**代码补测时暴露，负责人已逐条独立复现确证。当前**全部未修**，且不在先前冻结的遗留清单内（属新发现），是否处理须维护者裁决。每条均已有用例锁定现状。

| 编号 | 位置 | 现象（实测） | 类别 |
| :-- | :-- | :-- | :-- |
| `NEWP-01` | `bmmfile.find_sub_dirs` | 目录名含 `[` `]` 时枚举结果为**空**：`find_sub_dirs("<沙箱>/[test]")` → `[]`，而同入参加 `glob.escape()` 后返回 `['[test]/kid']` | 正确性 |
| `NEWP-02` | `bmmfile.find_sub_dirs` | **越权枚举**（比 `NEWP-01` 危险）：并存 `a*b/kid`、`axxb/kid`、`ayyb/kid` 时，`find_sub_dirs("<沙箱>/a*b")` 返回**全部 3 个** `kid`；`q?x` 与 `qXx`／`qYx` 同样互相污染。调用方以为只处理指定目录，实际多给了兄弟目录内容 | **安全** |
| `NEWP-03` | `bmmfile.find_sub_dirs` | 入参语义与同模块 `find_files`（期望 glob 模式）**相反**（本函数期望目录）：传 `"<沙箱>/*"` 会**静默下探一层**返回孙子目录 `['sub1/grandkid']`，不报错 | 一致性 |
| `NEWP-04` | `bmmfile` | 隐藏条目行为不一致：`find_sub_dirs` 走 glob，**漏掉** `.` 开头目录；`get_file_list` 走 `os.listdir`/`os.walk`，**会**收隐藏文件及隐藏目录内文件 | 一致性 |
| `NEWP-05` | `bmmfile.get_file_list` | 同一函数两分支行为分裂：入参是文件时 `recursive=True` 静默返回 `[]`，`recursive=False` 抛 `NotADirectoryError` | 一致性 |
| `NEWP-06` | `bmmfile` | `find_sub_dirs`／`get_file_list` 返回**顺序不保证**（实测 `!= sorted(同调用)`）。所有用例已改为排序／集合比较 | 契约缺口 |
| `NEWP-07` | `bmmhash.md5_string` | **docstring 示例值是错的**：声称 `md5_string("hello")` = `5d41402abc4b2a76b9719d911017c593`，实测与 `hashlib.md5(b"hello")` 均为 `…c592`（末位差 1）。已有用例反向断言 `!= …c593`，防止有人照 docstring 改代码 | **文档错误** |
| `NEWP-08` | `bmmstring.str2int_list` | docstring 承诺 `Raises TypeError（输入不是字符串）`，成立与否**取决于 typeguard 版本**：本机 `2.2.2` 抛 `TypeError`（承诺成立）；在 `pyproject.toml` 声明的 `>=4,<5` 下抛 `TypeCheckError`，**该类不是 `TypeError` 子类**（承诺不成立） | 文档与依赖声明不一致 |
| `NEWP-09` | `adbutils.screenResolution` | **静默返回垃圾值**（比抛异常更糟）：解析器要求行内含 `(`，若真机按 Android `Point.toString()` 惯例输出 `Point{1080, 2340}`，实测返回 `['  mStableDisplaySize: Point{1080', '2340}']` 且**不报错**。真实输出格式属真机取证（见 `TBD`） | 正确性 |
| `NEWP-10` | `adbutils.screenResolution` | `)` 前带空格时高度为**空串**：`(1080, 2340 )` → `['1080', '']`，静默 | 正确性 |
| `NEWP-11` | `adbutils.screenResolution` | **安全与承诺的交叉点**：序列号被判可疑时 `shell()` 被降级为空串（安全侧正确、一个字节都没发出），但 `screenResolution()` 随即抛 `IndexError`——"配置被污染"以未捕获异常暴露，与 `__run` docstring 的「绝不把新异常抛给调用方」承诺冲突 | 契约冲突 |
| `NEWP-13` | `bmmfile.find_sub_dirs` | **`AC-07` 的次生破坏点**：调用方自救写法 `find_sub_dirs(glob.escape(path))` 因双重转义现在返回 `[]`（此前可正常工作）。已有用例锁定实测行为 | **对外行为变更** |
| `NEWP-14` | `bmmfile.find_sub_dirs` | 入参为空串时 `find_sub_dirs("")` → `glob("/*")`，实测返回**当前工作目录的兄弟集合**（沙箱下 22 项）而非 `[]`。修复前后一致，**非本批引入** | 正确性 |
| `NEWP-12` | `adbutils.deviceList` | 行分隔符与实际输出不匹配时，状态字段残留 `\r`（Linux 上遇 CRLF 输出）。现状已锁定 | 正确性 |

**已知缺陷的现状锁定用例**（非新增缺陷，修复时须同步改写用例）：`screenResolution` 在"无匹配行"时于 `adbutils.py:1127` 抛 `IndexError`、在"无逗号"时于 `:1131` 抛 `IndexError`——即 `F-02`，两处崩溃点各由行号断言分别守卫，不可互相顶替。

**编号映射**（发现时的原编号 → 本表权威编号；测试文件内仍沿用原编号，不改以免制造 churn）。
**注意：下表"修复中"仅表示已授权并派工，尚未验证；只有负责人复验通过后才会改为"已修"。**

| 测试文件内编号 | 出处 | 本表编号 | 状态（截至本文档最后一次更新） |
| :-- | :-- | :-- | :-- |
| `PF-01`／`PF-02` | `tests/test_bmmfile_paths.py` | `NEWP-01`／`NEWP-02` | **✅ 已修并复验**（`AC-07`）：`[test]`→`['[test]/kid']`；`a*b`→仅 `['a*b/kid']`，兄弟目录已排除 |
| `PF-03` | `tests/test_bmmfile_paths.py` | `NEWP-03` | **✅ 已修并复验**（随 `AC-07`）：模式入参现返回 `[]`，用例已反转为正向断言 |
| `PF-04`／`PF-05`／`PF-06` | `tests/test_bmmfile_paths.py` | `NEWP-04`／`NEWP-05`／`NEWP-06` | 未修（用户未裁决，**有意保留**，用例锁定现状） |
| `PH-01` | `tests/test_pure_helpers.py` | `NEWP-07` | **✅ 已修并经负责人复验**：docstring 按实测值修正；原"断言返回值≠文档错值"的用例已升级为 `test_docstring_examples_are_reproducible`（`doctest` 执行全部示例，防同类错误复发） |
| `PH-02` | `tests/test_pure_helpers.py` | `NEWP-08` | 未修（文档与依赖声明不一致；用例已按 typeguard 两版本稳健写法处理） |
| `PH-03` | `tests/test_pure_helpers.py` | 环境问题，非代码缺陷 | 见 `开发规范`（见 [`SPEC.md`](../../SPEC.md) 编号映射）§1.3② |
| `PH-04` | `tests/test_pure_helpers.py` | 观察项，不可达路径 | **有意不建用例**（写了等于测 glibc） |
| `F-02-NEW-1`／`F-02-NEW-2` | `tests/test_adbutils_business.py` | `NEWP-09`／`NEWP-10` | **✅ 已修并复验**（`AC-08`）：大括号与 `)` 前空格均返回 `[]` + `<解析失败>` 留痕 |
| `F-02-NEW-3` | `tests/test_adbutils_business.py` | `NEWP-11` | **✅ 已修并复验**（随 `AC-08`）：返回 `[]`，且 `<未发出请求>` 痕迹不被覆盖 |
| `deviceList \r` | `tests/test_adbutils_business.py` | `NEWP-12` | 未修（用户未裁决，现状锁定） |

**本轮明确不测及理由**：`adbhelper/keycode.py`（92 语句全为常量赋值、0 个函数，任何测试都只是镜像常量值，属无意义断言）；`bmmimage.py`（本机 `opencv-python` 未安装，用假 `cv2` 注入只能测到桩的行为）。覆盖率数字不是目标本身。

## 8 待真机确认事项

判定依赖 Windows、真实 adb 设备或厂商序列号样本，Linux 无法取证。**在结论明确前，相关代码路径的放宽一律不予采纳。**

| 编号 | 事项 | 当前保守处置 |
| :-- | :-- | :-- |
| TBD-01 | adb 各子命令是否支持 `--` 选项终止符（决定选项注入能否放宽为 `--` 方案） | 按参数语义拒绝前导 `-`，不依赖 adb 版本行为 |
| TBD-02 | 真实厂商设备序列号的字符集范围（现白名单 `^(?!-)[A-Za-z0-9._:-]{1,128}$`） | 白名单外一律判可疑并**拒绝发出**，不降级为"不带 `-s` 继续发" |
| TBD-03 | 新版 Android adb 是否新增主机级命令 | 白名单取本机 Debian `adb 1:29.0.6-28` 的 `cmds_not_need_device` 与 man page 交集，宁缺勿滥 |
| TBD-04 | Windows 下剪贴板真实行为（`GetClipboardData` 无文本时抛异常还是返回 `None`） | 未添加返回类型注解，避免写下与运行事实相反的注解 |
| TBD-05 | Windows 下 `exec_cmd_in_files` 的反斜杠路径拆分正确性（`shlex.split(posix=False)`） | 平台分支已实现，未经真机验证 |
| TBD-06 | `OpenClipboard` 的有界重试与退避 | 未实现（属行为变更，需新增常量与异常语义） |
| TBD-07 | Windows 下 `O_EXCL` 对 junction / symlink 的行为；`hasattr(os, "fchmod")` 为假时按路径 `os.chmod` 的回退分支是否存在"创建与 chmod 之间被换成符号链接"的错位窗口 | 回退分支保持"先收紧后写"时序；Windows 无 POSIX other-readable 位，风险不同。该分支在 Linux 上不可达，本机无法实测 |
| TBD-08 | 权限兜底是否应**显式禁止**继承 setuid / setgid / sticky（现随继承结果原样保留，未纳入兜底判定，亦无用例锁死）。实测 `4755` 类目标在新旧实现下结果同为 `0755`（内核在 write 时清除 setuid），**无提权**，但这是内核行为而非本库保证 | 保留现状，不加用例。禁止继承特殊位属新决策，需产品侧确认 |
| TBD-09 | `connect` / `disconnect` 的 `host` 档字符集 `[A-Za-z0-9._:+-]` **不含 IPv6 字面量**（`[::1]:5555`、带 `%zone` 会被判不合法而拒发） | fail-closed。真机常用 IPv6 直连则需扩档 |
| TBD-10 | 真实 adb 是否把主机级子命令之后的 `-s` 解析为全局选项（决定 `argv 形状` 收紧是必要防御还是纵深冗余） | 已按"必要"实现并收紧。**取证命令**（需有 adb 的环境，建议指向测试机）：`adb devices -s <serial> shell id`、`adb version -s <serial> shell id`——若 adb 报 `unknown option`／参数错误并退出，则属纵深冗余；若真连上 `<serial>` 执行了 `shell id`，则收紧属**必要** |
