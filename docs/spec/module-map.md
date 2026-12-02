# 模块规模、覆盖率与测试映射

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`SPEC.md` §7｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 7 附录：模块规模、覆盖率与测试映射（实测）

| 源文件 | 行数 | 覆盖率 | 对应测试文件 | 用例数 |
| :-- | --: | --: | :-- | --: |
| `bmmpy/adbhelper/adbutils.py` | 1248 | **97%** | `test_adbutils_security.py`／`test_adbutils_business.py` | 689 + 46 |
| `bmmpy/bmmhttp.py` | 429 | **97%** | `test_bmmhttp_security.py` | 265 |
| `bmmpy/bmmfile.py` | 506 | **97%** | `test_bmmfile_security.py`／`test_bmmfile.py`／`test_bmmfile_paths.py` | 55 + 16 + 79 |
| `bmmpy/bmminput.py` | 396 | **90%** | `test_bmminput_safety.py` | 53 |
| `bmmpy/bmmstring.py` | 62 | **100%** | `test_pure_helpers.py` | 共 67（三模块合计） |
| `bmmpy/bmmhash.py` | 38 | **100%** | `test_pure_helpers.py` | ↑ |
| `bmmpy/bmmdatetime.py` | 23 | **100%** | `test_pure_helpers.py` | ↑ |
| `bmmpy/bmmimage.py` | 236 | 0% | **有意不测**：本机 `opencv-python` 未安装，假 `cv2` 注入只能测到桩的行为 | 0 |
| `bmmpy/adbhelper/keycode.py` | 94 | 0% | **有意不测**：92 语句全为常量赋值、0 个函数，测试只会镜像常量值 | 0 |
| `bmmpy/__init__.py`、`bmmpy/adbhelper/__init__.py` | 0 / 0 | — | **裁决保持 0 字节**（见 `issue-ledger.md` `OPEN-04`） | — |
| **合计** | — | **总 83%** | **9 个测试文件**（含 `conftest.py`） | **1270** |

> 用例数逐行相加即为 1270，与 `pytest tests/ --collect-only -q` 一致——两者对不上时说明有文件漏跑或被 deselect，须查明再提交。
>
> **覆盖率不是目标**：两个 0% 模块是**主动决定不测**的，理由写在这里而不是靠覆盖率去"补齐"。为凑数字而写的镜像测试，只会让下一个人以为那里被守住了。
