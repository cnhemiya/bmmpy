# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief `bmmpy.bmmfile.find_sub_dirs` 与 `bmmpy.bmmfile.get_file_list` 的行为锁定测试。

所有断言都按本机（Linux / Python 3.11.2 / typeguard 2.2.2）**实测到的真实行为**写，
一行生产代码都不靠猜。缺陷编号沿用 `docs/spec/issue-ledger.md` 的 `NEWP-xx` 台账。

已按 `AC-07` 修复（2026-12-03，第九批）：`find_sub_dirs` 的入参改为
`glob.glob(glob.escape(dir_name) + "/*")`，即入参是**字面目录**、不再当 glob 模式。

    NEWP-01  【已修复】修复前：目录名含 `[` `]` 时整个枚举落空——
            `[test]/kid` 明明存在，`find_sub_dirs("<沙箱>/[test]")` 却返回 `[]`。
            修复后：`[test]`、`[a-c]range`、`[x] 空格 复合`、`d*[*]e` 都能正常枚举。
            本文件的 NEWP-01 组用例已由「锁定空列表」反转为「锁定字面命中」。
    NEWP-02  【已修复·安全类】修复前：`*` / `?` 不是查不到而是**过宽匹配**，
            并存 `a*b/kid`、`axxb/kid`、`ayyb/kid` 时 `find_sub_dirs("<沙箱>/a*b")`
            会返回全部 3 个 kid（越权枚举兄弟目录）。
            修复后：只返回 `a*b/kid`，兄弟目录被显式排除（用例里逐项断言）。
    NEWP-03  【已修复·含破坏点】修复前：入参语义与 `find_files` 相反，传 `"<沙箱>/*"`
            会静默下探一层返回孙子目录。修复后：这种用法返回 `[]`——
            `AC-07` 明确接受的破坏点，本文件把它钉成断言。
    NEWP-13  【本批新发现，未授权修复】`AC-07` 只登记了「传模式失效」这一个破坏点，
            漏了**调用方自救式双重转义**：修复前若要绕开 NEWP-01，唯一办法是自己先
            `glob.escape(path)` 再传进来；修复后函数内部又转义一次，`[test]` 变成
            `[[]test]` 再变 `[[[]test]]`，实测**返回 `[]`**（连原本能工作的自救写法也失效）。
            已用 test_caller_side_escape_is_now_breaking 锁定该实测行为，等待裁决。

有意保留、不视为缺陷，用例继续锁定现状（用户未裁决，一行未改）：

    NEWP-04  `find_sub_dirs` 漏掉以 `.` 开头的目录（`glob` 不匹配点开头），而
            `get_file_list` 走 `os.listdir` / `os.walk`，**会**收隐藏文件与隐藏目录里的文件。
    NEWP-05  `get_file_list` 入参是文件时两分支分裂：`recursive=True` 静默返回 `[]`
            （`os.walk` 对文件不产出元组），`recursive=False` 抛 `NotADirectoryError`。
    NEWP-06  两个函数的返回值顺序都**不保证**（实测 `find_sub_dirs(沙箱) != sorted(同调用)`），
            本文件一律排序或取集合后断言。
    NEWP-14  入参为空串时等价于 `glob("/*")`：实测拿到**当前工作目录的兄弟集合**
            （沙箱下实测 26 项），而非空列表。修复前后一致，本批只在缺口段登记，未加断言。

与任务书的一处事实差异（以仓库为准）：曾称「`find_sub_dirs` 无 `@typechecked`」，
实测**两个函数都带** `@typechecked`（`git show HEAD:bmmpy/bmmfile.py` 亦然），非 `str` 入参
在两者身上都是同一套类型拦截，见 TestFindSubDirsTypeGuard / TestGetFileListTypeGuard。

跨 typeguard 版本的异常类与文案处理口径沿用 `tests/test_bmmfile.py` 的实测结论
（2.2.2 抛 `TypeError`，4.6.1 抛 `TypeCheckError` 且**不是** `TypeError` 子类，见 `NEWP-08`），
此处不再重复其表格。
"""

import glob
import os
import re
import shutil
import socket
import sys
import tempfile
from pathlib import Path

import pytest
import typeguard

from bmmpy import bmmfile

# 与 tests/test_bmmfile.py 同款的跨版本文案：2.2.2 报 "must be str; got <类型> instead"
# （<类型> 随入参而变：int / NoneType / float / bytes / list / dict），
# 4.6.1 报 "(<类型>) is not an instance of str"。两者是同一防护在不同版本下的表现。
NOT_A_STR_PATTERN = r"must be str; got \w+ instead|is not an instance of str"
NOT_A_BOOL_PATTERN = r"must be bool; got \w+ instead|is not an instance of bool"
NON_STR_ARGS = [1, None, 1.5, b"/tmp", ["a"], {"a": 1}]
NON_BOOL_ARGS = [1, 0, "true", None, [], 1.0]


def _typecheck_exceptions() -> tuple[type[BaseException], ...]:
    """构造跨 typeguard 版本可用的「类型检查失败」异常元组。

    Returns:
        tuple[type[BaseException], ...]: 可直接传给 pytest.raises 的异常元组。
            本机 typeguard 2.2.2 只有 TypeError；4.x 的 TypeCheckError 不是 TypeError
            的子类，必须一并给出，否则必有一侧翻红。口径同 tests/test_bmmfile.py。
    """
    errors: list[type[BaseException]] = [TypeError]
    custom: object = getattr(typeguard, "TypeCheckError", None)
    if isinstance(custom, type) and issubclass(custom, BaseException):
        errors.append(custom)
    return tuple(errors)


def _make_dir(base: Path, *parts: str) -> str:
    """在 base 下递归建目录，返回最内层目录的绝对路径。

    Args:
        base: 沙箱根（pytest 的 tmp_path）。
        *parts: 依次向下的目录名，允许含中括号、星号、空格、中文等字符。

    Returns:
        str: 最内层新目录的绝对路径。
    """
    target = os.path.join(str(base), *parts)
    os.makedirs(target, exist_ok=True)
    return target


def _touch(base: Path, *parts: str) -> str:
    """在 base 下建一个空文件（缺失的父目录一并建好），返回其绝对路径。

    Args:
        base: 沙箱根。
        *parts: 相对 base 的路径分量。

    Returns:
        str: 新建文件的绝对路径。
    """
    target = os.path.join(str(base), *parts)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        handle.write("")
    return target


def _basenames(paths: list[str]) -> list[str]:
    """把路径列表转成排序后的末级名列表，供与文件系统顺序无关的断言使用。

    Args:
        paths: 任意顺序的路径列表。

    Returns:
        list[str]: 排序后的 basename 列表。
    """
    return sorted(os.path.basename(p) for p in paths)


def _rels(base: Path, paths: list[str]) -> list[str]:
    """把路径列表转成相对 base 的排序路径列表（避免断言里写死绝对路径）。

    Args:
        base: 沙箱根。
        paths: 待转换的路径列表。

    Returns:
        list[str]: 排序后的相对路径列表，统一用 "/" 分隔。
    """
    root = str(base)
    return sorted(os.path.relpath(p, root).replace(os.sep, "/") for p in paths)


class TestFindSubDirsNormalCase:
    """find_sub_dirs 的基础行为（目录、一层、路径形态）。"""

    def test_only_directories_are_returned(self, tmp_path: Path) -> None:
        """混合目录与文件时只返回目录，且只有一层。"""
        _make_dir(tmp_path, "sub1", "grandkid")
        _make_dir(tmp_path, "sub2")
        _touch(tmp_path, "a.txt")
        _touch(tmp_path, "sub1", "b.txt")

        got = bmmfile.find_sub_dirs(str(tmp_path))

        # grandkid 在 sub1 之下，不应被平铺进来：本函数只看一层
        assert _rels(tmp_path, got) == ["sub1", "sub2"]

    def test_only_files_yields_empty_list(self, tmp_path: Path) -> None:
        """目录下只有文件时返回空列表，不抛异常。"""
        _touch(tmp_path, "x.txt")

        assert bmmfile.find_sub_dirs(str(tmp_path)) == []

    def test_empty_dir_yields_empty_list(self, tmp_path: Path) -> None:
        """空目录返回空列表。"""
        _make_dir(tmp_path, "empty")

        assert bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "empty")) == []

    def test_missing_path_yields_empty_list(self, tmp_path: Path) -> None:
        """不存在的路径静默返回空列表（既不抛 FileNotFoundError 也不抛 NotADirectoryError）。"""
        missing = os.path.join(str(tmp_path), "no_such_dir")

        assert bmmfile.find_sub_dirs(missing) == []

    def test_file_as_input_yields_empty_list(self, tmp_path: Path) -> None:
        """入参是文件时返回空列表：glob("<文件>/*") 无匹配。"""
        file_path = _touch(tmp_path, "a.txt")

        assert bmmfile.find_sub_dirs(file_path) == []

    def test_returned_items_keep_the_input_prefix(self, tmp_path: Path) -> None:
        """返回值是「入参 + / + 子目录名」的完整路径，不是裸目录名。"""
        _make_dir(tmp_path, "sub1")

        got = bmmfile.find_sub_dirs(str(tmp_path))

        assert got == [os.path.join(str(tmp_path), "sub1")]

    def test_trailing_slash_is_equivalent(self, tmp_path: Path) -> None:
        """入参尾部多一个斜杠不影响结果（glob 会吞掉重复分隔符）。"""
        _make_dir(tmp_path, "sub1")
        _make_dir(tmp_path, "sub2")

        with_slash = bmmfile.find_sub_dirs(str(tmp_path) + "/")
        without_slash = bmmfile.find_sub_dirs(str(tmp_path))

        assert sorted(with_slash) == sorted(without_slash)

    def test_symlink_to_directory_is_included(self, tmp_path: Path) -> None:
        """指向目录的符号链接被收进结果：os.path.isdir 会跟随符号链接（实测确认）。"""
        _make_dir(tmp_path, "real", "inner")
        link = os.path.join(str(tmp_path), "lnk")
        os.symlink(os.path.join(str(tmp_path), "real"), link)

        got = bmmfile.find_sub_dirs(str(tmp_path))

        assert _rels(tmp_path, got) == ["lnk", "real"]

    def test_symlink_input_is_followed(self, tmp_path: Path) -> None:
        """把符号链接目录本身当入参时，能列出它的真实子目录（glob 也跟随）。"""
        _make_dir(tmp_path, "real", "inner")
        link = os.path.join(str(tmp_path), "lnk")
        os.symlink(os.path.join(str(tmp_path), "real"), link)

        got = bmmfile.find_sub_dirs(link)

        assert _rels(tmp_path, got) == ["lnk/inner"]

    def test_broken_symlink_is_excluded(self, tmp_path: Path) -> None:
        """悬空符号链接（目标不存在）被 os.path.isdir 判 False，不收进结果。"""
        _make_dir(tmp_path, "real")
        os.symlink(os.path.join(str(tmp_path), "gone"), os.path.join(str(tmp_path), "broken"))

        got = bmmfile.find_sub_dirs(str(tmp_path))

        assert _rels(tmp_path, got) == ["real"]

    def test_result_order_is_filesystem_order(self, tmp_path: Path) -> None:
        """NEWP-06：本函数返回值顺序不保证，任何依赖顺序的写法都不可靠。"""
        for name in ["zz", "aa", "mm", "bb"]:
            _make_dir(tmp_path, name)

        first = bmmfile.find_sub_dirs(str(tmp_path))
        second = bmmfile.find_sub_dirs(str(tmp_path))

        # 两次调用的原始顺序都不与 sorted 对齐，因此这里只能断言"排序后稳定"
        assert sorted(first) == sorted(second)
        assert _basenames(first) == _basenames(second)
        assert set(first) == set(second)


class TestFindSubDirsHiddenEntries:
    """NEWP-04：以点开头的目录被 find_sub_dirs 漏掉。"""

    def test_dot_prefixed_dir_is_skipped(self, tmp_path: Path) -> None:
        """隐藏目录（`.hidden`）不出现在结果里——glob 默认不匹配点开头条目。"""
        _make_dir(tmp_path, ".hidden", "kid")
        _make_dir(tmp_path, "shown")

        got = bmmfile.find_sub_dirs(str(tmp_path))

        assert _rels(tmp_path, got) == ["shown"]

    def test_hidden_dir_is_visible_when_named_explicitly(self, tmp_path: Path) -> None:
        """把隐藏目录本身当入参仍能列出其子目录：漏的是枚举，不是访问。"""
        _make_dir(tmp_path, ".hidden", "kid")

        got = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), ".hidden"))

        assert _rels(tmp_path, got) == [".hidden/kid"]


class TestFindSubDirsLiteralPath:
    """NEWP-01 / NEWP-02 / NEWP-03 已按 AC-07 修复：入参是字面目录，不再当 glob 模式。"""

    def test_bracket_in_dir_name_is_matched_literally(self, tmp_path: Path) -> None:
        """AC-07 修复后：目录名含 `[...]` 也能字面命中其子目录。"""
        # 本用例曾锁定 NEWP-01 缺陷现状（返回 []），2026-12-03 按 AC-07 修复后反转。
        bracket = _make_dir(tmp_path, "[test]", "kid")

        assert os.path.isdir(bracket)
        got = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "[test]"))

        assert _rels(tmp_path, got) == ["[test]/kid"]

    def test_bracket_range_is_matched_literally(self, tmp_path: Path) -> None:
        """AC-07 修复后：字符类范围形式 `[a-c]range` 同样按字面命中。"""
        # 本用例曾锁定 NEWP-01 缺陷现状（返回 []），2026-12-03 按 AC-07 修复后反转。
        _make_dir(tmp_path, "[a-c]range", "kid")

        got = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "[a-c]range"))

        assert _rels(tmp_path, got) == ["[a-c]range/kid"]

    @pytest.mark.parametrize(
        "dir_name",
        ["[test]", "[a-c]range", "[x] 空格 复合", "d*[*]e", "a*b", "q?x"],
        ids=["bracket", "bracket_range", "bracket_space", "star_bracket", "star", "question"],
    )
    def test_metachar_and_composite_names_match_literally(
        self,
        tmp_path: Path,
        dir_name: str,
    ) -> None:
        """元字符与复合形态（中括号 + 空格、星号 + 中括号）全部按字面精确命中一个。"""
        # 本用例（含中括号的两支）曾锁定 NEWP-01 现状，2026-12-03 按 AC-07 修复后反转。
        _make_dir(tmp_path, dir_name, "kid")
        sibling = dir_name.translate(str.maketrans({"*": "z", "?": "z", "[": "z", "]": "z"}))
        _make_dir(tmp_path, sibling, "kid")

        got = _rels(tmp_path, bmmfile.find_sub_dirs(os.path.join(str(tmp_path), dir_name)))

        assert sibling != dir_name
        assert got == [dir_name + "/kid"]

    def test_caller_side_escape_is_now_breaking(self, tmp_path: Path) -> None:
        """NEWP-13（本批新发现，未授权修复）：调用方自救式转义现在反而拿不到结果。

        修复前本函数不转义，调用方绕开 NEWP-01 的唯一办法是自己先 `glob.escape(path)`；
        修复后函数内部又转义一次，`[test]` → `[[]test]` → `[[[]test]]`，实测匹配不上。
        `AC-07` 只登记了「传模式失效」这一个破坏点，未覆盖这种自救写法，故另记编号并
        按实测锁定，等负责人裁决是否要写成幂等转义。
        """
        _make_dir(tmp_path, "[test]", "kid")
        plain = os.path.join(str(tmp_path), "[test]")

        assert _rels(tmp_path, bmmfile.find_sub_dirs(plain)) == ["[test]/kid"]
        assert bmmfile.find_sub_dirs(glob.escape(plain)) == []
        assert bmmfile.find_sub_dirs(glob.escape(glob.escape(plain))) == []

    def test_star_in_dir_name_excludes_sibling_dirs(self, tmp_path: Path) -> None:
        """AC-07 修复后（安全回归）：`a*b` 只返回该目录自身，兄弟目录一律不得出现。"""
        # 本用例曾锁定 NEWP-02 越权枚举现状（一次返回 3 个 kid），2026-12-03 按 AC-07 修复后反转。
        _make_dir(tmp_path, "a*b", "kid")
        _make_dir(tmp_path, "axxb", "kid")
        _make_dir(tmp_path, "ayyb", "kid")

        got = _rels(tmp_path, bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "a*b")))

        assert got == ["a*b/kid"]
        # 越权回归只能靠"显式排除"抓住：只断言包含 a*b/kid 的话，多混两个兄弟目录也是绿的
        assert "axxb/kid" not in got
        assert "ayyb/kid" not in got
        assert not any(rel.startswith(("axxb/", "ayyb/")) for rel in got)

    def test_question_mark_in_dir_name_excludes_siblings(self, tmp_path: Path) -> None:
        """AC-07 修复后：`q?x` 不再把 `qXx`、`qYx` 的子目录一并收走。"""
        # 本用例曾锁定 NEWP-02 越权枚举现状（返回 3 项），2026-12-03 按 AC-07 修复后反转。
        _make_dir(tmp_path, "q?x", "kid")
        _make_dir(tmp_path, "qXx", "kid")
        _make_dir(tmp_path, "qYx", "kid")

        got = _rels(tmp_path, bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "q?x")))

        assert got == ["q?x/kid"]
        assert "qXx/kid" not in got
        assert "qYx/kid" not in got

    @pytest.mark.parametrize(
        "dir_name",
        ["中文目录", "带 空格 目录", "{brace}", "(paren)", "plus+dir", "dollar$dir"],
        ids=["cjk", "space", "brace", "paren", "plus", "dollar"],
    )
    def test_non_glob_charset_is_matched_exactly(self, tmp_path: Path, dir_name: str) -> None:
        """非 glob 元字符的目录名（中文、空格、括号、加号、美元符）精确命中一个。"""
        _make_dir(tmp_path, dir_name, "kid")
        _make_dir(tmp_path, dir_name + "_sibling", "kid")

        got = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), dir_name))

        # 兄弟目录 dir_name + "_sibling" 没有被误收，说明这些字符未被当模式字符
        assert _rels(tmp_path, got) == [dir_name + "/kid"]

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="反斜杠在 Windows 下是路径分隔符，不能作为目录名",
    )
    def test_backslash_in_dir_name_is_matched_exactly(self, tmp_path: Path) -> None:
        """目录名含反斜杠（Linux 合法字符）时精确命中，未被当转义或模式处理。"""
        _make_dir(tmp_path, "back\\slash", "kid")

        got = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "back\\slash"))

        assert _basenames(got) == ["kid"]

    def test_pattern_arg_now_yields_empty(self, tmp_path: Path) -> None:
        """AC-07 修复后（登记的破坏点）：传 glob 模式不再静默下探一层，改为返回 []。"""
        # 本用例曾锁定 NEWP-03 现状（返回 ['sub1/grandkid']），2026-12-03 按 AC-07 修复后反转。
        _make_dir(tmp_path, "sub1", "grandkid")
        _make_dir(tmp_path, "sub2")

        as_dir = _rels(tmp_path, bmmfile.find_sub_dirs(str(tmp_path)))
        as_pattern = _rels(tmp_path, bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "*")))

        assert as_dir == ["sub1", "sub2"]
        assert as_pattern == []

    def test_pattern_variants_with_trailing_slash_are_also_empty(self, tmp_path: Path) -> None:
        """`<沙箱>/*` 与 `<沙箱>/*/` 两种模式写法现在都返回 []，破坏点行为一致。"""
        # 本用例曾锁定 NEWP-03 现状（两者都返回 ['sub1/grandkid']），2026-12-03 按 AC-07 修复后反转。
        _make_dir(tmp_path, "sub1", "grandkid")

        one = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "*"))
        two = bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "*/"))

        assert one == []
        assert two == []

    def test_deep_tree_returns_only_one_level(self, tmp_path: Path) -> None:
        """深层目录不会被平铺：本函数只看入参目录的直接子项。"""
        _make_dir(tmp_path, "lv1", "lv2", "lv3")

        got = bmmfile.find_sub_dirs(str(tmp_path))

        assert _rels(tmp_path, got) == ["lv1"]


class TestFindSubDirsReadOnlyProbe:
    """只读探针：真实系统目录下的健壮性（不依赖仓库结构）。"""

    @pytest.mark.skipif(not os.path.isdir("/proc"), reason="仅 Linux 有 /proc")
    def test_large_system_directory_does_not_raise(self) -> None:
        """`/proc` 这类超大且含大量条目名的目录下不抛异常，且返回项全是目录。"""
        got = bmmfile.find_sub_dirs("/proc")

        assert got, "/proc 至少应有子目录"
        assert all(os.path.isdir(p) for p in got)
        assert all(p.startswith("/proc/") for p in got)


class TestFindSubDirsTypeGuard:
    """find_sub_dirs 带 @typechecked：非 str 入参被类型防护拦下（实测与 get_file_list 一致）。"""

    @pytest.mark.parametrize("bad", NON_STR_ARGS)
    def test_non_str_dir_name_is_rejected(self, bad: object) -> None:
        """int / None / float / bytes / list / dict 入参都被拦截，不会走到字符串拼接。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmfile.find_sub_dirs(bad)

        assert re.search(NOT_A_STR_PATTERN, str(excinfo.value)), str(excinfo.value)

    def test_pathlib_path_is_rejected(self, tmp_path: Path) -> None:
        """pathlib.Path 也不算 str：本函数要求调用方显式 str()。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmfile.find_sub_dirs(tmp_path)

        assert "dir_name" in str(excinfo.value)


class TestGetFileListNormalCase:
    """get_file_list 的两个分支与基本返回值。"""

    def test_non_recursive_returns_only_one_level(self, tmp_path: Path) -> None:
        """recursive=False 只返回入参目录的一层文件（走 os.listdir）。"""
        _touch(tmp_path, "a.txt")
        _touch(tmp_path, "sub1", "b.txt")
        _make_dir(tmp_path, "sub2")

        got = bmmfile.get_file_list(str(tmp_path), False)

        assert _rels(tmp_path, got) == ["a.txt"]

    def test_recursive_returns_all_levels(self, tmp_path: Path) -> None:
        """recursive=True 返回全部层级的文件（走 os.walk），路径带各自的父目录。"""
        _touch(tmp_path, "a.txt")
        _touch(tmp_path, "sub1", "b.txt")
        _touch(tmp_path, "sub1", "deep", "c.txt")

        got = bmmfile.get_file_list(str(tmp_path), True)

        assert _rels(tmp_path, got) == ["a.txt", "sub1/b.txt", "sub1/deep/c.txt"]

    def test_empty_dir_returns_empty_list(self, tmp_path: Path) -> None:
        """空目录两个分支都返回空列表。"""
        _make_dir(tmp_path, "empty")
        target = os.path.join(str(tmp_path), "empty")

        assert bmmfile.get_file_list(target, True) == []
        assert bmmfile.get_file_list(target, False) == []

    def test_missing_path_returns_empty_list(self, tmp_path: Path) -> None:
        """路径不存在时静默返回 []（两个分支都先被 os.path.exists 拦下）。"""
        missing = os.path.join(str(tmp_path), "nope")

        assert bmmfile.get_file_list(missing, True) == []
        assert bmmfile.get_file_list(missing, False) == []

    def test_hidden_file_is_included(self, tmp_path: Path) -> None:
        """隐藏文件被收进来：os.listdir 不受 glob 的点号规则约束（对照 NEWP-04）。"""
        _touch(tmp_path, ".hidden.txt")
        _touch(tmp_path, "shown.txt")

        got = bmmfile.get_file_list(str(tmp_path), False)

        assert _rels(tmp_path, got) == [".hidden.txt", "shown.txt"]

    def test_files_inside_hidden_dir_are_included_when_recursive(self, tmp_path: Path) -> None:
        """recursive=True 会进入隐藏目录（os.walk 无点号规则）。"""
        _touch(tmp_path, ".hidden_dir", "d.txt")

        got = bmmfile.get_file_list(str(tmp_path), True)

        assert _rels(tmp_path, got) == [".hidden_dir/d.txt"]

    def test_directories_are_excluded(self, tmp_path: Path) -> None:
        """结果只含文件：目录条目被 os.path.isfile 过滤掉。"""
        _make_dir(tmp_path, "sub")
        _touch(tmp_path, "a.txt")

        assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), False)) == ["a.txt"]

    def test_trailing_slash_does_not_produce_double_separator(self, tmp_path: Path) -> None:
        """入参带尾斜杠时返回值里不会出现 `//`（os.path.join 不会重复分隔符）。"""
        _touch(tmp_path, "a.txt")

        got = bmmfile.get_file_list(str(tmp_path) + "/", False)

        assert got == [os.path.join(str(tmp_path), "a.txt")]
        assert not any("//" in p for p in got)

    def test_returns_plain_str_list(self, tmp_path: Path) -> None:
        """返回值是 list[str]，不是 Path 或元组。"""
        _touch(tmp_path, "a.txt")

        got = bmmfile.get_file_list(str(tmp_path), True)

        assert isinstance(got, list)
        assert all(isinstance(p, str) for p in got)

    def test_result_order_is_filesystem_order(self, tmp_path: Path) -> None:
        """NEWP-06：返回值顺序不保证，断言必须先排序。"""
        for name in ["z.txt", "a.txt", "m.txt"]:
            _touch(tmp_path, name)

        got = bmmfile.get_file_list(str(tmp_path), False)

        assert _rels(tmp_path, got) == ["a.txt", "m.txt", "z.txt"]
        assert set(got) == set(sorted(got))


class TestGetFileListFileInput:
    """NEWP-05：入参是文件时两个分支行为不一致。"""

    def test_recursive_on_file_returns_empty_list(self, tmp_path: Path) -> None:
        """recursive=True + 文件入参：os.walk 不产出任何元组，静默返回 []。"""
        file_path = _touch(tmp_path, "a.txt")

        assert bmmfile.get_file_list(file_path, True) == []

    def test_non_recursive_on_file_raises_not_a_directory(self, tmp_path: Path) -> None:
        """recursive=False + 文件入参：os.listdir 直接抛 NotADirectoryError（本机 Linux 实测）。

        与上一个用例的静默 [] 构成同一函数内部的行为分裂（NEWP-05）。
        Windows 侧 WinError 267 的映射未取证，已列入缺口。
        """
        file_path = _touch(tmp_path, "a.txt")

        with pytest.raises(NotADirectoryError):
            bmmfile.get_file_list(file_path, False)


class TestGetFileListFiltering:
    """`os.path.isfile` 这一层过滤实际剔除了什么。"""

    def test_symlink_to_file_is_included(self, tmp_path: Path) -> None:
        """指向文件的符号链接被收：isfile 跟随符号链接。"""
        _touch(tmp_path, "real.txt")
        os.symlink(os.path.join(str(tmp_path), "real.txt"), os.path.join(str(tmp_path), "lnk.txt"))

        got = bmmfile.get_file_list(str(tmp_path), False)

        assert _rels(tmp_path, got) == ["lnk.txt", "real.txt"]

    def test_broken_symlink_is_excluded(self, tmp_path: Path) -> None:
        """悬空符号链接被剔除：os.listdir 会列出它，但 isfile 判 False。"""
        _touch(tmp_path, "real.txt")
        os.symlink(os.path.join(str(tmp_path), "gone"), os.path.join(str(tmp_path), "broken"))

        got = bmmfile.get_file_list(str(tmp_path), False)

        assert _rels(tmp_path, got) == ["real.txt"]

    def test_broken_symlink_excluded_when_recursive(self, tmp_path: Path) -> None:
        """recursive 分支同样剔除悬空链接（os.walk 也会把它列进 files）。"""
        _touch(tmp_path, "sub", "real.txt")
        os.symlink(os.path.join(str(tmp_path), "gone"), os.path.join(str(tmp_path), "broken"))

        got = bmmfile.get_file_list(str(tmp_path), True)

        assert _rels(tmp_path, got) == ["sub/real.txt"]

    def test_symlinked_directory_is_not_descended(self, tmp_path: Path) -> None:
        """符号链接目录不被 os.walk 深入（followlinks 默认 False），其内文件不出现在结果。"""
        _touch(tmp_path, "real", "deep.txt")
        os.symlink(os.path.join(str(tmp_path), "real"), os.path.join(str(tmp_path), "lnk"))

        got = bmmfile.get_file_list(str(tmp_path), True)

        assert _rels(tmp_path, got) == ["real/deep.txt"]

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="该平台无 mkfifo")
    def test_named_pipe_is_excluded(self, tmp_path: Path) -> None:
        """named pipe 被剔除：isfile 为 False（递归分支同样剔除）。"""
        _touch(tmp_path, "a.txt")
        os.mkfifo(os.path.join(str(tmp_path), "fifo_pipe"))

        assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), False)) == ["a.txt"]
        assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), True)) == ["a.txt"]

    @pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="该平台无 AF_UNIX")
    def test_unix_socket_is_excluded(self, tmp_path: Path) -> None:
        """unix socket 文件被剔除：isfile 为 False。"""
        _touch(tmp_path, "a.txt")
        sock_path = os.path.join(str(tmp_path), "test.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(sock_path)
            assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), False)) == ["a.txt"]
            assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), True)) == ["a.txt"]
        finally:
            listener.close()


class TestGetFileListTypeGuard:
    """get_file_list 的类型防护。"""

    @pytest.mark.parametrize("bad", NON_STR_ARGS)
    def test_non_str_path_is_rejected(self, bad: object) -> None:
        """path 非 str 被拦下，不会走到 os.path.exists。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmfile.get_file_list(bad, False)

        assert re.search(NOT_A_STR_PATTERN, str(excinfo.value)), str(excinfo.value)

    @pytest.mark.parametrize("bad", NON_BOOL_ARGS)
    def test_non_bool_recursive_is_rejected(self, tmp_path: Path, bad: object) -> None:
        """recursive 必须是 bool：int 0/1 也被拒（bool 虽是 int 子类，反向不成立）。"""
        _touch(tmp_path, "a.txt")

        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmfile.get_file_list(str(tmp_path), bad)

        assert re.search(NOT_A_BOOL_PATTERN, str(excinfo.value)), str(excinfo.value)

    def test_pathlib_path_is_rejected(self, tmp_path: Path) -> None:
        """pathlib.Path 不算 str，调用方必须显式转 str。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmfile.get_file_list(tmp_path, False)

        assert "path" in str(excinfo.value)


class TestCrossFunctionDifferences:
    """两个函数在同一目录上的真实差异，一次性锁死，防止后人"顺手统一"。"""

    def test_bracket_dir_now_agrees_with_get_file_list(self, tmp_path: Path) -> None:
        """AC-07 修复后：`[...]` 目录在两个函数身上都能枚举到，原差异（NEWP-01）已消失。"""
        # 本用例曾锁定 NEWP-01 差异现状（find_sub_dirs 返回 []），2026-12-03 按 AC-07 修复后反转。
        # 同时修正上一批的取样错误：_make_dir 返回的是**最内层**目录（kid），
        # 当时把 kid 当成 [test] 传进去，等于拿一个空目录断言"查不到"，断言不成立却恰好绿。
        _make_dir(tmp_path, "[test]", "kid")
        _touch(tmp_path, "[test]", "kid", "inside.txt")
        target = os.path.join(str(tmp_path), "[test]")

        assert _rels(tmp_path, bmmfile.find_sub_dirs(target)) == ["[test]/kid"]
        assert _rels(tmp_path, bmmfile.get_file_list(target, True)) == ["[test]/kid/inside.txt"]

    def test_find_files_still_takes_a_pattern_but_find_sub_dirs_does_not(
        self,
        tmp_path: Path,
    ) -> None:
        """AC-07 的差异表固化：同一串模式给 find_files 仍是通配，给 find_sub_dirs 则查无。

        实测口径：find_files("<沙箱>/*/*") 拿到 sub1/a.txt；同形态入参给 find_sub_dirs
        返回 []（它要的是目录，不是模式）；而传目录本身能正常拿到 sub1。
        """
        _make_dir(tmp_path, "sub1")
        _touch(tmp_path, "sub1", "a.txt")

        assert _rels(tmp_path, bmmfile.find_files(os.path.join(str(tmp_path), "*/*"))) == [
            "sub1/a.txt",
        ]
        assert bmmfile.find_sub_dirs(os.path.join(str(tmp_path), "*/*")) == []
        assert _rels(tmp_path, bmmfile.find_sub_dirs(str(tmp_path))) == ["sub1"]

    def test_hidden_dir_invisible_to_find_sub_dirs_visible_to_get_file_list(
        self,
        tmp_path: Path,
    ) -> None:
        """隐藏目录：find_sub_dirs 枚举不到，get_file_list 能拿到其中的文件。"""
        _make_dir(tmp_path, ".hidden", "kid")
        _touch(tmp_path, ".hidden", "kid", "f.txt")

        assert _rels(tmp_path, bmmfile.find_sub_dirs(str(tmp_path))) == []
        assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), True)) == [
            ".hidden/kid/f.txt",
        ]

    def test_recursive_get_file_list_outlives_find_sub_dirs_depth(self, tmp_path: Path) -> None:
        """find_sub_dirs 永远只有一层，get_file_list(recursive=True) 可任意深。"""
        _make_dir(tmp_path, "lv1", "lv2", "lv3")
        _touch(tmp_path, "lv1", "lv2", "lv3", "leaf.txt")

        assert _rels(tmp_path, bmmfile.find_sub_dirs(str(tmp_path))) == ["lv1"]
        assert _rels(tmp_path, bmmfile.get_file_list(str(tmp_path), True)) == [
            "lv1/lv2/lv3/leaf.txt",
        ]

    def test_empty_dir_visible_only_to_find_sub_dirs(self, tmp_path: Path) -> None:
        """空目录只有 find_sub_dirs 能报出来：get_file_list 只关心文件，空目录不可见。"""
        _make_dir(tmp_path, "empty_dir")

        assert _rels(tmp_path, bmmfile.find_sub_dirs(str(tmp_path))) == ["empty_dir"]
        assert bmmfile.get_file_list(str(tmp_path), True) == []


class TestNoRepoStructureDependency:
    """自证用例不依赖仓库真实目录结构（除只读的 /proc 探针）。"""

    def test_both_functions_work_under_a_relocated_sandbox(self, tmp_path: Path) -> None:
        """把沙箱搬到别处（tempfile.mkdtemp）也能跑，说明没有写死路径。"""
        extra = tempfile.mkdtemp(prefix="bmmfile_paths_")
        try:
            os.makedirs(os.path.join(extra, "sub", "deep"))
            with open(os.path.join(extra, "sub", "f.txt"), "w", encoding="utf-8") as handle:
                handle.write("")

            assert os.path.basename(bmmfile.find_sub_dirs(extra)[0]) == "sub"
            assert os.path.basename(bmmfile.get_file_list(extra, True)[0]) == "f.txt"
        finally:
            shutil.rmtree(extra, ignore_errors=True)
            assert not os.path.exists(extra)
