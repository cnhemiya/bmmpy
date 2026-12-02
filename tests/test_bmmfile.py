# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief `bmmpy.bmmfile.replace_text_in_file` 的回归测试（缺陷 P0-5）。

下列缺陷编号出自 2026-12-02 的仓库审查（原对照报告已按维护者指示于
2026-12-03 从仓库移除，编号语义在本文件内自洽，无需外部文档即可读）：
    B-01  bmmfile.py:31 用 `text=` 调用 replace_string_by_dict，而被调
          函数真实形参是 `string_`，实测抛 TypeError（文案见下）。
    B-02  bmmfile.py:32 用 `file=` 调用 write_text，真实形参是
          `file_path`，实测抛 TypeError。它位于「覆写源文件」那一步。
    S-04  replace_string_by_dict 顺序依赖的级联替换（已知缺陷，本次不修，
          本文件只锁定其当前真实行为）。
    N-06  replace_string_by_dict 对空字符串键无防护（同上，只锁定现状）。
    N-03  replace_string_by_dict 的 docstring 声称抛 ValueError，实测由
          运行时类型检查拦截（异常类见下表，本文件按实测口径断言）。
    N-01  replace_text_in_file 的 `encoding` 形参完全没有类型注解。

跨版本兼容说明（两版本均本机实测，不要照抄官方文档）：
    Python 3.11.2 / pytest 7.2.1
    requirements.txt 与 pyproject.toml 声明的是 typeguard>=4,<5，
    但本机 Debian 系统包仍是 typeguard 2.2.2，故本文件必须两版本全绿。

    | 场景             | typeguard 2.2.2          | typeguard 4.6.1           |
    | :--              | :--                      | :--                       |
    | 参数名写错       | TypeError                | TypeError                 |
    |                  | missing a required       | got an unexpected keyword |
    |                  | argument: 'string_'      | argument 'text'           |
    | 类型不匹配       | TypeError                | typeguard.TypeCheckError  |
    |                  | type of argument "x"     | argument "x" (int) is not |
    |                  | must be str; got int...  | an instance of str        |

    由此得出两条硬性结论，本文件的断言全部据此设计：
    1. 异常类不可硬编码：2.2.2 没有 TypeCheckError；4.6.1 的
       TypeCheckError **不是 TypeError 的子类**（实测 MRO 只到
       Exception）。类型不匹配场景一律用 _typecheck_exceptions()。
    2. 异常文案不可硬编码单一版本：一律用跨版本交替正则（模块常量）。
       唯一可硬断言异常类的是「参数名写错」场景——它在两版本下都走
       原生 kwargs 绑定、都抛精确的 builtins.TypeError。
"""

from pathlib import Path

import pytest
import typeguard

from bmmpy import bmmfile, bmmstring

# B-01 症状文案：2.2.2 报「缺必选参数 string_」，4.6.1 报
# 「出现了未知关键字 text」，两者是同一缺陷在两个版本下的表现。
KWARG_B01_PATTERN = r"missing a required argument: 'string_'" r"|unexpected keyword argument 'text'"
# B-02 症状文案，同上。'file' 带右引号，故不会与 'file_path' 混淆。
KWARG_B02_PATTERN = (
    r"missing a required argument: 'file_path'" r"|unexpected keyword argument 'file'"
)
# 「应为 str 实得 int」的跨版本文案。
NOT_A_STR_PATTERN = r"must be str; got int instead|is not an instance of str"
# 「应为 dict 实得 list」的跨版本文案。
NOT_A_DICT_PATTERN = r"must be a dict; got list instead|is not a dict"


def _typecheck_exceptions() -> tuple[type[BaseException], ...]:
    """构造跨 typeguard 版本可用的「类型检查失败」异常元组。

    typeguard 2.2.2 把类型不匹配报成 builtins.TypeError；4.6.1 改抛
    typeguard.TypeCheckError，且实测该类不是 TypeError 的子类
    （MRO 为 TypeCheckError -> Exception），所以两者都必须给出，
    否则必有一侧翻红。

    Returns:
        tuple[type[BaseException], ...]: 可直接传给 pytest.raises 的
            异常元组。
    """
    errors: list[type[BaseException]] = [TypeError]
    custom: object = getattr(typeguard, "TypeCheckError", None)
    if isinstance(custom, type) and issubclass(custom, BaseException):
        errors.append(custom)
    return tuple(errors)


class TestReplaceTextInFile:
    """replace_text_in_file 的正常路径：必须真正完成「读→替换→写回落盘」。

    这组用例是修复验收的第一道门。修复前它们全部失败于参数名缺陷
    （B-01），这正是缺陷的复现证据；该组断言不依赖异常文案，故跨版本稳定。
    """

    def test_replaces_and_writes_back_to_disk(self, tmp_path: Path) -> None:
        """单键替换后断言磁盘上的最终内容，而不只是断言不抛异常。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "sample.txt"
        before = "hello world, hello bmmpy\n"
        target.write_text(before, encoding="utf-8")

        ret = bmmfile.replace_text_in_file(str(target), {"hello": "你好"})

        after = target.read_text(encoding="utf-8")
        assert ret is None, "replace_text_in_file 应返回 None"
        # 核心断言：磁盘上的最终内容必须是替换后的结果
        assert after == "你好 world, 你好 bmmpy\n"
        # 替换处的内容确实变了（不是「原样写回」这种假通过）
        assert after != before
        assert "hello" not in after
        assert after.count("你好") == 2
        # 除替换处以外的内容必须逐字节保持原样
        assert after.splitlines()[0].endswith("bmmpy")

    def test_multi_key_dict_replacement_writes_back(self, tmp_path: Path) -> None:
        """多键字典替换全部落盘（键与值刻意互不重叠，绕开已知缺陷 S-04）。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "multi.txt"
        target.write_text("abc def ghi\n", encoding="utf-8")

        bmmfile.replace_text_in_file(str(target), {"abc": "123", "def": "456"})

        assert target.read_text(encoding="utf-8") == "123 456 ghi\n"

    def test_non_default_encoding_gbk_roundtrip(self, tmp_path: Path) -> None:
        """encoding 传非默认值（gbk）时，读写两端都必须按该编码工作。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "gbk.txt"
        bmmfile.write_text(str(target), "你好世界\n", encoding="gbk")

        bmmfile.replace_text_in_file(str(target), {"世界": "中国"}, encoding="gbk")

        # 断言磁盘字节：证明读写真的用了 gbk，而不是 utf-8 兜底
        assert target.read_bytes() == "你好中国\n".encode("gbk")

    def test_empty_dict_keeps_file_unchanged(self, tmp_path: Path) -> None:
        """空字典不应改变文件内容（即便被写回一次，内容也必须等价）。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "empty.txt"
        original = "keep me as is\n"
        target.write_text(original, encoding="utf-8")

        bmmfile.replace_text_in_file(str(target), {})

        assert target.read_text(encoding="utf-8") == original


class TestReplaceTextInFileErrors:
    """replace_text_in_file 的异常路径。"""

    def test_missing_file_raises_file_not_found_error(self, tmp_path: Path) -> None:
        """文件不存在时应透传 open() 的 FileNotFoundError。

        该异常来自标准库 open()，与类型检查器无关，故可硬断言异常类。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        missing = tmp_path / "not_exist.txt"

        with pytest.raises(FileNotFoundError, match=r"not_exist\.txt"):
            bmmfile.replace_text_in_file(str(missing), {"a": "b"})


class TestWrongKeywordArgumentSymptom:
    """锁定「关键字参数名写错」的原始症状（B-01 / B-02）。

    这组用例不经过 replace_text_in_file，而是直接用错误关键字调用被调
    函数，因此**修复前后都应通过**。作用是固定缺陷症状的口径，
    并证明 match= 断言区分的是「参数名缺陷」而非任意类型错误。

    这一组是唯一可以硬断言 builtins.TypeError 的地方：参数名错误发生在
    原生 kwargs 绑定阶段，早于类型检查器介入，实测两个版本都抛精确的
    builtins.TypeError。
    """

    def test_text_keyword_is_not_a_valid_parameter(self) -> None:
        """`text=` 不是 replace_string_by_dict 的合法关键字（B-01 症状）。"""
        with pytest.raises(TypeError, match=KWARG_B01_PATTERN) as excinfo:
            bmmstring.replace_string_by_dict(text="hello", str_dict={"hello": "HI"})

        # 必须是 builtins.TypeError 本身，不得是类型检查器的异常类
        assert type(excinfo.value) is TypeError

    def test_file_keyword_is_not_a_valid_parameter(self, tmp_path: Path) -> None:
        """`file=` 不是 write_text 的合法关键字（B-02 症状）。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "never_written.txt"

        with pytest.raises(TypeError, match=KWARG_B02_PATTERN) as excinfo:
            bmmfile.write_text(file=str(target), text="y", encoding="utf-8")

        assert type(excinfo.value) is TypeError
        # B-02 位于覆写阶段，必须证明失败发生在写盘之前，磁盘无残留
        assert not target.exists()

    def test_wrong_kwarg_is_distinct_from_typecheck_error(self) -> None:
        """证明「参数名缺陷」与「类型不匹配」是两类可区分的失败。

        这是本文件全部 match= 断言能够成立的前提，取代了原先那条
        「两类失败同为 TypeError」的断言——后者在 typeguard 4.x 下
        不成立（4.x 的类型不匹配抛 TypeCheckError，不是 TypeError）。

        跨版本都成立的不变量是：二者**文案互不重叠**，因此用文案而非
        异常类来区分才可靠。
        """
        with pytest.raises(TypeError) as kwarg_exc:
            bmmstring.replace_string_by_dict(text="hello", str_dict={"hello": "HI"})
        with pytest.raises(_typecheck_exceptions()) as type_exc:
            bmmstring.replace_string_by_dict(123, {"hello": "HI"})

        kwarg_msg = str(kwarg_exc.value)
        type_msg = str(type_exc.value)

        # 参数名缺陷走 kwargs 绑定：两版本下都是精确的 builtins.TypeError
        assert type(kwarg_exc.value) is TypeError
        # 参数名缺陷的文案里不得出现类型检查的措辞
        assert "not an instance of" not in kwarg_msg
        assert "must be" not in kwarg_msg
        # 类型不匹配的文案里不得出现参数名缺陷的措辞
        assert "keyword argument" not in type_msg
        assert "required argument" not in type_msg
        # 二者都指向同一个形参 string_，确保是同一处代码的两种失败
        assert "string_" in kwarg_msg or "text" in kwarg_msg
        assert 'argument "string_"' in type_msg


class TestReplaceTextInFileTypeguard:
    """运行时类型检查的当前真实行为（异常类与文案均跨版本兼容）。

    异常类一律取 _typecheck_exceptions()，文案一律取模块常量的交替正则，
    并额外断言文案里出现了目标参数名，防止因文案漂移而误命中其它参数。
    """

    def test_file_path_must_be_str(self) -> None:
        """file_path 传 int 时被运行时类型检查拦截。"""
        with pytest.raises(_typecheck_exceptions(), match=NOT_A_STR_PATTERN) as excinfo:
            bmmfile.replace_text_in_file(123, {"a": "b"})  # type: ignore[arg-type]

        assert 'argument "file_path"' in str(excinfo.value)

    def test_str_dict_must_be_dict(self, tmp_path: Path) -> None:
        """str_dict 传 list 时被运行时类型检查拦截。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "typed.txt"
        target.write_text("a\n", encoding="utf-8")

        with pytest.raises(_typecheck_exceptions(), match=NOT_A_DICT_PATTERN) as excinfo:
            bmmfile.replace_text_in_file(str(target), ["a"])  # type: ignore[list-item]

        assert 'argument "str_dict"' in str(excinfo.value)

    def test_str_dict_value_must_be_str_and_file_untouched(self, tmp_path: Path) -> None:
        """字典值类型不符时抛类型检查异常（非 ValueError），且文件未被写坏。

        已知缺陷 N-03：replace_string_by_dict 的 docstring 声称此处抛
        ValueError，实测由运行时类型检查拦截，两版本均非 ValueError。
        本用例按实测口径锁定，不去改 bmmstring.py 的实现与文档。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "typed_value.txt"
        original = "a\n"
        target.write_text(original, encoding="utf-8")

        with pytest.raises(_typecheck_exceptions(), match=NOT_A_STR_PATTERN) as excinfo:
            bmmfile.replace_text_in_file(str(target), {"a": 1})  # type: ignore[dict-item]

        # 断言命中的是字典的值而非键：参数名与出错的键都要在文案里
        msg = str(excinfo.value)
        assert 'argument "str_dict"' in msg
        assert "'a'" in msg
        # 类型检查发生在函数体之前，原文件必须完好无损
        assert target.read_text(encoding="utf-8") == original

    def test_encoding_is_guarded_downstream_not_by_self(self, tmp_path: Path) -> None:
        """encoding 传非 str 时仍被拦，但拦截点是被调的 read_text。

        已知缺陷 N-01：replace_text_in_file 自身的 `encoding` 没有类型
        注解，装饰器对它不做检查；实测两版本的文案里参数名都是
        `encoding`，其来源是下游 read_text(file_path: str,
        encoding: str = "utf-8")。即该形参目前是「被下游间接守住」，
        而非自身守住。

        Args:
            tmp_path (Path): pytest 提供的临时目录 fixture。
        """
        target = tmp_path / "enc.txt"
        target.write_text("a\n", encoding="utf-8")

        with pytest.raises(_typecheck_exceptions(), match=NOT_A_STR_PATTERN) as excinfo:
            bmmfile.replace_text_in_file(  # type: ignore[arg-type]
                str(target), {"a": "b"}, encoding=123
            )

        assert 'argument "encoding"' in str(excinfo.value)


class TestKnownDefectsLocked:
    """锁定已知缺陷的当前真实行为（本次不修，防止行为无声漂移）。

    这些断言描述的是**现状**，不代表认可该语义。缺陷修复后必须同步
    改为期望值，否则本组用例会以「行为变更」的形式报警。
    实测两版本（typeguard 2.2.2 / 4.6.1）下结果完全一致。
    """

    def test_cascade_second_pass_replacement(self) -> None:
        """已知缺陷 S-04：逐键串行 replace 导致级联二次替换。

        键 "a" 先变成 "b"，随后又被键 "b" 命中变成 "c"，故结果依赖
        dict 的插入顺序。期望的「各键互不影响」语义应为 "b c"。
        """
        assert bmmstring.replace_string_by_dict("a b", {"a": "b", "b": "c"}) == "c c"

    def test_non_overlapping_multi_key_is_correct(self) -> None:
        """S-04 只在键与值重叠时暴露：互不重叠时多键替换是正确的。"""
        assert (
            bmmstring.replace_string_by_dict("abc def ghi", {"abc": "123", "def": "456"})
            == "123 456 ghi"
        )

    def test_empty_key_inserts_everywhere(self) -> None:
        """已知缺陷 N-06：空字符串键触发 str.replace 的逐字符插入语义。"""
        assert bmmstring.replace_string_by_dict("abc", {"": "X"}) == "XaXbXcX"

    def test_empty_dict_returns_input_unchanged(self) -> None:
        """空字典是安全的：原串原样返回。"""
        assert bmmstring.replace_string_by_dict("hello", {}) == "hello"
