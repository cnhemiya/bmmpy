# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief 三个纯函数（无 I/O、无外部依赖）的单元测试：
    bmmpy.bmmstring.str2int_list / bmmpy.bmmhash.md5_string /
    bmmpy.bmmdatetime.now_time_str。

补测前这三个目标函数的行覆盖率为 0%（实测见交付说明）：
    bmmdatetime.py 0%（missing 10-23）、bmmhash.py 0%（missing 10-38）、
    bmmstring.py 53%（missing 56-62，缺的正是 str2int_list 全体）。

本文件的口径遵循仓库既有做法（见 tests/test_bmmfile.py 对 N-03 / S-04 的处理）：
**按实测行为断言，不按 docstring 断言**；docstring 与实现不符时以实测为准，
并把缺陷登记为 PH-xx 编号、只登记不修。

缺陷登记（本批发现；编号以 `docs/spec/issue-ledger.md` 的 `NEWP-xx` 为权威，本文件内
沿用发现时的 `PH-xx` 原编号，映射见 `issue-ledger.md` 的编号映射表）：
    PH-01 → NEWP-07  bmmpy/bmmhash.py 的 docstring 示例 `md5_string("hello")` 曾写成
           `'5d41402abc4b2a76b9719d911017c593'`（末位 3）。实测（以及
           `hashlib.md5(b"hello").hexdigest()` 独立对照）均为
           `'5d41402abc4b2a76b9719d911017c592'`（末位 2）。示例值不可复现，
           属文档缺陷。同文件的 `md5_string("", "utf-8")` 示例值实测正确。
           **已于 2026-12-03 按实测值修正 docstring**；同时把原先"断言返回值
           ≠ 文档错值"的用例升级为 `test_docstring_examples_are_reproducible`
           ——用 `doctest` 直接执行 docstring 全部示例，任何示例与实现不符即翻红，
           防的是同类错误再次发生，而不只是修掉这一次。
    PH-02  bmmpy/bmmstring.py:54 的 docstring 承诺「TypeError：如果输入不是
           字符串类型」。函数体没有任何显式类型校验，该承诺完全依赖
           `@typechecked` 装饰器。本机 typeguard 2.2.2 实测确实抛
           builtins.TypeError（承诺成立）；但 typeguard 4.x 改抛
           typeguard.TypeCheckError，且该类**不是 TypeError 的子类**（实测
           MRO 只到 Exception，见 tests/test_bmmfile.py 的跨版本对照表），
           故在 pyproject.toml 声明的 `typeguard>=4,<5` 下这条承诺**不成立**。
           本文件对类型检查一律用 _typecheck_exceptions() + 参数名文案断言，
           两个版本都绿。
    PH-03  环境事实：本机实装 typeguard 为 Debian 系统包 2.2.2
           （/usr/lib/python3/dist-packages/typeguard.py），而
           pyproject.toml 的 pin 是 `typeguard>=4,<5` —— **本地环境已违反
           自身依赖约束**。凡涉及 @typechecked 拦截行为的断言都受此影响，
           相关用例在 docstring 中逐一标注「本机 typeguard==2.2.2 实测」。

跨版本兼容说明（沿用 tests/test_bmmfile.py 的实测口径；4.x 列来自该文件
2026-12-03 的实测记录，本机未安装 4.x，本次未能复测，故本文件的类型检查
断言刻意只用两版本共有的措辞片段）：

    | 场景         | typeguard 2.2.2（本机实测）          | typeguard 4.6.1（沿用记录）           |
    | :--          | :--                                  | :--                                   |
    | 类型不匹配   | TypeError                            | typeguard.TypeCheckError              |
    |              | type of argument "str_list" must be  | argument "str_list" (int) is not an   |
    |              | str; got int instead                  | instance of str                       |

两版本共有的不变量只有两条，本文件的全部类型断言都建在这两条上：
1. 异常消息里带被检查的**形参名**（`str_list` / `sep` / `text` / `encoding`）；
2. 异常消息里带期望类型名 `str`。
"""

import datetime
import doctest
import hashlib
import re
from typing import Any

import pytest
import typeguard

from bmmpy import bmmdatetime, bmmhash, bmmstring

# str2int_list 转换失败文案的跨版本无关正则：该 ValueError 由 bmmpy 自己
# 抛出，与 typeguard 无关，可硬断言。消息由 f-string 插值而来，插入的
# 元素文本可能含正则元字符（如 "1.5" 的点号），因此一律用 re.escape 生成。
_CONVERT_FAIL_PREFIX = "无法将字符串 "
_CONVERT_FAIL_SUFFIX = " 转换为整型"


def _typecheck_exceptions() -> tuple[type[BaseException], ...]:
    """构造跨 typeguard 版本可用的「类型检查失败」异常元组。

    typeguard 2.2.2 把类型不匹配报成 builtins.TypeError；4.x 改抛
    typeguard.TypeCheckError，且实测该类不是 TypeError 的子类，所以两个
    都必须给出，否则必有一侧翻红。2.2.2 没有 TypeCheckError，故用 getattr
    探测；探测不到时元组退化为单元素，不影响 2.2.2 下的正确性。

    Returns:
        tuple[type[BaseException], ...]: 可直接传给 pytest.raises 的异常元组。
    """
    errors: list[type[BaseException]] = [TypeError]
    custom: Any = getattr(typeguard, "TypeCheckError", None)
    if isinstance(custom, type) and issubclass(custom, BaseException):
        errors.append(custom)
    return tuple(errors)


def _assert_rejected_by_type_check(exc: BaseException, param: str) -> None:
    """断言一次「参数被运行时类型检查拦下」的失败，口径跨 typeguard 版本。

    刻意不断言异常类是 builtins.TypeError：在 typeguard 4.x 下它是
    TypeCheckError（非 TypeError 子类），硬断言必然一侧翻红（见 PH-02）。
    改为断言两版本共有的两条不变量：消息里出现被检查的形参名，以及出现的
    期望类型名 str。这两条足以把「装饰器被摘掉」的回归区分出来——那种情况
    下抛出的是 AttributeError / ValueError，压根不是 _typecheck_exceptions()
    里的任何一类，pytest.raises 会先失败。

    Args:
        exc (BaseException): pytest.raises 捕获到的异常实例。
        param (str): 期望出现在消息里的形参名，例如 "str_list"。
    """
    assert isinstance(exc, _typecheck_exceptions())
    message = str(exc)
    # 不变量 1：消息带被检查的形参名（两版本实测都带，且是参数名而非其它词）
    assert param in message, f"消息应点名被检查的参数 {param!r}，实际为 {message!r}"
    # 不变量 2：消息带期望类型名 str，说明失败原因是「期望 str」
    assert "str" in message, f"消息应说明期望类型为 str，实际为 {message!r}"


class _StubDateTimeType:
    """伪装成 `datetime.datetime` 类的桩对象，只提供实现用到的 today()。

    真实 `datetime.datetime` 是 C 实现且不可变，实测
    `datetime.datetime.today = ...` 抛 `TypeError: cannot set 'today'
    attribute of immutable type 'datetime.datetime'`，因此**不能**直接 patch
    类方法；本桩改为整体替换 bmmdatetime 模块命名空间里的 `datetime` 名字。

    Attributes:
        owner (_ClockStub): 持有本桩的时钟容器，用于读取固定时间与累计调用数。
    """

    def __init__(self, owner: "_ClockStub") -> None:
        """绑定所属时钟容器。

        Args:
            owner (_ClockStub): 提供 fixed 与 today_calls 的容器。
        """
        self.owner = owner

    def today(self) -> datetime.datetime:
        """返回预设的固定时间，并累计一次调用。

        Returns:
            datetime.datetime: 注入时指定的固定时间。
        """
        self.owner.today_calls += 1
        return self.owner.fixed


class _ClockStub:
    """伪装成 `datetime` 模块的对象：实现只用到 `datetime.datetime.today()`。

    Attributes:
        fixed (datetime.datetime): 要注入的固定时间。
        today_calls (int): today() 被调用的次数，用于证明输出确实取自桩。
        datetime (_StubDateTimeType): 供 `datetime.datetime.today()` 取用的桩类。
    """

    def __init__(self, fixed: datetime.datetime) -> None:
        """指定固定时间并建好桩类。

        Args:
            fixed (datetime.datetime): 桩要返回的时间。
        """
        self.fixed = fixed
        self.today_calls = 0
        self.datetime = _StubDateTimeType(self)


def _install_clock(monkeypatch: pytest.MonkeyPatch, fixed: datetime.datetime) -> _ClockStub:
    """把 bmmdatetime 模块内的 `datetime` 名字替换成固定时钟桩。

    替换的是 bmmdatetime 自己的全局名，不是标准库 datetime 模块本身，
    因此不会污染其它测试；monkeypatch 在用例结束后自动还原。

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest 的 monkeypatch fixture。
        fixed (datetime.datetime): 桩要返回的固定时间。

    Returns:
        _ClockStub: 桩容器，可读取 today_calls 验证调用真的落到了桩上。
    """
    stub = _ClockStub(fixed)
    monkeypatch.setattr(bmmdatetime, "datetime", stub)
    return stub


class TestStr2IntListNormal:
    """str2int_list 的正常路径：锁定「哪些字面量算合法整数」的真实口径。

    这组的每一条都在回答「int() 的真实接受集是什么」，而不是照抄 docstring。
    其中 "1_000" 与 "١٢" 两条是反直觉边界：直觉上会被当成非法元素，实测是
    合法输入（Python 3 允许下划线分组，int() 也接受非 ASCII 十进制数字）。
    """

    def test_default_separator_parses_three_items(self) -> None:
        """默认逗号分隔：返回 int 列表，元素类型为 int 而非 str。"""
        ret = bmmstring.str2int_list("1,2,3")

        assert ret == [1, 2, 3]
        assert isinstance(ret, list)
        assert all(type(item) is int for item in ret)

    def test_single_element_returns_singleton_list(self) -> None:
        """单个元素（整串无分隔符）必须返回单元素列表而不是标量。"""
        assert bmmstring.str2int_list("42") == [42]

    def test_negative_element_parsed(self) -> None:
        """单个负数元素。"""
        assert bmmstring.str2int_list("-2") == [-2]

    def test_plus_and_minus_sign_both_accepted(self) -> None:
        """带符号字面量：`+1` 与 `-2` 都是 int() 接受的形态，不得判为非法。"""
        assert bmmstring.str2int_list("+1,-2") == [1, -2]

    def test_surrounding_whitespace_accepted(self) -> None:
        """元素前后带空格：docstring 未承诺，但实测 `int(" 1 ")` 成功。

        实测依据：str2int_list(" 1, 2 ") 返回 [1, 2]。若将来实现改成先
        strip 再校验、或改判为非法，本条会红，从而把这一隐含口径钉住。
        """
        assert bmmstring.str2int_list(" 1, 2 ") == [1, 2]

    def test_custom_separator_space(self) -> None:
        """自定义分隔符（空格）生效，证明 sep 真的被传给 split。"""
        assert bmmstring.str2int_list("1 2 3", " ") == [1, 2, 3]

    def test_custom_separator_via_keyword(self) -> None:
        """以关键字方式传 sep 与位置方式等价。"""
        assert bmmstring.str2int_list("7|8", sep="|") == [7, 8]

    def test_multi_char_separator_is_literal_not_regex(self) -> None:
        """多字符分隔符按字面量处理（str.split 不是正则）。

        实测："1,,2".split(",,") 得到 ['1', '2']，因此返回 [1, 2]。若把 sep
        当正则用（re.split），",," 作正则表示「逗号或逗号」，结果会变成
        ['1', '', '2'] 并抛 ValueError——本条据此区分两种实现。
        """
        assert bmmstring.str2int_list("1,,2", ",,") == [1, 2]

    def test_separator_is_not_treated_as_a_character_class(self) -> None:
        """单字符 sep 也只切那一个字符，不得按字符集拆散整串。

        实测："1;2,3" 以 "," 切分得到 ['1;2', '3']，首元素含分号 → 抛
        ValueError 且文案里出现的是 '1;2'。若实现改成 re.split(r"[,;]")
        这类「宽松分号逗号」写法，本条立刻翻红。
        """
        with pytest.raises(ValueError) as excinfo:
            bmmstring.str2int_list("1;2,3")

        assert "'1;2'" in str(excinfo.value)

    def test_large_integers_keep_full_precision(self) -> None:
        """超大整数不受 64 位字长限制（Python int 任意精度）。"""
        big = "9" * 40
        negative = "-7" + "9" * 30

        ret = bmmstring.str2int_list(f"{big},{negative}")

        assert ret == [int(big), int(negative)]
        assert ret[0] == 10**40 - 1
        assert ret[0] > 2**64

    def test_underscore_digit_separator_is_accepted(self) -> None:
        """反直觉边界：`"1_000"` 在 Python 3 是合法字面量，实测得 1000。

        实测依据：int("1_000") == 1000，因此不得按「含非法字符」判为异常。
        """
        assert bmmstring.str2int_list("1_000") == [1000]

    def test_non_ascii_decimal_digits_accepted(self) -> None:
        """反直觉边界：阿拉伯-印度数字 `"١٢"` 实测被 int() 接受为 12。"""
        assert bmmstring.str2int_list("١٢") == [12]

    def test_returns_a_fresh_list_each_call(self) -> None:
        """每次调用返回独立新列表，调用方改返回值不会污染后续调用。

        守的是「没有模块级缓存列表被复用」这一实现性质。
        """
        first = bmmstring.str2int_list("1")
        first.append(99)

        assert bmmstring.str2int_list("1") == [1]
        assert first == [1, 99]


class TestStr2IntListEmptySegments:
    """空串与空段：输入字符串本身合法、但语义为空的边界。

    这是本函数最容易被误判的一类输入：`"".split(",")` 返回 `['']` 而不是
    `[]`，因此空串**不是**「返回空列表」，而是走到 int('') 抛 ValueError。
    """

    def test_empty_string_raises_value_error(self) -> None:
        """空串 → split 得 [''] → int('') 失败，实测抛 ValueError 而非返回 []。

        若实现加了 `if not str_list: return []` 这类短路，本条立刻翻红。
        """
        with pytest.raises(ValueError) as excinfo:
            bmmstring.str2int_list("")

        assert _CONVERT_FAIL_PREFIX in str(excinfo.value)
        assert _CONVERT_FAIL_SUFFIX in str(excinfo.value)

    def test_trailing_separator_raises_value_error(self) -> None:
        """尾部分隔符产生空尾段，同样触发转换失败。"""
        with pytest.raises(ValueError, match=r"无法将字符串 '' 转换为整型"):
            bmmstring.str2int_list("1,2,")

    def test_leading_separator_raises_value_error(self) -> None:
        """头部分隔符产生空首段；首个元素即失败，故不会先返回部分结果。"""
        with pytest.raises(ValueError, match=r"无法将字符串 '' 转换为整型"):
            bmmstring.str2int_list(",1,2")

    def test_whitespace_only_string_raises_value_error(self) -> None:
        """纯空白串：int("   ") 实测抛错（空白只在两侧才算合法字面量）。"""
        with pytest.raises(ValueError):
            bmmstring.str2int_list("   ")


class TestStr2IntListConversionErrors:
    """非法元素的异常路径：锁定异常类型、文案模板与「报哪一个元素」。"""

    def test_hex_literal_rejected_with_escaped_message(self) -> None:
        """十六进制字面量 `"0x1f"` 非法（int() 不接受 x 前缀）。"""
        with pytest.raises(
            ValueError, match=re.escape(_CONVERT_FAIL_PREFIX + "'0x1f'" + _CONVERT_FAIL_SUFFIX)
        ):
            bmmstring.str2int_list("0x1f")

    def test_float_literal_rejected_with_escaped_message(self) -> None:
        """浮点字面量 `"1.5"` 非法；消息含点号，故 match 必须转义。

        用 re.escape 而非手写 `\\.`：手写点号不转义时，`'1.5'` 这个 pattern
        也能匹配 `'1x5'`，断言就失去了对元素原文的约束力。
        """
        with pytest.raises(
            ValueError, match=re.escape(_CONVERT_FAIL_PREFIX + "'1.5'" + _CONVERT_FAIL_SUFFIX)
        ):
            bmmstring.str2int_list("1.5")

    def test_only_the_first_bad_element_is_reported(self) -> None:
        """异常文案只报第一个失败元素，不报已成功的前序元素。

        守的是「遇到第一个非法元素立即中止」这一语义。若实现改成
        continue 跳过坏元素，本条（以及不抛异常这一事实）会红。
        """
        with pytest.raises(ValueError) as excinfo:
            bmmstring.str2int_list("7,x,9")

        message = str(excinfo.value)
        assert "'x'" in message
        assert "7" not in message
        assert "9" not in message

    def test_superscript_digit_rejected(self) -> None:
        """上标数字 `"²"` 不是十进制数字，实测 int() 拒绝（与 `"١٢"` 相反）。"""
        with pytest.raises(ValueError) as excinfo:
            bmmstring.str2int_list("²")

        assert "'²'" in str(excinfo.value)

    def test_empty_separator_raises_value_error_from_split(self) -> None:
        """sep="" 时 ValueError 来自 str.split 本身，早于任何 int() 调用。

        实测文案是 `empty separator`（标准库），不含自定义前缀，据此可与
        「元素转换失败」区分开；若实现先校验 sep 并换了文案，本条会红。
        """
        with pytest.raises(ValueError, match=r"empty separator") as excinfo:
            bmmstring.str2int_list("1,2", "")

        assert _CONVERT_FAIL_PREFIX not in str(excinfo.value)

    def test_conversion_error_message_is_exact_template(self) -> None:
        """文案模板逐字锁定：前缀 + 单引号包裹的原元素 + 后缀。

        插值用的是入参原文（`'1.5'`），不是 int() 的报错文本，也不是
        repr 后的双引号形式；若 f-string 被改成双引号或去掉引号，本条红。
        """
        with pytest.raises(ValueError) as excinfo:
            bmmstring.str2int_list("nope")

        message = str(excinfo.value)
        assert message == _CONVERT_FAIL_PREFIX + "'nope'" + _CONVERT_FAIL_SUFFIX

    def test_original_int_error_kept_as_context_not_cause(self) -> None:
        """except ValueError 后裸 raise：原 int() 异常留在 __context__，无 __cause__。

        守的是「没有写成 raise ... from ...」。这条区分了 raise 语句的具体
        形态，是对 except/raise 结构最敏感的断言。
        """
        with pytest.raises(ValueError) as excinfo:
            bmmstring.str2int_list("1,x")

        assert isinstance(excinfo.value.__context__, ValueError)
        assert excinfo.value.__cause__ is None


class TestStr2IntListTypeGuard:
    """非 str 输入：锁定 @typechecked 的实际拦截口径（跨 typeguard 版本）。

    ⚠ 本组断言口径依赖本机实装的 typeguard==2.2.2；在 pyproject.toml 声明的
    `>=4,<5` 下异常类是 typeguard.TypeCheckError（不是 TypeError 子类），
    故本组一律用 _typecheck_exceptions() 与「消息含形参名 + 含 str」断言，
    两版本都绿（见 PH-02 / PH-03）。

    函数确实带 @typechecked：bmmpy/bmmstring.py:40 `@typechecked` 装饰
    `str2int_list`，函数体自身无任何 isinstance 校验。
    """

    @pytest.mark.parametrize("bad", [123, None, ["1", "2"], 1.5, True, {"1": 1}])
    def test_non_str_input_rejected_before_function_body(self, bad: Any) -> None:
        """各种非 str 入参都被类型检查拦下，且消息点名 str_list。

        断言不含「具体异常子类」，但要求消息里出现形参名 str_list——这条
        把「类型检查失败」与「函数体内 int() 失败」明确区分开。
        """
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmstring.str2int_list(bad)

        _assert_rejected_by_type_check(excinfo.value, "str_list")

    def test_bytes_input_rejected_as_wrong_type_not_as_bad_element(self) -> None:
        """bytes 入参必须报「类型不对」，不得退化成元素转换失败。

        这是本组最有价值的一条：bytes 有自己的 split(b",")，若 @typechecked
        被摘掉，b"1,2".split(",") 会抛 TypeError（字符序列期望 bytes），
        而 b"a,b".split(",") 会走到 int(b'a') 抛我们自己的 ValueError。
        两种退化都不是 _typecheck_exceptions() 的语义，因此本条能翻红。
        """
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmstring.str2int_list(b"1,2")

        _assert_rejected_by_type_check(excinfo.value, "str_list")

    def test_type_check_runs_before_any_split(self) -> None:
        """类型检查发生在进入函数体之前，非 str 对象的属性访问不会被触发。

        用 split 会抛哨兵异常的入参证明顺序：若实现未受类型检查保护，
        抛出的是哨兵异常（不在 _typecheck_exceptions() 内），本条必红。
        """

        class _SplitExplodes:
            """永远不是 str 且一被取 split 就自爆的入参。"""

            def __getattribute__(self, name: str) -> Any:
                """拦截 split，抛哨兵异常。

                Args:
                    name (str): 被访问的属性名。

                Returns:
                    Any: 正常属性的取值。

                Raises:
                    RuntimeError: 访问 split 时抛出，作为「进入了函数体」的哨兵。
                """
                if name == "split":
                    raise RuntimeError("SENTINEL_SPLIT_REACHED")
                return object.__getattribute__(self, name)

        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmstring.str2int_list(_SplitExplodes())

        assert "SENTINEL_SPLIT_REACHED" not in str(excinfo.value)

    def test_non_str_separator_rejected(self) -> None:
        """sep 也受类型检查保护，且消息点名的是 sep 而非 str_list。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmstring.str2int_list("1,2", 44)

        message = str(excinfo.value)
        assert "sep" in message
        assert "str" in message


class TestMd5StringDigests:
    """md5_string 的取值：全部按 hashlib 独立对照 + 公开测试向量断言。"""

    def test_no_argument_call_equals_empty_string_digest(self) -> None:
        """默认参数调用 `md5_string()` 等价于空串，实测为 MD5 空输入标准值。"""
        ret = bmmhash.md5_string()

        assert ret == "d41d8cd98f00b204e9800998ecf8427e"
        assert ret == hashlib.md5(b"").hexdigest()

    def test_empty_string_with_explicit_encoding_matches_default(self) -> None:
        """显式 `("", "utf-8")` 与默认调用同值（docstring 这组示例实测正确）。"""
        assert bmmhash.md5_string("", "utf-8") == bmmhash.md5_string()

    def test_docstring_examples_are_reproducible(self) -> None:
        """元测试：`bmmhash` docstring 里的 Examples 必须可复现（`NEWP-07` 的防回归网）。

        `md5_string` 的 docstring 曾把 `"hello"` 的摘要末位写成 `3`（实为 `2`）。
        只改那一个字符拦不住同类错误，所以这里用 `doctest` **实际执行** docstring
        中的全部示例：任何示例值与实现不符，本条即翻红。
        """
        results = doctest.testmod(
            bmmhash,
            optionflags=doctest.NORMALIZE_WHITESPACE,
            verbose=False,
        )

        assert results.failed == 0, f"docstring 示例与实现不符：{results.failed} 处失败"
        # 反「永真断言」：示例若被删光，本条会因 attempted==0 而失效，必须显式拦住。
        assert results.attempted > 0, "docstring 中已无可执行示例，本元测试失去约束力"

    def test_hello_digest_matches_hashlib_and_docstring(self) -> None:
        """`"hello"` 摘要与 `hashlib` 独立对照一致，并与修正后的 docstring 示例同值。

        历史（`NEWP-07`）：docstring 曾写 `'…c593'`，而实测与
        `hashlib.md5(b"hello").hexdigest()` 均为 `'…c592'` —— 实现一直是对的，
        错的是文档。2026-12-03 已按实测值修正 docstring，本条改为正向断言。
        """
        ret = bmmhash.md5_string("hello")

        assert ret == "5d41402abc4b2a76b9719d911017c592"
        assert ret == hashlib.md5(b"hello").hexdigest()

    def test_non_ascii_utf8_digest(self) -> None:
        """非 ASCII 文本按 utf-8 编码后取摘要（3 字节/字）。"""
        ret = bmmhash.md5_string("中文")

        assert ret == "a7bac2239fcdcb3a067903d8077c4a07"
        assert ret == hashlib.md5("中文".encode("utf-8")).hexdigest()

    def test_gbk_encoding_produces_different_digest(self) -> None:
        """encoding="gbk" 时摘要必须不同，证明 encoding 参数真的生效。

        这是守「实现忽略 encoding、写死 utf-8」这类退化的唯一防线。
        实测："中文" 的 utf-8 摘要 ≠ gbk 摘要（gbk 下仅 4 字节）。
        """
        as_utf8 = bmmhash.md5_string("中文")
        as_gbk = bmmhash.md5_string("中文", "gbk")

        assert as_gbk == "bcce109775e8e1972e9f5fcda3e12895"
        assert as_gbk == hashlib.md5("中文".encode("gbk")).hexdigest()
        assert as_gbk != as_utf8

    def test_encoding_name_is_normalised_case_and_underscore(self) -> None:
        """编码名大小写不敏感、下划线等价：UTF-8 / utf_8 / " utf-8 " 同值。

        这是 codec 别名解析的真实行为（实测三种写法都接受且同值）。若实现
        改成自建编码映射表，本条会红。
        """
        baseline = bmmhash.md5_string("hello", "utf-8")

        assert bmmhash.md5_string("hello", "UTF-8") == baseline
        assert bmmhash.md5_string("hello", "utf_8") == baseline
        assert bmmhash.md5_string("hello", " utf-8 ") == baseline

    def test_digest_depends_on_input_not_only_its_length(self) -> None:
        """等长不同内容的输入必须得到不同摘要（拒绝常量/长度哈希退化）。"""
        first = bmmhash.md5_string("aaa")
        second = bmmhash.md5_string("aab")

        assert len(first) == len(second)
        assert first != second


class TestMd5StringErrors:
    """md5_string 的异常路径。"""

    def test_ascii_encoding_rejects_non_ascii_text(self) -> None:
        """encoding="ascii" 对含中文文本抛 UnicodeEncodeError（实测确认）。"""
        with pytest.raises(UnicodeEncodeError) as excinfo:
            bmmhash.md5_string("中文", "ascii")

        assert "ascii" in str(excinfo.value)

    def test_ascii_encoding_rejects_latin1_char(self) -> None:
        """边界收窄：单个 U+00E9 已超 ascii 范围，但 latin-1 能编。"""
        with pytest.raises(UnicodeEncodeError):
            bmmhash.md5_string("é", "ascii")

        assert bmmhash.md5_string("é", "latin-1") == hashlib.md5("é".encode("latin-1")).hexdigest()

    def test_invalid_encoding_raises_lookup_error(self) -> None:
        """docstring 承诺的 LookupError 实测成立（无效编码名）。"""
        with pytest.raises(LookupError, match="nope-99"):
            bmmhash.md5_string("x", "nope-99")

    def test_empty_encoding_name_raises_lookup_error(self) -> None:
        """空字符串编码名同样 LookupError，实测文案为 `unknown encoding: `。"""
        with pytest.raises(LookupError, match=r"unknown encoding"):
            bmmhash.md5_string("x", "")

    def test_non_text_codec_raises_lookup_error(self) -> None:
        """base64 是 codec 但不是文本编码，实测抛 LookupError 而非 TypeError。"""
        with pytest.raises(LookupError, match="base64") as excinfo:
            bmmhash.md5_string("hello", "base64")

        assert "not a text encoding" in str(excinfo.value)

    def test_lone_surrogate_raises_unicode_encode_error(self) -> None:
        """孤立代理码位无法按 utf-8 编码，实测 UnicodeEncodeError（非 LookupError）。"""
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            bmmhash.md5_string("\ud800")


class TestMd5StringTypeGuard:
    """md5_string 的类型检查：口径与依赖版本的关系同 PH-02 / PH-03。

    bmmpy/bmmhash.py:14 的 `@typechecked` 是本函数唯一拒绝非 str 的机制。
    本机实测 typeguard==2.2.2 下抛 builtins.TypeError；在声明的 `>=4,<5`
    下将是 typeguard.TypeCheckError，故不硬断言异常类。
    """

    @pytest.mark.parametrize("bad", [123, None, b"hello", 1.5, ["a"]])
    def test_non_str_text_rejected(self, bad: Any) -> None:
        """text 传非 str 被拦，消息点名 text。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmhash.md5_string(bad)

        _assert_rejected_by_type_check(excinfo.value, "text")

    def test_non_str_encoding_rejected(self) -> None:
        """encoding 传非 str 被拦，消息点名 encoding。"""
        with pytest.raises(_typecheck_exceptions()) as excinfo:
            bmmhash.md5_string("x", 42)

        _assert_rejected_by_type_check(excinfo.value, "encoding")


class TestMd5StringInvariants:
    """md5_string 的输出不变量：稳定性与形态（不锁具体算法常量）。"""

    def test_same_input_stable_across_calls(self) -> None:
        """同一输入多次调用结果必须一致（无状态泄漏、无随机盐）。"""
        results = {bmmhash.md5_string("abc") for _ in range(5)}

        assert len(results) == 1
        assert next(iter(results)) == hashlib.md5(b"abc").hexdigest()

    def test_result_is_32_lowercase_hex_digits(self) -> None:
        """返回值恒为 32 位小写十六进制（hexdigest 形态，不得改成大写/base64）。"""
        for text in ["", "hello", "中文", "\x00\x01", "x" * 5000]:
            digest = bmmhash.md5_string(text)
            assert re.fullmatch(r"[0-9a-f]{32}", digest), repr(text)

    def test_digest_is_hexadecimal_not_base64_or_decimal(self) -> None:
        """形态细分：必须是十六进制表示，排除 int/bytes 等非十六进制退化。"""
        digest = bmmhash.md5_string("bmmpy")

        assert not digest.isdigit()
        assert int(digest, 16) >= 0
        assert isinstance(digest, str)


class TestNowTimeStrStubbed:
    """now_time_str：全部用时钟桩锁定格式，证明输出与真实时钟无关。

    桩的落点与不可用时的回退方案：
      * 首选（本文件采用）：替换 bmmdatetime 模块全局名 `datetime`。实现写的是
        `datetime.datetime.today()`，只用到这一个属性，替换后完全可控，且
        monkeypatch 自动还原、不影响其它模块。
      * 不可行方案（实测已排除）：直接给 `datetime.datetime.today` 赋值。真实
        datetime.datetime 是 C 类型，实测抛
        `TypeError: cannot set 'today' attribute of immutable type`。
      * 若实现将来改用 `from datetime import datetime` 或 `datetime.now()`：
        前者的替换点变成模块全局名 `datetime`（同本方案仍有效）；后者本文件
        的桩会失效并表现为「输出仍是真实时钟」→ 下面的等值断言翻红，届时应
        把替换点改为 patch `now`。
    """

    def test_returns_stubbed_time_verbatim(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """桩固定在 2024-01-05 06:07:08 时，返回值必须逐字等于该时刻。"""
        _install_clock(monkeypatch, datetime.datetime(2024, 1, 5, 6, 7, 8))

        assert bmmdatetime.now_time_str() == "2024-01-05 06:07:08"

    def test_zero_pads_all_fields_below_ten(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """月/日/时/分/秒均补零到两位；年份取四位（当前可达年份）。"""
        _install_clock(monkeypatch, datetime.datetime(2026, 3, 9, 0, 0, 0))

        ret = bmmdatetime.now_time_str()

        assert ret == "2026-03-09 00:00:00"
        assert ret.split(" ")[0] == "2026-03-09"

    def test_seconds_can_be_zero(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """秒为 00 的形态必须出现（不被误格式化为单位数或被截断）。"""
        _install_clock(monkeypatch, datetime.datetime(2025, 1, 1, 0, 0, 0))

        assert bmmdatetime.now_time_str().endswith(":00:00")

    def test_month_end_boundary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """月末边界 12-31 23:59:59。"""
        _install_clock(monkeypatch, datetime.datetime(2024, 12, 31, 23, 59, 59))

        assert bmmdatetime.now_time_str() == "2024-12-31 23:59:59"

    def test_month_start_boundary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """跨月边界：月末最后一秒到次月第一秒，桩切换后输出必须跟着跨月。

        这条锁的是「月/日字段随时间变化」而非被写死，防止实现误用固定串。
        """
        stub = _install_clock(monkeypatch, datetime.datetime(2024, 12, 31, 23, 59, 59))
        before = bmmdatetime.now_time_str()

        stub.fixed = datetime.datetime(2025, 1, 1, 0, 0, 0)
        after = bmmdatetime.now_time_str()

        assert before == "2024-12-31 23:59:59"
        assert after == "2025-01-01 00:00:00"

    def test_leap_day_shape(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """闰日 02-29 形态正确（年份字段不得因此错位）。"""
        _install_clock(monkeypatch, datetime.datetime(2024, 2, 29, 9, 0, 5))

        assert bmmdatetime.now_time_str() == "2024-02-29 09:00:05"

    def test_output_tracks_stub_not_real_clock(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """输出由桩决定而非真实时钟：把桩改到远离当下的时刻，输出必须跟着变。

        若实现内部另有取时间途径（time.time / datetime.now 未走模块名），
        桩改后输出不变，本条红。
        """
        far_past = datetime.datetime(1999, 9, 9, 9, 9, 9)
        stub = _install_clock(monkeypatch, far_past)

        first = bmmdatetime.now_time_str()
        stub.fixed = datetime.datetime(2001, 10, 1, 10, 10, 10)
        second = bmmdatetime.now_time_str()

        assert first == "1999-09-09 09:09:09"
        assert second == "2001-10-01 10:10:10"
        assert first != second

    def test_calls_today_on_the_module_level_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """每次调用恰好取一次当前时间（不重复取时导致跨秒不一致）。"""
        stub = _install_clock(monkeypatch, datetime.datetime(2024, 6, 15, 12, 30, 45))

        assert bmmdatetime.now_time_str() == "2024-06-15 12:30:45"
        assert stub.today_calls == 1


class TestNowTimeStrRealClock:
    """now_time_str 在真实时钟下的契约形态（不锁具体值，只锁形状与类型）。"""

    def test_return_type_is_str(self) -> None:
        """返回 str，而非 datetime 对象或 None。"""
        assert isinstance(bmmdatetime.now_time_str(), str)

    def test_real_output_matches_documented_shape(self) -> None:
        """真实时钟下形状必须是 YYYY-MM-DD HH:MM:SS（docstring 承诺的契约）。"""
        ret = bmmdatetime.now_time_str()

        assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", ret), ret
        assert len(ret) == 19

    def test_real_output_is_parseable_by_the_documented_format(self) -> None:
        """真实输出必须能被它自己声称的格式解析回来（格式串自洽性）。"""
        ret = bmmdatetime.now_time_str()

        parsed = datetime.datetime.strptime(ret, "%Y-%m-%d %H:%M:%S")

        assert parsed.strftime("%Y-%m-%d %H:%M:%S") == ret
        assert 2000 <= parsed.year <= 2100
