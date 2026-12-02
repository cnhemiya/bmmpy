# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief `bmmpy.adbhelper.adbutils.AdbUtils.screenResolution` / `deviceList` 的业务解析回归测试。

缺陷与变更编号出自 2026-12-02 的仓库审查与 2026-12-03 的测试补强批次（原对照报告已按
维护者指示于 2026-12-03 从仓库移除，编号语义在本文件内自洽，无需外部文档即可读）：

    F-02  screenResolution 的两处下标访问会在设备输出不符合预期格式时把 **IndexError**
          逃逸给调用方：`s = a[0]`（无匹配行）与 `size[1]`（命中行内无逗号）。
          本文件第八批曾按「已知缺陷不修」的口径用 pytest.raises(IndexError) 锁定其现状。
    NEWP-09 / NEWP-10  同一函数遇到大括号 `Point{1080, 2340}` 或 `)` 前带空格时**不报错**，
          静默返回垃圾串 / 空串高度。
    NEWP-11  序列号被判可疑时 shell() 降级为空串，screenResolution 随即抛 IndexError。

    **2026-12-03 变更（`AC-08`，用户裁决修复 NEWP-09／NEWP-10）**：
          上述三类行为全部反转——解析失败统一返回 **`[]`**，不抛异常、不返回垃圾值，
          并在 `last_stderr` 以固定前缀 `<解析失败>` 留痕（附有限长度原文），同时写
          WARNING 日志（按 `C-03` 只报长度、不落设备原文）。NEWP-11 一并关闭：该场景
          返回 `[]`，且 `last_stderr` 保留优先级更高的 `<未发出请求>` 痕迹不被覆盖。
          因此本文件原 F-02 用例组（类名 TestScreenResolutionKnownDefectF02）已改写为
          TestScreenResolutionParseFailureAC08，断言从 pytest.raises 改为「== [] ＋留痕」；
          **本组用例不得改回 xfail／skip**，它们现在是 AC-08 新契约的唯一守卫。

新契约的判定口径（写在 adbutils.__parse_resolution 里，本文件按它设计用例）：
    从含 mStableDisplaySize 的行切出的宽与高**必须都是非空 ASCII 纯数字串**，否则解析失败。

样本格式的反推依据（不宣称与真机 `dumpsys display` 输出一致；真机取证见缺口清单）：
    __findAll(text, find_txt) 做的是「按 self.__linechar 切行 → 保留
    `line.find(find_txt) >= 0` 的行」——子串包含匹配，不是正则。结合解析用的四处切分：
        size = s.split(",")                      # 需要 ≥ 2 段 → 行内必须有逗号
        size[0].split("(")[-1]                    # 宽 = 第一个逗号之前、最后一个 "(" 之后
        size[1].split(")")[0].split(" ")[-1]       # 高 = 第二段里第一个 ")" 之前、最后一个空格之后
    可反推出能解析成功的行必须形如：
        <任意前缀> mStableDisplaySize <任意前缀，可含左括号> ( <宽> , <空格?><高> ) <任意后缀>
    最简形态： "mStableDisplaySize=(1080, 2340)"
    切分结果若不是纯数字（大括号写法、`)` 前带空格、脏字节替换符混入等），按 AC-08 返回 []。

`deviceList` 的 `\\r` 残留（NEWP-12）用户**未裁决**，本文件继续锁定现状，未顺手改。

跨版本说明：本文件不依赖 typeguard，断言的是纯字符串行为，Python 3.10+ 均可用。
"""

import logging
from typing import Any

import pytest

from bmmpy.adbhelper import adbutils


class _Completed:
    """最小 `subprocess.CompletedProcess` 替身，只带被测代码用到的三个属性。"""

    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class _FakeSubprocess:
    """`subprocess` 模块替身：记录 argv 并回放预置输出，绝不真起进程、绝不执行 adb。"""

    def __init__(self) -> None:
        self.calls: list[tuple[list[Any], dict[str, Any]]] = []
        self.stdout: bytes = b""
        self.returncode: int = 0
        self.stderr: bytes = b""

    def run(self, argv: list[Any], **kwargs: Any) -> _Completed:
        self.calls.append((list(argv), dict(kwargs)))
        return _Completed(self.stdout, self.stderr, self.returncode)

    # 兼容被测模块可能触及的符号（与 test_adbutils_security.py 的口径一致）
    TimeoutExpired = __import__("subprocess").TimeoutExpired
    SubprocessError = __import__("subprocess").SubprocessError
    CalledProcessError = __import__("subprocess").CalledProcessError
    CompletedProcess = _Completed
    PIPE = __import__("subprocess").PIPE
    STDOUT = __import__("subprocess").STDOUT
    DEVNULL = __import__("subprocess").DEVNULL


@pytest.fixture
def fake_sp(monkeypatch: pytest.MonkeyPatch) -> _FakeSubprocess:
    """把 adbutils 模块里的 subprocess 换成替身，返回替身本体供断言。"""
    fake = _FakeSubprocess()
    monkeypatch.setattr(adbutils, "subprocess", fake)
    return fake


@pytest.fixture
def adb(fake_sp: _FakeSubprocess) -> adbutils.AdbUtils:
    """带合法序列号的实例（走设备通路的用例需要它）。"""
    return adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")


def _last_call(fake_sp: _FakeSubprocess) -> tuple[list[Any], dict[str, Any]]:
    """取最近一次 argv 与 kwargs，并顺带断言确实发起过调用。"""
    assert fake_sp.calls, "被测代码没有发起任何调用"
    return fake_sp.calls[-1]


def _feed(fake_sp: _FakeSubprocess, text: str) -> None:
    """预置子进程 stdout（按被测实例的编码解码，故这里用 utf-8 字节）。"""
    fake_sp.stdout = text.encode("utf-8")


def _assert_parse_failure(u: adbutils.AdbUtils, expected_reason: str = "") -> None:
    """断言 AC-08 的失败侧统一形态：返回值是空列表且 last_stderr 带 `<解析失败>` 前缀。

    Args:
        u (AdbUtils): 被测实例（调用方已喂好桩输出并调过 screenResolution 之外，本函数
            自己不调用被测方法——返回值断言由调用点做，这里只查留痕）。
        expected_reason (str): 原因里必须包含的子串，空串表示不校验具体内容。
    """
    trace = u.last_stderr
    assert trace.startswith("<解析失败>"), "缺少 AC-08 约定的前缀：%r" % (trace,)
    if expected_reason:
        assert expected_reason in trace, "原因缺少 %r：%r" % (expected_reason, trace)


# ── 1. 正常路径：把 split("(")[-1] 与 split(" ")[-1] 两处切分语义锁死 ──────────

# (说明, dumpsys display 文本, 期望的 [宽, 高])
NORMAL_CASES = [
    (
        "标准形态：括号 + 逗号后一个空格",
        "DISPLAY IDENTIFICATION:\n  mStableDisplaySize=(1080, 2340)\n",
        ["1080", "2340"],
    ),
    (
        "逗号后无空格",
        "  mStableDisplaySize=(1080,2340)\n",
        ["1080", "2340"],
    ),
    (
        "两位宽高（锁 split('(')[-1] 不会把整段前缀吃掉）",
        "  mStableDisplaySize=(12, 34)\n",
        ["12", "34"],
    ),
    (
        "四位数宽高",
        "  mStableDisplaySize=(1440, 3200)\n",
        ["1440", "3200"],
    ),
    (
        "五位数宽（宽度不是恰好 4 位，防止硬编码切片）",
        "  mStableDisplaySize=(10080, 2340)\n",
        ["10080", "2340"],
    ),
    (
        "行尾带尾随空格",
        "  mStableDisplaySize=(1080, 2340)   \n",
        ["1080", "2340"],
    ),
    (
        "最后一个左括号才生效：前面还有一层括号",
        "  mStableDisplaySize=(a(1080, 2340)\n",
        ["1080", "2340"],
    ),
    (
        "高度段含空格：split(' ')[-1] 取最后一段（现状行为，非期望语义）",
        "  mStableDisplaySize=(1080, 23 40)\n",
        ["1080", "40"],
    ),
    (
        "多条匹配行只取第一条（a[0]）",
        "x mStableDisplaySize=(100, 200)\ny mStableDisplaySize=(300, 400)\n",
        ["100", "200"],
    ),
    (
        "行首含缩进与制表符也不影响（标记是子串包含匹配）",
        "\t\tmStableDisplaySize=(720, 1280)",
        ["720", "1280"],
    ),
]


@pytest.mark.parametrize("label,text,expected", NORMAL_CASES, ids=[c[0] for c in NORMAL_CASES])
def test_screen_resolution_parses_well_formed_line(
    adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess, label: str, text: str, expected: list[str]
) -> None:
    """格式符合反推结论时，返回 [宽, 高] 两个字符串（锁住两处切分语义）。

    Args:
        adb (AdbUtils): 带合法序列号的被测实例。
        fake_sp (_FakeSubprocess): subprocess 替身。
        label (str): 用例说明（仅作 ids，提升可读性）。
        text (str): 预置的 `dumpsys display` 输出。
        expected (list[str]): 期望解析出的 [宽, 高]。
    """
    del label
    _feed(fake_sp, text)

    result = adb.screenResolution()

    assert result == expected
    assert all(isinstance(item, str) for item in result), "返回值必须是 list[str]，不是 int"
    assert len(result) == 2


def test_screen_resolution_sends_the_device_command_as_single_argv(
    adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess
) -> None:
    """命令必须是设备通路整串单 argv：['adb','-s',serial,'shell','dumpsys display']。"""
    _feed(fake_sp, "  mStableDisplaySize=(1080, 2340)\n")

    adb.screenResolution()
    argv, kwargs = _last_call(fake_sp)

    assert kwargs["shell"] is False
    assert kwargs["capture_output"] is True
    assert argv == ["adb", "-s", "emulator-5554", "shell", "dumpsys display"]


def test_screen_resolution_uses_the_instance_linechar(fake_sp: _FakeSubprocess) -> None:
    """换行符取实例的 __linechar：显式改成 \\r\\n 后，按 \\r\\n 切行仍可解析。

    这条锁的是「__findAll 依赖 self.__linechar 切行」这一耦合：行分隔符不匹配时
    整段输出会被当成一行（见 test_screen_resolution_keeps_carriage_return_when_linechar_mismatch）。
    """
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554", line_char="\r\n")
    _feed(fake_sp, "junk\r\n  mStableDisplaySize=(1080, 2340)\r\n")

    assert u.screenResolution() == ["1080", "2340"]


def test_screen_resolution_keeps_carriage_return_when_linechar_mismatch(
    fake_sp: _FakeSubprocess,
) -> None:
    """行尾是 \\r\\n 而实例按 \\n 切行时，\\r 留在行尾（现状：本例恰因右括号在前而不影响结果）。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554", line_char="\n")
    _feed(fake_sp, "  mStableDisplaySize=(1080, 2340)\r\n")

    assert u.screenResolution() == ["1080", "2340"]


def test_screen_resolution_dirty_bytes_are_parse_failure_not_garbage(
    fake_sp: _FakeSubprocess,
) -> None:
    """AC-08 ⑤：脏字节被解码成 U+FFFD 混进宽度 → 非纯数字 → 返回 [] 且留痕（不抛异常）。

    第八批时这条断言的是 ['1080\ufffd', '2340']（静默垃圾值）。修复后按判定口径必须判失败：
    把替换符当分辨率交给调用方，比返回空列表危险得多（调用方 int() 会当场抛错）。
    """
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
    fake_sp.stdout = b"mStableDisplaySize=(1080\xff, 2340)\n"

    assert u.screenResolution() == []
    _assert_parse_failure(u, "非空纯数字")


# ── 2. AC-08 新契约：解析失败一律 [] + <解析失败> 留痕（禁止 xfail / skip）─────


class TestScreenResolutionParseFailureAC08:
    """锁定 **AC-08** 的失败侧契约：解析不出可信取值就返回 `[]` 并留痕。

    本组**曾**是 `TestScreenResolutionKnownDefectF02`，按「已知缺陷 F-02 不修」的口径
    用 pytest.raises(IndexError) 锁定异常逃逸现状。2026-12-03 用户裁决修复
    NEWP-09／NEWP-10（`AC-08`），行为整体反转：不抛异常、不返回垃圾值，
    统一 `[]` + `last_stderr` 前缀 `<解析失败>` + WARNING 日志（`C-03` 脱敏）。
    断言因此从 raises 改为「== [] ＋ 留痕」；**不得改回 xfail／skip**。
    """

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "Display Information (active display):\n  mDisplayId=0\n  mState=ON\n",
            "mStable,DisplaySize=(1080, 2340)\n",
            "  mstableDisPlaySize=(1080, 2340)\n",
        ],
        ids=["空输出", "无匹配行", "标记被逗号打断", "标记大小写不符"],
    )
    def test_ac08_no_matching_line_returns_empty_list(
        self, adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess, text: str
    ) -> None:
        """AC-08 ①：无匹配行（含空输出）→ `[]`，不再抛 IndexError（原 F-02 崩溃点 a[0]）。

        第 3、4 条说明标记必须**逐字连续**出现：`__findAll` 是子串包含匹配且区分大小写，
        插一个逗号或改一个字母就落到「无匹配行」这条失败路径上——同样是 []，不再是异常。
        """
        _feed(fake_sp, text)

        assert adb.screenResolution() == []
        _assert_parse_failure(adb, "未在 dumpsys display 输出中找到")

    @pytest.mark.parametrize(
        "text",
        [
            "  mStableDisplaySize=(1080 2340)\n",
            "  mStableDisplaySize: 1080x2340\n",
            "mStableDisplaySize\n",
        ],
        ids=["有括号但无逗号", "无括号也无逗号", "只有标记本体"],
    )
    def test_ac08_line_without_comma_returns_empty_list(
        self, adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess, text: str
    ) -> None:
        """AC-08 ②：命中行内无逗号 → `[]`，不再抛 IndexError（原 F-02 崩溃点 size[1]）。

        第 3 条「只有标记本体」也走这里而不是「无匹配行」：它确实匹配上了行，只是缺逗号。
        两条路径分别有原因文案（"不含逗号" / "未在…找到"），因此不会互相顶替。
        """
        _feed(fake_sp, text)

        assert adb.screenResolution() == []
        _assert_parse_failure(adb, "不含逗号")

    @pytest.mark.parametrize(
        "text,reason",
        [
            ("  mStableDisplaySize: Point{1080, 2340}\n", "非空纯数字"),
            ("  mStableDisplaySize=(1080, 2340 )\n", "非空纯数字"),
            ("mStableDisplaySize,=(1080, 2340)\n", "非空纯数字"),
            ("  mStableDisplaySize=(1080, 2340.5)\n", "非空纯数字"),
            ("  mStableDisplaySize=(１０８０, ２３４０)\n", "非空纯数字"),
            ("  mStableDisplaySize=(0x10, 0x20)\n", "非空纯数字"),
        ],
        ids=[
            "大括号 Point{…}（原 NEWP-09 静默垃圾）",
            ") 前带空格（原 NEWP-10 高度空串）",
            "标记后紧跟逗号",
            "带小数点",
            "全角数字（isdigit 会放过，isascii 挡掉）",
            "十六进制写法",
        ],
    )
    def test_ac08_non_numeric_split_returns_empty_list(
        self, adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess, text: str, reason: str
    ) -> None:
        """AC-08 ③④⑤：切分结果非「非空 ASCII 纯数字」→ `[]`，绝不返回垃圾值。

        这组用例是判定口径的直接守卫：大括号写法曾静默返回
        `['  mStableDisplaySize: Point{1080', '2340}']`，`)` 前带空格曾返回 `['1080', '']`
        ——两者都长得像成功结果，比抛异常更危险。
        """
        _feed(fake_sp, text)

        assert adb.screenResolution() == []
        _assert_parse_failure(adb, reason)

    def test_ac08_blocked_serial_keeps_the_abort_trace(
        self, fake_sp: _FakeSubprocess, caplog: pytest.LogCaptureFixture
    ) -> None:
        """NEWP-11 收口：命令被拒时返回 [] 发出数 0，且 `<未发出请求>` 不被 `<解析失败>` 覆盖。

        两条信息都要能看到：last_stderr 保留诊断价值更高的原痕迹，解析失败的原因仍进日志。
        """
        with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
            u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
            _feed(fake_sp, "  mStableDisplaySize=(1080, 2340)\n")

            assert u.screenResolution() == []

        assert fake_sp.calls == [], "可疑序列号下不得发出任何命令"
        assert u.last_stderr.startswith("<未发出请求>"), "原痕迹被覆盖：%r" % (u.last_stderr,)
        assert "设备序列号" in u.last_stderr
        assert "<解析失败>" not in u.last_stderr
        assert "未在 dumpsys display 输出中找到" in caplog.text, "解析失败的原因仍应进日志"
        assert u.device_blocked is True

    def test_ac08_parse_failure_does_not_touch_last_returncode(
        self, adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess
    ) -> None:
        """命令真的跑成功（退出码 0）但输出解析不了：只写留痕，不改写 last_returncode。"""
        fake_sp.returncode = 0
        _feed(fake_sp, "  mStableDisplaySize: Point{1080, 2340}\n")

        assert adb.screenResolution() == []
        assert adb.last_returncode == 0, "解析失败不该谎称命令没执行"
        _assert_parse_failure(adb)

    def test_ac08_log_is_redacted_and_trace_is_length_limited(
        self, adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess, caplog: pytest.LogCaptureFixture
    ) -> None:
        """C-03：WARNING 里只有长度与类型，不落设备原文；last_stderr 的原文有上限。"""
        marker_line = "  mStableDisplaySize: MODEL-X-%s" % ("A" * 400)
        with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
            _feed(fake_sp, marker_line + "\n")

            assert adb.screenResolution() == []

        assert "MODEL-X" not in caplog.text, "设备型号等原文不得进日志"
        assert "行长" in caplog.text
        assert len(adb.last_stderr) < len(marker_line) + 200, "last_stderr 的原文必须被截断"
        assert "截断" in adb.last_stderr

    def test_ac08_trace_masks_the_serial_but_keeps_the_line(self, fake_sp: _FakeSubprocess) -> None:
        """last_stderr 里的原文也走 __brief：设备自己回显的序列号被掩码（FR-04 同口径）。"""
        u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
        _feed(fake_sp, "  mStableDisplaySize=(emulator-5554, 2340)\n")

        assert u.screenResolution() == []
        assert "emulator-5554" not in u.last_stderr
        assert "e***<len=13>" in u.last_stderr


# ── 3. deviceList：补齐此前完全未执行的循环体（原 missing 917-921）─────────────

# (说明, adb devices 文本, 期望结果)
DEVICE_LIST_CASES = [
    (
        "真机形态：表头无制表符被过滤，两台设备保留",
        "List of devices attached\nemulator-5554\tdevice\n1234abcd\tunauthorized\n\n",
        [["emulator-5554", "device"], ["1234abcd", "unauthorized"]],
    ),
    ("空输出", "", []),
    ("只有表头与空行", "List of devices attached\n\n", []),
    (
        "表头行含制表符才会被当成设备（现状：不校验行含义）",
        "attached\tonly\n",
        [["attached", "only"]],
    ),
    (
        "三个设备混合状态",
        "d1\toffline\nd2\tdevice\nd3\trecovery\n",
        [["d1", "offline"], ["d2", "device"], ["d3", "recovery"]],
    ),
    ("多个制表符只保留前两段（现状：第三段被丢弃）", "a\tb\tc\n", [["a", "b"]]),
    ("制表符后为空 → 第二段是空串", "abc\t\n", [["abc", ""]]),
    ("行只有制表符 → 两段都是空串", "\t\n", [["", ""]]),
    ("纯空白行不含制表符，被过滤掉", "  \n\tx\n", [["", "x"]]),
    ("最后一行没有换行符也要解析", "emu-1\tdevice", [["emu-1", "device"]]),
    ("网络设备的 host:port 形态", "192.168.1.5:5555\tdevice\n", [["192.168.1.5:5555", "device"]]),
]


@pytest.mark.parametrize(
    "label,text,expected", DEVICE_LIST_CASES, ids=[c[0] for c in DEVICE_LIST_CASES]
)
def test_device_list_parses_tab_separated_lines(
    adb: adbutils.AdbUtils,
    fake_sp: _FakeSubprocess,
    label: str,
    text: str,
    expected: list[list[str]],
) -> None:
    """循环体逐分支覆盖：过滤规则、两段截断、空串段、无尾换行（原 0% 的 5 条语句）。

    Args:
        adb (AdbUtils): 带合法序列号的被测实例。
        fake_sp (_FakeSubprocess): subprocess 替身。
        label (str): 用例说明（仅作 ids）。
        text (str): 预置的 `adb devices` 输出。
        expected (list[list[str]]): 期望的 [[序列号, 状态], …]。
    """
    del label
    _feed(fake_sp, text)

    assert adb.deviceList() == expected


def test_device_list_hits_the_host_only_whitelist_without_device_fragment(
    fake_sp: _FakeSubprocess,
) -> None:
    """deviceList 走主机级通路：argv 恰为 ['adb','devices']，不插入 -s（既有第六批行为）。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
    _feed(fake_sp, "List of devices attached\nemu-1\tdevice\n")

    assert u.deviceList() == [["emu-1", "device"]]
    argv, kwargs = _last_call(fake_sp)
    assert argv == ["adb", "devices"]
    assert kwargs["shell"] is False


def test_device_list_still_works_with_suspect_serial(fake_sp: _FakeSubprocess) -> None:
    """可疑序列号下 deviceList 仍须可用（devices 在主机级白名单内），且不带 -s。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
    _feed(fake_sp, "List of devices attached\nemu-1\tdevice\n")

    assert u.deviceList() == [["emu-1", "device"]]
    argv, _ = _last_call(fake_sp)
    assert "-s" not in argv


def test_device_list_keeps_carriage_return_when_linechar_mismatches(
    fake_sp: _FakeSubprocess,
) -> None:
    """现状：行尾 \\r\\n 而实例按 \\n 切行时，状态字段会带上残留的 \\r（未被 strip）。

    这条锁的是「__findAll 只按 __linechar 切行、不做 strip」的耦合；在 Windows
    （linechar 为 \\r\\n）下不会出现。修不修由维护者定，本用例只记录现状。
    """
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554", line_char="\n")
    _feed(fake_sp, "List of devices attached\r\nemu-1\tdevice\r\n")

    assert u.deviceList() == [["emu-1", "device\r"]]


def test_device_list_returns_new_empty_list_each_call(
    adb: adbutils.AdbUtils, fake_sp: _FakeSubprocess
) -> None:
    """每次调用返回新列表，两次结果互不影响（防止将来改成实例态缓存）。"""
    _feed(fake_sp, "emu-1\tdevice\n")
    first = adb.deviceList()
    first.append(["被调用方改过"])

    _feed(fake_sp, "emu-2\toffline\n")
    assert adb.deviceList() == [["emu-2", "offline"]]
    assert first == [["emu-1", "device"], ["被调用方改过"]]
