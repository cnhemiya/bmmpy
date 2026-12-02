# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief bmmpy.bmminput 剪贴板资源释放（审查报告 P-04）的回归测试。

本机是 Linux，`import bmmpy.bmminput` 会因缺少 pywin32 直接失败（P-01，本批不修），
所以这里不真实调用 Win32，而是：
  1. 用 sys.modules 注入伪造的 win32api / win32con / win32clipboard 三个模块，并给
     真实 ctypes 临时挂上 windll 属性（Linux 的 ctypes 不导出 windll）；
  2. 之后才动态导入被测模块，使其 `import win32clipboard` 解析到桩；
  3. 由桩记录每个 Win32 调用的次数与全局先后顺序，从而断言 CloseClipboard 的次数。

先读源码确认过的事实（决定桩打在哪，不靠猜）：
  * get_clipboard_text / set_clipboard_text 全程走 win32clipboard，**没有**任何
    windll.user32 调用，也**没有** GlobalLock / GlobalUnlock（实测 grep 计数为 0），
    所以这两个函数的资源释放只需盯住 CloseClipboard 这一个点；
  * windll.user32 只出现在 get_mouse_pos / set_mouse_pos，不在本批范围内。

第三批（P-01 惰性导入）之后，本文件的用例分成两组：
  * 「需要真走到 win32 调用」的用例继续用本文件的 `stub` fixture（见其 docstring
    里列出的三处必要条件，其中 sys.platform 伪装与 _WIN32_DEPS 缓存重置是新增的）；
  * 「证明非 Windows 上导入本身不再崩、调用才报错」的用例**不能**用任何桩，
    一律通过 `_run_fresh_interpreter()` 起独立解释器执行，避免被其它用例注入的
    sys.modules / sys.platform 污染。
"""

import ast
import ctypes
import importlib
import inspect
import json
import os
import subprocess
import sys
import types
from typing import Any, Callable, Iterator

import pytest

# 被测模块**顶层**不应再出现的 win32 模块名（惰性化后只在 _require_win32() 内出现）
_WIN32_MODULE_NAMES: tuple[str, ...] = ("win32api", "win32con", "win32clipboard")

# 依赖 win32 的 9 个公开函数，惰性化后每一个都必须在函数体第一行调用 _require_win32()
_WIN32_DEPENDENT_FUNCS: tuple[str, ...] = (
    "get_mouse_pos",
    "set_mouse_pos",
    "mouse_click",
    "mouse_db_click",
    "key_click",
    "key_combo",
    "key_clicks",
    "get_clipboard_text",
    "set_clipboard_text",
)

# 惰性化后应当从模块命名空间消失的 4 个名字
_DEFERRED_NAMES: tuple[str, ...] = _WIN32_MODULE_NAMES + ("windll",)

# 跨平台可用、**不该**被过度延迟的 ctypes 名字
_CROSS_PLATFORM_NAMES: tuple[str, ...] = ("Structure", "byref", "c_ulong")

# 仓库根目录 = tests/ 的上一级
_REPO_ROOT: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TARGET_FILE: str = os.path.join(_REPO_ROOT, "bmmpy", "bmminput.py")


def _probe(body: str, argv: tuple[str, ...] = ()) -> dict[str, Any]:
    """在全新解释器里执行 body，取回它 print 出来的 JSON。

    刻意不带任何桩、不继承 pytest 进程已被改写过的 sys.modules / sys.platform，
    这样「非 Windows 上能否导入本模块」的结论才不会被其它用例污染。body 里可用
    的名字：``m``（被测模块）、``sys``、``json``、``os``；``sys.argv[1:]`` 是 argv。

    两处硬自证（本会话在副本实验上栽过跟头，故写死在 helper 里）：
      * 子进程必须成功导入（rc == 0），否则断言消息带完整 stderr；
      * 子进程实际加载的文件必须逐字等于 ``_TARGET_FILE``（即本次被改的那个文件），
        排除 namespace package / 已安装副本 / __pycache__ 让"改的是副本、测的是原件"。

    Args:
        body: 子进程里执行的 Python 源码，最后一行须 print() 出可 JSON 解析的值。
        argv: 传给子进程 sys.argv[1:] 的参数。

    Returns:
        dict[str, Any]: 子进程输出的 JSON 对象。
    """
    prog = (
        "import json, os, sys\n"
        f"sys.path.insert(0, {_REPO_ROOT!r})\n"
        "import bmmpy.bmminput as m\n"
        "print(m.__file__, file=sys.stderr)\n"
        f"{body}\n"
    )
    result = subprocess.run(
        [sys.executable, "-B", "-c", prog, *argv],
        capture_output=True,
        text=True,
        cwd=_REPO_ROOT,
        timeout=60,
    )
    assert result.returncode == 0, (
        f"子进程执行失败 rc={result.returncode}\nstderr:\n{result.stderr}\n"
        f"stdout:\n{result.stdout}"
    )
    loaded = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else ""
    assert os.path.realpath(loaded) == os.path.realpath(
        _TARGET_FILE
    ), f"子进程加载的是 {loaded}，不是被改的 {_TARGET_FILE}"
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert lines, f"子进程没有输出 JSON；stderr:\n{result.stderr}"
    return json.loads(lines[-1])


# 非 Windows 上的模块状态探测：命名空间、win32 是否被提前加载、ctypes 符号是否仍可用
_PROBE_MODULE = """
out = {}
out["platform"] = sys.platform
out["pywin32_loaded"] = sorted(
    n for n in ("win32api", "win32con", "win32clipboard") if n in sys.modules
)
out["windll_on_ctypes"] = hasattr(__import__("ctypes"), "windll")
names = [n for n in dir(m) if not n.startswith("_")]
out["public_names"] = sorted(names)
out["deferred_present"] = sorted(n for n in
                                 ("win32api", "win32con", "win32clipboard", "windll")
                                 if n in names)
out["cross_platform_present"] = sorted(n for n in
                                       ("Structure", "byref", "c_ulong", "POINT")
                                       if n in names)
point = m.POINT(7, 9)
out["point_fields"] = [[n, t.__name__] for n, t in point._fields_]
out["point_values"] = [point.x, point.y]
out["byref_works"] = type(m.byref(point)).__name__
out["win32_dependent_funcs"] = sorted(
    n for n in names if callable(getattr(m, n))
)
print(json.dumps(out, ensure_ascii=False))
"""

# 逐个调用 9 个依赖 win32 的公开函数，记录抛出的异常类型与消息
_PROBE_CALL = """
name, args = sys.argv[1], tuple(sys.argv[2:])
out = {"func": name, "args": list(args)}
try:
    getattr(m, name)(*args)
    out["raised"] = None
    out["msg"] = ""
except BaseException as exc:
    out["raised"] = type(exc).__name__
    out["msg"] = str(exc)
out["deps_cached"] = m._WIN32_DEPS is not None
print(json.dumps(out, ensure_ascii=False))
"""

# 9 个公开函数的调用实参（守卫在函数体第一句，实参类型不影响这条路径）
_CALL_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "get_mouse_pos": (),
    "set_mouse_pos": ("0", "0"),
    "mouse_click": (),
    "mouse_db_click": (),
    "key_click": ("enter",),
    "key_combo": ("ctrl", "c"),
    "key_clicks": ("ab",),
    "get_clipboard_text": (),
    "set_clipboard_text": ("payload",),
}


def test_import_succeeds_on_non_windows_without_pywin32() -> None:
    """P-01 主修复：本机（Linux、未装 pywin32）上 import 本模块必须成功。

    惰性化之前这一步就是 ModuleNotFoundError，所以这条是整个第三批的核心用例。
    """
    probe = _probe(_PROBE_MODULE)

    assert probe["platform"] != "win32", "本用例只在非 Windows 上有意义"
    assert probe["pywin32_loaded"] == [], "环境里存在 pywin32，本用例证明力不足"
    assert probe["windll_on_ctypes"] is False, "本机 ctypes 竟有 windll，环境异常"


def test_win32_modules_not_loaded_at_import_time() -> None:
    """证明"惰性"是真的：模块导入后 sys.modules 里不得出现任何 win32 模块。"""
    probe = _probe(_PROBE_MODULE)

    assert probe["pywin32_loaded"] == []


@pytest.mark.parametrize("name", _DEFERRED_NAMES)
def test_deferred_names_absent_from_module_namespace(name: str) -> None:
    """对外行为变更实证：4 个 win32 模块级名已从 dir(bmmpy.bmminput) 消失。"""
    probe = _probe(_PROBE_MODULE)

    assert (
        name not in probe["deferred_present"]
    ), f"{name} 仍在模块命名空间里；dir() 实测={probe['deferred_present']}"


@pytest.mark.parametrize("name", _CROSS_PLATFORM_NAMES + ("POINT",))
def test_cross_platform_names_still_available(name: str) -> None:
    """反向防线：ctypes 的跨平台符号与 POINT 不得被过度延迟。"""
    probe = _probe(_PROBE_MODULE)

    assert (
        name in probe["cross_platform_present"]
    ), f"{name} 被误延迟了；模块公共名={probe['public_names']}"


def test_point_usable_on_non_windows() -> None:
    """POINT 在非 Windows 上仍可实例化并读写，且字段类型保持 c_ulong（P-05 保持原样）。"""
    probe = _probe(_PROBE_MODULE)

    assert probe["point_values"] == [7, 9]
    assert probe["point_fields"] == [["x", "c_ulong"], ["y", "c_ulong"]]
    assert (
        probe["byref_works"] == "CArgObject"
    ), f"byref() 返回了意外的 {probe['byref_works']!r}，跨平台可用性存疑"


@pytest.mark.parametrize("name", _WIN32_DEPENDENT_FUNCS)
def test_win32_function_raises_importerror_with_guidance(name: str) -> None:
    """非 Windows 上调用任一 win32 依赖函数：必须 ImportError + 中文三要素指引。

    三要素：① 点明当前平台不可用；② 给出安装命令（bmmpy[input] 或 pywin32）；
    ③ 说明仅支持 Windows。守卫若缺失，这里会变成 NameError 或 AttributeError。
    """
    probe = _probe(_PROBE_CALL, (name, *_CALL_ARGUMENTS[name]))

    assert probe["raised"] == "ImportError", (
        f"调用 {name}{probe['args']} 抛的是 {probe['raised']}，应为 ImportError；"
        f"消息：{probe['msg']!r}"
    )
    msg = probe["msg"]
    assert sys.platform in msg, f"消息未点明当前平台 {sys.platform!r} 不可用：{msg!r}"
    assert "bmmpy[input]" in msg and "pywin32" in msg, f"消息缺少安装指引：{msg!r}"
    assert "仅支持 Windows" in msg, f"消息未说明仅支持 Windows：{msg!r}"
    assert probe["deps_cached"] is False, "失败路径不应把结果写进 _WIN32_DEPS 缓存"


# 剪贴板相关的 5 个 Win32 入口，全部由桩接管
_CLIPBOARD_APIS: tuple[str, ...] = (
    "OpenClipboard",
    "EmptyClipboard",
    "SetClipboardData",
    "GetClipboardData",
    "CloseClipboard",
)

# win32api 提供的入口（第三批为覆盖鼠标/按键函数而纳入桩）
_WIN32API_APIS: tuple[str, ...] = ("mouse_event", "keybd_event")

# ctypes.windll.user32 提供的入口
_USER32_APIS: tuple[str, ...] = ("GetCursorPos", "SetCursorPos")

# 被测函数用到的全部 win32con 常量（惰性化后由 _require_win32 返回的命名空间提供）
_WIN32CON_CONSTANTS: dict[str, int] = {
    "CF_UNICODETEXT": 13,
    "KEYEVENTF_KEYUP": 2,
    "MOUSEEVENTF_LEFTDOWN": 2,
    "MOUSEEVENTF_LEFTUP": 4,
}


class FakeClipboardError(RuntimeError):
    """替代真实 pywin32 的 win32clipboard.error（其本体是 pywintypes.error 的别名）。

    本机未安装 pywin32，拿不到真类型；用 RuntimeError 子类即可保持「异常照常向上传播」
    的语义，足以验证 finally 是否把锁释放掉。
    """


class _Recorder:
    """可调用桩：记录调用参数与全局顺序，可注入副作用钩子，并可按需抛出指定异常。"""

    def __init__(self, name: str, trace: list[str]) -> None:
        """初始化记录器。

        Args:
            name: 被模拟的 Win32 函数名。
            trace: 所有记录器共享的调用顺序列表，元素为函数名。
        """
        self.name: str = name
        self.trace: list[str] = trace
        self.side_effect: BaseException | None = None
        self.return_value: Any = None
        self.hook: Callable[..., None] | None = None
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        """记录一次调用，执行钩子，必要时抛出预设异常。

        Args:
            *args: 透传的调用参数。
            **kwargs: 透传的调用参数。

        Returns:
            Any: 预设的 return_value。

        Raises:
            BaseException: 预设的 side_effect，原样抛出，不做任何包装。
        """
        self.calls.append((args, kwargs))
        self.trace.append(self.name)
        if self.hook is not None:
            self.hook(*args, **kwargs)
        if self.side_effect is not None:
            raise self.side_effect
        return self.return_value


class ClipboardStub:
    """全部 win32 入口的可控桩集合。

    名字沿用第二批（当时只覆盖剪贴板）。第三批起 `win32api` 的 `mouse_event` /
    `keybd_event` 与 `ctypes.windll.user32` 的 `GetCursorPos` / `SetCursorPos` 也在
    这里接管，但仍共用同一个 trace，因此剪贴板那 16 条用例的计数语义没有变化。
    """

    def __init__(self) -> None:
        """建立三个桩模块、win32con 常量与 windll 替身。"""
        self.trace: list[str] = []
        api_names = _CLIPBOARD_APIS + _WIN32API_APIS + _USER32_APIS
        self.recorders: dict[str, _Recorder] = {
            name: _Recorder(name, self.trace) for name in api_names
        }
        self.clipboard_module: types.ModuleType = types.ModuleType("win32clipboard")
        for name in _CLIPBOARD_APIS:
            setattr(self.clipboard_module, name, self.recorders[name])
        # 真实 pywin32 暴露 win32clipboard.error；桩同步提供，将来改成精确捕获也能跑
        self.clipboard_module.error = FakeClipboardError

        self.api_module: types.ModuleType = types.ModuleType("win32api")
        for name in _WIN32API_APIS:
            setattr(self.api_module, name, self.recorders[name])

        self.con_module: types.ModuleType = types.ModuleType("win32con")
        for name, value in _WIN32CON_CONSTANTS.items():
            setattr(self.con_module, name, value)

        # ctypes.windll 是平台专属符号（Linux 的 ctypes 不导出），必须替身
        self.user32: types.SimpleNamespace = types.SimpleNamespace(
            **{name: self.recorders[name] for name in _USER32_APIS}
        )
        self.windll: types.SimpleNamespace = types.SimpleNamespace(user32=self.user32)

        self.bmminput: Any = None

    def reset(self) -> None:
        """清空全部调用记录、钩子与预设异常，使每个用例彼此独立。"""
        self.trace.clear()
        for recorder in self.recorders.values():
            recorder.calls.clear()
            recorder.side_effect = None
            recorder.return_value = None
            recorder.hook = None

    def set_effect(self, api: str, exc: BaseException) -> None:
        """让某个 Win32 入口在下一次被调用时抛出 exc。

        Args:
            api: 桩接管的 Win32 入口名。
            exc: 要抛出的异常实例。
        """
        self.recorders[api].side_effect = exc

    def set_result(self, api: str, value: Any) -> None:
        """设定某个 Win32 入口的返回值。

        Args:
            api: 桩接管的 Win32 入口名。
            value: 返回值。
        """
        self.recorders[api].return_value = value

    def set_hook(self, api: str, hook: Callable[..., None]) -> None:
        """给某个 Win32 入口挂上调用钩子（用于模拟写回出参等真实行为）。

        Args:
            api: 桩接管的 Win32 入口名。
            hook: 与真实入口同参数的可调用对象。
        """
        self.recorders[api].hook = hook

    def count(self, api: str) -> int:
        """返回某个 Win32 入口被调用的次数。

        Args:
            api: 桩接管的 Win32 入口名。

        Returns:
            int: 调用次数。
        """
        return len(self.recorders[api].calls)

    def sequence(self) -> list[str]:
        """按真实调用先后返回 Win32 入口名序列。

        Returns:
            list[str]: 形如 ["OpenClipboard", "GetClipboardData", "CloseClipboard"]。
        """
        return list(self.trace)


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> Iterator[ClipboardStub]:
    """注入 win32 桩、伪装平台并导入被测模块；用例结束后全部复原。

    第三批把 win32 依赖改成惰性导入（P-01），桩策略随之调整，三件事缺一不可：
      1. ``sys.platform`` 必须伪装成 ``"win32"``——否则 `_require_win32()` 会在真正
         执行导入之前就因平台判定抛 ImportError，剪贴板用例根本走不到桩；
      2. 注入三个假 win32 模块与 ``ctypes.windll``（Linux 的 ctypes 不导出 windll）；
      3. **必须把模块级缓存 `_WIN32_DEPS` 置回 None**——否则上一个用例缓存的旧桩会
         被复用，本用例新建的 ClipboardStub 永远收不到调用，计数断言全部失真。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture，负责撤销 sys.modules、ctypes
            与 sys.platform 上的改动。

    Yields:
        ClipboardStub: 已就绪的桩集合，其 .bmminput 属性是被测模块。
    """
    saved_module = sys.modules.pop("bmmpy.bmminput", None)
    clip = ClipboardStub()
    monkeypatch.setitem(sys.modules, "win32api", clip.api_module)
    monkeypatch.setitem(sys.modules, "win32con", clip.con_module)
    monkeypatch.setitem(sys.modules, "win32clipboard", clip.clipboard_module)
    monkeypatch.setattr(ctypes, "windll", clip.windll, raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    clip.bmminput = importlib.import_module("bmmpy.bmminput")
    # 自证「被改文件确实是被导入的那份」：路径必须落在仓库内的 bmminput.py
    assert clip.bmminput.__file__ is not None and clip.bmminput.__file__.endswith(
        os.path.join("bmmpy", "bmminput.py")
    ), f"导入的不是预期文件：{clip.bmminput.__file__}"
    # 清掉惰性导入的缓存，保证每个用例都真正走一遍 _require_win32()
    monkeypatch.setattr(clip.bmminput, "_WIN32_DEPS", None)
    try:
        yield clip
    finally:
        # 被测模块的 sys.modules 条目必须自己清，否则污染同批次其它测试文件
        sys.modules.pop("bmmpy.bmminput", None)
        if saved_module is not None:
            sys.modules["bmmpy.bmminput"] = saved_module


# ── 读取文本：正常路径 ──────────────────────────────────────────────────


def test_get_clipboard_text_closes_clipboard_once_on_success(stub: ClipboardStub) -> None:
    """正常读取时 CloseClipboard 必须被调用恰好 1 次。"""
    stub.reset()
    stub.set_result("GetClipboardData", "hello")

    assert stub.bmminput.get_clipboard_text() == "hello"
    assert stub.count("CloseClipboard") == 1
    assert stub.sequence() == ["OpenClipboard", "GetClipboardData", "CloseClipboard"]


def test_get_clipboard_text_passes_cf_unicodetext(stub: ClipboardStub) -> None:
    """取数据仍须带 CF_UNICODETEXT 参数，确认改动没有碰调用约定。"""
    stub.reset()
    stub.set_result("GetClipboardData", "abc")

    stub.bmminput.get_clipboard_text()

    args, _kwargs = stub.recorders["GetClipboardData"].calls[0]
    assert args == (stub.con_module.CF_UNICODETEXT,)


# ── 读取文本：3 条异常路径 ──────────────────────────────────────────────


@pytest.mark.parametrize(
    "exc",
    [
        FakeClipboardError(-1, "OpenClipboard ok, GetClipboardData failed", None),
        UnicodeDecodeError("utf-16-le", b"\x00\x00", 0, 1, "unexpected end of data"),
        KeyboardInterrupt("Ctrl+C while holding the clipboard lock"),
    ],
    ids=["get-data-fails", "decode-error", "keyboard-interrupt-baseexception"],
)
def test_get_clipboard_text_closes_once_when_get_data_fails(
    stub: ClipboardStub, exc: BaseException
) -> None:
    """GetClipboardData 抛任何异常（含 BaseException）时，锁仍必须被释放恰好 1 次。"""
    stub.reset()
    stub.set_effect("GetClipboardData", exc)

    with pytest.raises(type(exc)):
        stub.bmminput.get_clipboard_text()

    assert stub.count("CloseClipboard") == 1
    assert stub.count("OpenClipboard") == 1
    assert stub.sequence() == ["OpenClipboard", "GetClipboardData", "CloseClipboard"]


def test_get_clipboard_text_does_not_close_when_open_fails(stub: ClipboardStub) -> None:
    """OpenClipboard 自身失败时不得去关闭一把没打开的锁（否则会把故障换成二次报错）。"""
    stub.reset()
    stub.set_effect("OpenClipboard", FakeClipboardError(5, "access denied", None))

    with pytest.raises(FakeClipboardError):
        stub.bmminput.get_clipboard_text()

    assert stub.count("CloseClipboard") == 0
    assert stub.count("GetClipboardData") == 0


# ── 写入文本：正常路径 ──────────────────────────────────────────────────


def test_set_clipboard_text_closes_clipboard_once_on_success(stub: ClipboardStub) -> None:
    """正常写入时四个调用各 1 次，且 CloseClipboard 收尾。"""
    stub.reset()

    stub.bmminput.set_clipboard_text("写中文也要正常")

    assert stub.sequence() == [
        "OpenClipboard",
        "EmptyClipboard",
        "SetClipboardData",
        "CloseClipboard",
    ]
    assert stub.count("CloseClipboard") == 1


# ── 写入文本：4 条异常路径 ──────────────────────────────────────────────


@pytest.mark.parametrize(
    ("api", "exc"),
    [
        ("EmptyClipboard", FakeClipboardError(-1, "EmptyClipboard failed", None)),
        ("SetClipboardData", FakeClipboardError(-1, "SetClipboardData failed", None)),
        (
            "SetClipboardData",
            UnicodeEncodeError("utf-16-le", "\ud800", 0, 1, "surrogates not allowed"),
        ),
        ("EmptyClipboard", KeyboardInterrupt("Ctrl+C while writing the clipboard")),
    ],
    ids=[
        "empty-clipboard-fails",
        "set-data-fails",
        "encode-error",
        "keyboard-interrupt-baseexception",
    ],
)
def test_set_clipboard_text_closes_once_on_failure(
    stub: ClipboardStub, api: str, exc: BaseException
) -> None:
    """清空或写入阶段抛异常（含 BaseException）时，锁仍必须被释放恰好 1 次。"""
    stub.reset()
    stub.set_effect(api, exc)

    with pytest.raises(type(exc)):
        stub.bmminput.set_clipboard_text("payload")

    assert stub.count("CloseClipboard") == 1
    assert stub.count("OpenClipboard") == 1
    # CloseClipboard 必须是最后一次调用，不能排在失败调用之前
    assert stub.sequence()[-1] == "CloseClipboard"


def test_set_clipboard_text_does_not_close_when_open_fails(stub: ClipboardStub) -> None:
    """OpenClipboard 失败时不得调用 EmptyClipboard 与 CloseClipboard。"""
    stub.reset()
    stub.set_effect("OpenClipboard", FakeClipboardError(5, "access denied", None))

    with pytest.raises(FakeClipboardError):
        stub.bmminput.set_clipboard_text("payload")

    assert stub.count("CloseClipboard") == 0
    assert stub.count("EmptyClipboard") == 0


# ── 语义保持：异常不得被吞掉或包装 ──────────────────────────────────────


def test_exception_object_propagates_unchanged(stub: ClipboardStub) -> None:
    """修复只加 finally，不得改变对外行为：原异常对象必须原样抛出。"""
    stub.reset()
    boom = FakeClipboardError(-1, "must not be swallowed", None)
    stub.set_effect("GetClipboardData", boom)

    with pytest.raises(FakeClipboardError) as caught:
        stub.bmminput.get_clipboard_text()

    assert caught.value is boom
    assert stub.count("CloseClipboard") == 1


# ── 结构护栏：防止将来有人把 finally 删掉 ──────────────────────────────


def test_win32_imports_live_only_inside_the_gate(stub: ClipboardStub) -> None:
    """守卫：win32 与 windll 的导入语句只能出现在 `_require_win32()` 内部。

    第三批把依赖改成惰性导入（P-01），这条用例锁住两件事，防止改法被悄悄回退：
      1. 模块**顶层**不得再出现 win32api / win32con / win32clipboard / windll 的导入；
      2. 全文件出现的 win32 模块名必须恰好等于桩提供的这 3 个——既不允许多（否则
         出现没桩覆盖的隐藏依赖，比如已被删掉的 win32gui 复活），也不允许少。

    Args:
        stub: 已注入桩的被测模块集合。
    """
    path = inspect.getsourcefile(stub.bmminput)
    assert path is not None, "取不到被测模块的源文件路径"
    with open(path, encoding="utf-8") as fp:
        tree = ast.parse(fp.read())

    def imported_names(node: ast.AST) -> set[str]:
        """收集一个 import 语句引入的顶层名字；`from ctypes import ...` 一律不计。

        Args:
            node: ast.Import 或 ast.ImportFrom 节点。

        Returns:
            set[str]: 被导入的名字集合。
        """
        if isinstance(node, ast.Import):
            return {alias.name.split(".")[0] for alias in node.names}
        if isinstance(node, ast.ImportFrom) and node.module != "ctypes":
            return {alias.name for alias in node.names}
        return set()

    top_imports: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            top_imports |= imported_names(node)

    gate = next(
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_require_win32"
    )
    gate_imports: set[str] = set()
    for node in ast.walk(gate):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            gate_imports |= imported_names(node)
        if isinstance(node, ast.ImportFrom) and node.module == "ctypes":
            gate_imports |= {a.name for a in node.names}

    all_win32 = {n for n in (top_imports | gate_imports) if n.startswith("win32")}

    assert not (
        top_imports & set(_DEFERRED_NAMES)
    ), f"顶层又出现了需要延迟的名字: {sorted(top_imports & set(_DEFERRED_NAMES))}"
    assert all_win32 == set(_WIN32_MODULE_NAMES), (
        f"未桩化的 win32 依赖: {sorted(all_win32 - set(_WIN32_MODULE_NAMES))}；"
        f"多余（可清理）的桩: {sorted(set(_WIN32_MODULE_NAMES) - all_win32)}"
    )
    assert {"win32api", "win32clipboard", "win32con", "windll"} <= gate_imports


@pytest.mark.parametrize("func_name", _WIN32_DEPENDENT_FUNCS)
def test_every_win32_function_guards_on_first_line(stub: ClipboardStub, func_name: str) -> None:
    """守卫：9 个依赖 win32 的公开函数，函数体第一句都必须是 _require_win32()。

    这是惰性导入方案的主要防线：少一个守卫，那个函数在非 Windows 上就会抛
    NameError 而不是可理解的 ImportError。

    Args:
        stub: 已注入桩的被测模块集合。
        func_name: 被检查的函数名。
    """
    source = inspect.getsource(getattr(stub.bmminput, func_name))
    func_node = ast.parse(source).body[0]
    first = func_node.body[1] if _is_docstring(func_node.body[0]) else func_node.body[0]

    assert isinstance(first, (ast.Assign, ast.Expr)), f"{func_name} 第一句结构异常"
    call = first.value if isinstance(first, ast.Assign) else first.value
    assert isinstance(call, ast.Call) and isinstance(
        call.func, ast.Name
    ), f"{func_name} 函数体第一句不是对 _require_win32() 的调用或赋值"
    assert (
        call.func.id == "_require_win32"
    ), f"{func_name} 第一句调用的是 {call.func.id}，应为 _require_win32"


def _is_docstring(node: ast.stmt) -> bool:
    """判断语句节点是否是纯字符串字面量（函数 docstring）。

    Args:
        node: 待判断的语句节点。

    Returns:
        bool: 是 docstring 返回 True。
    """
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def _called_names(stmts: list[Any]) -> set[str]:
    """收集语句列表里出现的所有被调用属性名。

    Args:
        stmts: ast 语句节点列表。

    Returns:
        set[str]: 形如 {"CloseClipboard"} 的属性调用名集合。
    """
    names: set[str] = set()
    for node in ast.walk(ast.Module(body=stmts, type_ignores=[])):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            names.add(node.func.attr)
    return names


@pytest.mark.parametrize("func_name", ["get_clipboard_text", "set_clipboard_text"])
def test_lock_release_lives_in_finally_clause(stub: ClipboardStub, func_name: str) -> None:
    """静态锁死结构：CloseClipboard 必须写在 try 的 finally 子句里，且只写在那里。

    这条不依赖 Windows，是行为用例之外的第二重防线：将来谁把 finally 改回普通
    顺序语句，本用例立刻红。桩 fixture 在这里的作用是让被测模块能被导入。

    Args:
        stub: 已注入桩的被测模块集合。
        func_name: 被检查的函数名。
    """
    source = inspect.getsource(getattr(stub.bmminput, func_name))
    func_node = ast.parse(source).body[0]
    try_nodes = [n for n in ast.walk(func_node) if isinstance(n, ast.Try)]

    assert try_nodes, f"{func_name} 已不存在 try 语句"
    releases = [n for n in try_nodes if "CloseClipboard" in _called_names(n.finalbody)]
    assert releases, f"{func_name} 的 CloseClipboard 不在 finally 子句里"
    for try_node in releases:
        assert "CloseClipboard" not in _called_names(
            try_node.body
        ), f"{func_name} 的 try 体里也调用了 CloseClipboard，异常路径将重复释放"


# ── 第三批：惰性化后，其余 7 个公开函数仍能正常走到桩 ────────────────────


def test_get_mouse_pos_reads_coordinates_back(stub: ClipboardStub) -> None:
    """GetCursorPos 写回的值应被读回，顺带证明 byref 与 POINT 没被过度延迟。"""
    stub.reset()

    def write_back(addr: Any) -> None:
        """把桩坐标写进 GetCursorPos 收到的那个 POINT 指针。

        Args:
            addr: 被测函数用 byref() 传进来的指针。
        """
        point = ctypes.cast(addr, ctypes.POINTER(stub.bmminput.POINT)).contents
        point.x, point.y = 1234, 567

    stub.set_hook("GetCursorPos", write_back)

    assert stub.bmminput.get_mouse_pos() == (1234, 567)
    assert stub.count("GetCursorPos") == 1


def test_set_mouse_pos_forwards_coordinates(stub: ClipboardStub) -> None:
    """set_mouse_pos 应把坐标原样转给 user32.SetCursorPos。"""
    stub.reset()

    stub.bmminput.set_mouse_pos(10, 20)

    assert stub.recorders["SetCursorPos"].calls[0][0] == (10, 20)


def test_mouse_click_uses_win32con_flags(stub: ClipboardStub) -> None:
    """mouse_click 应发 LEFTDOWN + LEFTUP 两个事件，常量取自惰性导入的 win32con。"""
    stub.reset()

    stub.bmminput.mouse_click()

    flags = [call[0][0] for call in stub.recorders["mouse_event"].calls]
    assert flags == [
        _WIN32CON_CONSTANTS["MOUSEEVENTF_LEFTDOWN"],
        _WIN32CON_CONSTANTS["MOUSEEVENTF_LEFTUP"],
    ]


def test_mouse_db_click_fires_four_events(stub: ClipboardStub) -> None:
    """双击应是 down/up 两轮，共 4 个鼠标事件。"""
    stub.reset()

    stub.bmminput.mouse_db_click()

    assert stub.count("mouse_event") == 4


def test_key_click_presses_and_releases_mapped_vk(stub: ClipboardStub) -> None:
    """key_click 用 VK_CODE 查表按下再松开，KEYEVENTF_KEYUP 来自惰性导入的 win32con。"""
    stub.reset()

    stub.bmminput.key_click("enter")

    calls = [call[0] for call in stub.recorders["keybd_event"].calls]
    vk_code = stub.bmminput.VK_CODE["enter"]
    up_flag = _WIN32CON_CONSTANTS["KEYEVENTF_KEYUP"]
    assert calls[0] == (vk_code, 0, 0, 0)
    assert calls[1] == (vk_code, 0, up_flag, 0)


def test_key_combo_presses_then_releases_in_reverse(stub: ClipboardStub) -> None:
    """组合键应按 key1、key2 顺序按下，再逆序松开。"""
    stub.reset()

    stub.bmminput.key_combo("ctrl", "c")

    calls = [call[0] for call in stub.recorders["keybd_event"].calls]
    vk1 = stub.bmminput.VK_CODE["ctrl"]
    vk2 = stub.bmminput.VK_CODE["c"]
    up_flag = _WIN32CON_CONSTANTS["KEYEVENTF_KEYUP"]
    assert [call[0] for call in calls] == [vk1, vk2, vk2, vk1]
    assert [call[2] for call in calls] == [0, 0, up_flag, up_flag]


def test_key_clicks_presses_every_character(stub: ClipboardStub) -> None:
    """key_clicks 逐字符走 key_click：N 个字符应产生 2N 次键盘事件。"""
    stub.reset()

    stub.bmminput.key_clicks("ab")

    assert stub.count("keybd_event") == 4


def test_require_win32_result_is_cached(stub: ClipboardStub) -> None:
    """第二次调用不再重新导入，而是复用 _WIN32_DEPS 缓存的同一对象。"""
    stub.reset()

    first = stub.bmminput._require_win32()
    second = stub.bmminput._require_win32()

    assert first is second is stub.bmminput._WIN32_DEPS
    assert first.win32clipboard is stub.clipboard_module
    assert first.win32api is stub.api_module
    assert first.windll is stub.windll
