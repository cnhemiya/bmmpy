# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2
@author  cnhemiya@qq.com
@date    2024-10-28 00:04

@brief 模拟按键，windows 版

依赖 pywin32 与 ctypes.windll，功能仅在 Windows 上可用。为了让本模块在非 Windows
平台上也能被正常导入（不再抛 ModuleNotFoundError / ImportError），win32 相关依赖
全部采用**惰性导入**：模块顶层只保留跨平台可用的 ctypes 符号与常量表，真正的
win32 依赖由各函数体第一行的 _require_win32() 统一获取并缓存。

.. note::
   惰性导入带来一处对外行为变更：模块级名 ``win32api``、``win32con``、
   ``win32clipboard``、``windll`` 不再出现在 ``dir(bmmpy.bmminput)`` 中，
   ``bmmpy.bmminput.win32clipboard`` 这类访问方式随之失效。需要直接调用这些库时，
   请在调用方自行 ``import win32clipboard``。
"""

import sys
import time
from ctypes import Structure, byref, c_ulong
from types import SimpleNamespace

VK_CODE = {
    "backspace": 0x08,
    "tab": 0x09,
    "clear": 0x0C,
    "enter": 0x0D,
    "shift": 0x10,
    "ctrl": 0x11,
    "alt": 0x12,
    "pause": 0x13,
    "caps_lock": 0x14,
    "esc": 0x1B,
    "spacebar": 0x20,
    "page_up": 0x21,
    "page_down": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left_arrow": 0x25,
    "up_arrow": 0x26,
    "right_arrow": 0x27,
    "down_arrow": 0x28,
    "select": 0x29,
    "print": 0x2A,
    "execute": 0x2B,
    "print_screen": 0x2C,
    "ins": 0x2D,
    "del": 0x2E,
    "help": 0x2F,
    "0": 0x30,
    "1": 0x31,
    "2": 0x32,
    "3": 0x33,
    "4": 0x34,
    "5": 0x35,
    "6": 0x36,
    "7": 0x37,
    "8": 0x38,
    "9": 0x39,
    "a": 0x41,
    "b": 0x42,
    "c": 0x43,
    "d": 0x44,
    "e": 0x45,
    "f": 0x46,
    "g": 0x47,
    "h": 0x48,
    "i": 0x49,
    "j": 0x4A,
    "k": 0x4B,
    "l": 0x4C,
    "m": 0x4D,
    "n": 0x4E,
    "o": 0x4F,
    "p": 0x50,
    "q": 0x51,
    "r": 0x52,
    "s": 0x53,
    "t": 0x54,
    "u": 0x55,
    "v": 0x56,
    "w": 0x57,
    "x": 0x58,
    "y": 0x59,
    "z": 0x5A,
    "numpad_0": 0x60,
    "numpad_1": 0x61,
    "numpad_2": 0x62,
    "numpad_3": 0x63,
    "numpad_4": 0x64,
    "numpad_5": 0x65,
    "numpad_6": 0x66,
    "numpad_7": 0x67,
    "numpad_8": 0x68,
    "numpad_9": 0x69,
    "multiply_key": 0x6A,
    "add_key": 0x6B,
    "separator_key": 0x6C,
    "subtract_key": 0x6D,
    "decimal_key": 0x6E,
    "divide_key": 0x6F,
    "F1": 0x70,
    "F2": 0x71,
    "F3": 0x72,
    "F4": 0x73,
    "F5": 0x74,
    "F6": 0x75,
    "F7": 0x76,
    "F8": 0x77,
    "F9": 0x78,
    "F10": 0x79,
    "F11": 0x7A,
    "F12": 0x7B,
    "F13": 0x7C,
    "F14": 0x7D,
    "F15": 0x7E,
    "F16": 0x7F,
    "F17": 0x80,
    "F18": 0x81,
    "F19": 0x82,
    "F20": 0x83,
    "F21": 0x84,
    "F22": 0x85,
    "F23": 0x86,
    "F24": 0x87,
    "num_lock": 0x90,
    "scroll_lock": 0x91,
    "left_shift": 0xA0,
    "right_shift ": 0xA1,
    "left_control": 0xA2,
    "right_control": 0xA3,
    "left_menu": 0xA4,
    "right_menu": 0xA5,
    "browser_back": 0xA6,
    "browser_forward": 0xA7,
    "browser_refresh": 0xA8,
    "browser_stop": 0xA9,
    "browser_search": 0xAA,
    "browser_favorites": 0xAB,
    "browser_start_and_home": 0xAC,
    "volume_mute": 0xAD,
    "volume_Down": 0xAE,
    "volume_up": 0xAF,
    "next_track": 0xB0,
    "previous_track": 0xB1,
    "stop_media": 0xB2,
    "play/pause_media": 0xB3,
    "start_mail": 0xB4,
    "select_media": 0xB5,
    "start_application_1": 0xB6,
    "start_application_2": 0xB7,
    "attn_key": 0xF6,
    "crsel_key": 0xF7,
    "exsel_key": 0xF8,
    "play_key": 0xFA,
    "zoom_key": 0xFB,
    "clear_key": 0xFE,
    "+": 0xBB,
    ",": 0xBC,
    "-": 0xBD,
    ".": 0xBE,
    "/": 0xBF,
    "`": 0xC0,
    ";": 0xBA,
    "[": 0xDB,
    "\\": 0xDC,
    "]": 0xDD,
    '"': 0xDE,
    "`": 0xC0,
}


class POINT(Structure):
    _fields_ = [("x", c_ulong), ("y", c_ulong)]


# ctypes 的 Structure / byref / c_ulong 在 Linux、macOS 等所有平台上都可用，所以上面的
# POINT 与下面的 VK_CODE 留在模块顶层照常定义，**不需要**延迟；真正平台专属的只有
# ctypes.windll 和三个 pywin32 模块，它们只出现在 _require_win32() 内部。
_WIN32_DEPS: SimpleNamespace | None = None


def _require_win32() -> SimpleNamespace:
    """惰性导入并缓存 Windows 专属依赖。

    只在本模块的 Windows 专属函数被真正调用时才执行导入，所以在 Linux、macOS 上
    ``import bmmpy.bmminput`` 本身不会失败，只有调用这些函数时才抛 ImportError。
    导入成功后结果缓存进模块级 ``_WIN32_DEPS``，后续调用不再重复导入。

    Returns:
        SimpleNamespace: 含 ``win32api``、``win32con``、``win32clipboard``、
            ``windll`` 四个属性的命名空间。

    Raises:
        ImportError: 当前平台不是 Windows，或 pywin32 未安装；消息中给出安装指引。
    """
    global _WIN32_DEPS
    if _WIN32_DEPS is not None:
        return _WIN32_DEPS
    if sys.platform != "win32":
        reason = f"当前平台 {sys.platform!r} 不是 Windows，ctypes 在该平台不导出 windll"
    else:
        try:
            import win32api
            import win32clipboard
            import win32con
            from ctypes import windll
        except ImportError as exc:
            reason = f"依赖 pywin32 未安装或不可用：{exc}"
        else:
            _WIN32_DEPS = SimpleNamespace(
                win32api=win32api,
                win32con=win32con,
                win32clipboard=win32clipboard,
                windll=windll,
            )
            return _WIN32_DEPS
    raise ImportError(
        f"bmmpy.bmminput 仅支持 Windows。原因：{reason}。"
        '请安装依赖：pip install "bmmpy[input]"（或 pip install pywin32）。'
        "非 Windows 平台无法使用本模块，请改用跨平台方案（如 pynput）。"
    )


def get_mouse_pos():
    """
    获取鼠标位置

    Returns:
        (x, y): 鼠标当前位置的坐标

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装。
    """
    deps = _require_win32()
    po = POINT()
    deps.windll.user32.GetCursorPos(byref(po))
    return int(po.x), int(po.y)


def set_mouse_pos(x, y):
    """
    设置鼠标位置

    Args:
        x: 新的 x 坐标
        y: 新的 y 坐标
    """
    deps = _require_win32()
    deps.windll.user32.SetCursorPos(x, y)


def mouse_click(x=None, y=None):
    """
    单击鼠标按键

    Args:
        x, y: 要单击的坐标位置

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装。
    """
    deps = _require_win32()
    if x is not None and y is not None:
        set_mouse_pos(x, y)
        time.sleep(0.05)
    deps.win32api.mouse_event(deps.win32con.MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
    deps.win32api.mouse_event(deps.win32con.MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
    time.sleep(0.01)


def mouse_db_click(x=None, y=None):
    """
    双击鼠标按键

    Args:
        x, y: 要双击的坐标位置

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装。
    """
    deps = _require_win32()
    if x is not None and y is not None:
        set_mouse_pos(x, y)
        time.sleep(0.05)
    deps.win32api.mouse_event(deps.win32con.MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
    deps.win32api.mouse_event(deps.win32con.MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
    deps.win32api.mouse_event(deps.win32con.MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
    deps.win32api.mouse_event(deps.win32con.MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
    time.sleep(0.01)


def key_click(key):
    """
    按键单击

    Args:
        key: 要按下的键名

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装。
    """
    deps = _require_win32()
    deps.win32api.keybd_event(VK_CODE[key], 0, 0, 0)
    deps.win32api.keybd_event(VK_CODE[key], 0, deps.win32con.KEYEVENTF_KEYUP, 0)
    time.sleep(0.01)


def key_combo(key1, key2):
    """
    按组合按键

    Args:
        key1: 第一个键名
        key2: 第二个键名

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装。
    """
    deps = _require_win32()
    deps.win32api.keybd_event(VK_CODE[key1], 0, 0, 0)
    deps.win32api.keybd_event(VK_CODE[key2], 0, 0, 0)
    deps.win32api.keybd_event(VK_CODE[key2], 0, deps.win32con.KEYEVENTF_KEYUP, 0)
    deps.win32api.keybd_event(VK_CODE[key1], 0, deps.win32con.KEYEVENTF_KEYUP, 0)
    time.sleep(0.01)


def key_clicks(s=""):
    """
    连续单击按键

    Args:
        s: 要按下的键序列

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装。
    """
    # 先取一次依赖：让不支持的平台在按下第一个键之前就失败，而不是半途崩
    _require_win32()
    for c in s:
        key_click(c)


def get_clipboard_text():
    """
    获取剪切板文本

    剪贴板锁的释放由 try/finally 保证：无论取数据成功还是抛出异常，
    CloseClipboard 都会被调用恰好一次。OpenClipboard 自身失败时不会进入
    try 块，因此也不会去关闭一把没有打开的锁。

    Returns:
        str: 剪切板中的文本内容

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装（此时尚未打开剪贴板）。
        pywintypes.error: 底层 win32clipboard 调用失败时原样向上抛出；
            抛出前剪贴板锁已经释放。
    """
    deps = _require_win32()
    deps.win32clipboard.OpenClipboard()
    try:
        txt = deps.win32clipboard.GetClipboardData(deps.win32con.CF_UNICODETEXT)
    finally:
        # 取数据成功与否都要释放锁，否则本进程永久占用剪贴板，全机其他程序读不到（P-04）
        deps.win32clipboard.CloseClipboard()
    return txt


def set_clipboard_text(txt):
    """
    设置剪切板文本

    剪贴板锁的释放由 try/finally 保证：无论清空或写入是否抛出异常，
    CloseClipboard 都会被调用恰好一次。OpenClipboard 自身失败时不会进入
    try 块，因此也不会去关闭一把没有打开的锁。

    Args:
        txt (str): 要设置的文本内容

    Raises:
        ImportError: 当前平台非 Windows，或 pywin32 未安装（此时尚未打开剪贴板）。
        pywintypes.error: 底层 win32clipboard 调用失败时原样向上抛出；
            抛出前剪贴板锁已经释放。
    """
    deps = _require_win32()
    deps.win32clipboard.OpenClipboard()
    try:
        deps.win32clipboard.EmptyClipboard()
        deps.win32clipboard.SetClipboardData(deps.win32con.CF_UNICODETEXT, txt)
    finally:
        # 置入失败同样必须释放锁；成功时 CloseClipboard 也不会破坏已置入的数据（P-04）
        deps.win32clipboard.CloseClipboard()
