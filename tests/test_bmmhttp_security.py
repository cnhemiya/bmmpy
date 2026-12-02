# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief bmmpy/bmmhttp.py 的安全回归测试，覆盖审查报告两条阻塞项。

* **H-06（协议白名单）**：非白名单协议一律 **抛 ``ValueError``**，并断言
  ``urlopen`` 调用次数为 0（未发起任何请求）、目标文件逐字节未被改动且未被创建
  （未发生任何本地文件写入）。
* **H-07（下载不得破坏原文件）**：断言各类失败路径**抛出的异常类型与 HEAD 完全一致**
  （见 ``_FAILURE_CASES`` 的类型标注与 HEAD 对照表），同时目标文件**内容逐字节不变、
  大小不变**、无 ``.part`` 残留、落盘严格发生在成功取数之后。
* **H-1（不得写出 owner 读不到的文件）**：目标权限为 ``0000`` / ``0040`` / ``0004`` 这类
  owner 段无读写位的形态时，下载必须按最小可用权限 ``mode | 0o600`` 落盘——调用方读得到
  自己刚下载的内容、group/other 段逐位不变（不放大暴露面）、``last_error`` 留下中文说明；
  ``0600`` / ``0640`` / ``0644`` 仍逐位继承。见 ``_MODE_MATRIX``。
* **H-2（scheme 判定不可退化成前缀匹配）**：新增 ``HTTP_PREFIX_LOOKALIKES`` 一族"字面以
  http 开头但 scheme 不同"的 URL，专门用来在判定被改成 ``startswith("http")`` 时翻红。
* **H-02（取数不得留下未关闭的响应对象）**：桩基类 ``_FakeResponse`` 实现了
  ``__enter__`` / ``__exit__`` / ``close()`` 并各自计数，由 ``test_*_closes_response_*`` 三组
  用例断言「成功、读途中断、解码失败等每条路径上关闭计数恰好为 1」——把 ``with`` 改回裸
  调用链会立刻让 ``enter_count`` 变成 0 而翻红。

失败信号以**异常**为准；``bmmhttp.last_error`` 只是补充诊断信息，本文件同时锁定它
「异常抛出前已写入」这一性质。全部用桩替换 ``urllib.request.urlopen``，不发真实网络请求。
"""

import http.client
import inspect
import os
import queue
import re
import socket
import stat
import threading
import urllib.error
from pathlib import Path
from types import TracebackType
from typing import Callable

import pytest

from bmmpy import bmmhttp

# 26 字节哨兵串，与审查报告「原 26 字节重要文件」的场景对齐
SENTINEL: bytes = b"0123456789" * 2 + b"abcdef"

# owner 段读写位。这里**故意独立写死**而不 import 生产代码的 _OWNER_RW_MODE：
# 测试与被测实现各自表达一次意图，才能真正构成回归锁（否则会跟着实现一起被改错）。
_OWNER_RW: int = stat.S_IRUSR | stat.S_IWUSR

# 必须被拒绝的 URL 形态：(URL 原文, 该形态的说明)
_BASE_REJECTED_URLS: list[tuple[str, str]] = [
    ("file:///etc/hostname", "报告实测的 file 三斜杠形态"),
    ("file:///etc/passwd", "file 绝对路径"),
    ("FILE:///etc/passwd", "file 全大写 scheme"),
    ("File://etc/passwd", "file 混合大小写"),
    ("file:/etc/passwd", "file 单斜杠形态"),
    ("file://", "只有 scheme 的裸 file"),
    ("file: relative.txt", "无斜杠的相对 file 形态"),
    ("  file:///etc/hostname  ", "前导加尾随空白的 file"),
    ("\tfile:///etc/hostname", "制表符前导的 file"),
    ("data:text/plain,secret", "data 内联数据"),
    ("DATA:text/plain,secret", "data 全大写"),
    ("gopher://127.0.0.1:70/x", "gopher"),
    ("ftp://127.0.0.1/pub/x", "ftp（默认不放行）"),
    ("FTp://127.0.0.1/pub/x", "ftp 混合大小写"),
    ("javascript:alert(1)", "javascript"),
    ("//etc/hostname", "省略 scheme 的协议相对形态"),
    ("", "空字符串"),
    ("example.com", "完全没有 scheme"),
    ("1http://x", "scheme 以数字开头，解析不出协议"),
    ("\\file:/x", "反斜杠混淆前缀"),
    ("http://[bad", "urlsplit 自身抛 ValueError，按不安全处理"),
]

# H-2 专用族：**字面上以 ``http`` 开头、但 scheme 根本不是 http/https** 的形态。
# 这一族的存在理由是一条实测盲区：把判定函数换成前缀匹配
# ``url.strip().lower().startswith("http")`` 后，上面 21 条拒绝用例**全部仍然通过**
# （全仓 825 条用例全绿），而 ``httpse://``、``httpx://`` 会被错误放行。⇒ 只有下面这些
# 形态能区分「按 urlsplit 解析出的 scheme 判定」与「按字符串前缀判定」两种实现，
# 属于永久回归资产，任何人不得删减。第二列的 scheme 由 urlsplit 在本机实测得出。
HTTP_PREFIX_LOOKALIKES: list[tuple[str, str]] = [
    ("httpse://evil.example/x", "scheme=httpse：与 https 只差一个字母"),
    ("HTTPSE://evil.example/x", "scheme=httpse：全大写"),
    ("  httpse://evil.example/x  ", "scheme=httpse：前导加尾随空白"),
    (" httpse:/x", "scheme=httpse：前导空白 + 单斜杠形态"),
    ("httpx://evil.example/x", "scheme=httpx：尾部多一个字母"),
    ("Httpx://evil.example/x", "scheme=httpx：混合大小写"),
    ("\thttpx://evil.example/x", "scheme=httpx：制表符前导"),
    ("httpX://evil/x", "scheme=httpx：仅末字母大写"),
    ("httpsx://evil.example/x", "scheme=httpsx：https 后多一个字母"),
    ("HTTPSX://evil.example/x", "scheme=httpsx：全大写"),
    ("http-evil://x/y", "scheme=http-evil：连字符后缀（scheme 语法允许 -）"),
    ("http-evil:/x", "scheme=http-evil：连字符后缀 + 单斜杠"),
    ("https-evil://x/y", "scheme=https-evil：https 前缀的连字符伪装"),
    ("http+unix:///s/x", "scheme=http+unix：真实存在的 scheme，但不在白名单"),
    ("http2://x", "scheme=http2：数字后缀"),
    ("httpsed://x", "scheme=httpsed：字母后缀"),
    ("httpz:x", "scheme=httpz：无斜杠的裸 scheme 形态"),
    ("http%3A//evil/x", "百分号编码的冒号：解析不出 scheme"),
    ("http%3Ax", "百分号编码冒号 + 无斜杠"),
    ("http", "只有 http 四个字母，连冒号都没有"),
    ("https//example.com", "漏掉冒号：整串退化成 path，无 scheme"),
]

REJECTED_URLS: list[tuple[str, str]] = _BASE_REJECTED_URLS + HTTP_PREFIX_LOOKALIKES

# 必须放行的 URL 形态：协议为 http/https，允许大小写变体与首尾空白
ALLOWED_URLS: list[str] = [
    "http://example.invalid/a",
    "HTTP://example.invalid/a",
    "HtTp://example.invalid/a",
    "https://example.invalid/a",
    "HTTPS://EXAMPLE.INVALID/a",
    "HtTpS://example.invalid/a",
    " http://example.invalid/a",
    "https://example.invalid/a ",
    "http:/example.invalid/a",
    # H-2 的反向锁：以下形态的 scheme 经 urlsplit 实测**确实**是 http / https
    # （单斜杠、空 authority、裸 scheme 都是合法形态）。补"前缀伪装族"拒绝用例时
    # 极易把它们误拒，故与上面的拒绝族同时上锁。
    "http:/x",
    "http:/example.invalid/a",
    "https:/example.invalid/a",
    "HTTPS:/example.invalid/a",
    " https:/example.invalid ",
    "http:///example.invalid/a",
    "https:",
    "http:",
    "https:/",
]

REJECTED_IDS: list[str] = [
    str(index) + "-" + (url if url else "empty") for index, (url, _) in enumerate(REJECTED_URLS)
]


def _raiser(exc: BaseException) -> Callable[[], object]:
    """返回一个「调用即抛出 exc」的响应工厂，便于在列表里内联失败场景。

    Args:
        exc: 要抛出的异常实例。

    Returns:
        Callable[[], object]: 无参工厂。
    """

    def handler() -> object:
        raise exc

    return handler


# 取数失败场景：(场景名, 响应工厂, HEAD 在同一场景抛出的异常类型)
# 第三列逐一取自 `git show HEAD:bmmpy/bmmhttp.py` 的实测结果，不得凭印象修改。
_FAILURE_CASES: list[tuple[str, Callable[[], object], type[BaseException]]] = [
    (
        "connection_refused",
        _raiser(urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))),
        urllib.error.URLError,
    ),
    (
        "http_error_500",
        _raiser(urllib.error.HTTPError("http://x", 500, "Internal Server Error", None, None)),
        urllib.error.HTTPError,
    ),
    (
        "mid_read_connection_reset",
        lambda: _ExplodingResponse(ConnectionResetError(104, "Connection reset by peer")),
        ConnectionResetError,
    ),
    (
        "mid_read_incomplete_read",
        lambda: _ExplodingResponse(http.client.IncompleteRead(b"half-written")),
        http.client.IncompleteRead,
    ),
    (
        "mid_read_timeout",
        lambda: _ExplodingResponse(socket.timeout("timed out during read")),
        socket.timeout,
    ),
    (
        "dns_failure",
        _raiser(urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))),
        urllib.error.URLError,
    ),
    (
        "bad_status_line",
        _raiser(http.client.BadStatusLine("garbage-status-line")),
        http.client.BadStatusLine,
    ),
]

_FAILURE_IDS: list[str] = [name for name, _, _ in _FAILURE_CASES]


class _FakeResponse:
    """模拟 ``urlopen`` 返回对象的桩：支持 ``with``，并把关闭动作变成可断言的计数。

    被测代码用 ``with urllib.request.urlopen(...) as response:`` 取数（H-02），所以桩必须
    和真实的 ``http.client.HTTPResponse`` 一样具备 ``__enter__`` / ``__exit__`` / ``close()``。
    三个计数器（``enter_count`` / ``exit_count`` / ``close_count``）用来把「响应确被关闭」
    钉成断言：若有人把产品代码改回裸调用链，``enter_count`` 会立刻变成 0。``__exit__`` 固定
    返回 ``False``，与 ``IOBase`` 及 ``tempfile._TemporaryFileWrapper`` 两条真实链路一致，
    绝不吞掉主异常——这也是"异常类型与 HEAD 逐字一致"能在加 ``with`` 后继续成立的前提。
    """

    def __init__(self, payload: bytes) -> None:
        """记录一份响应体，并把三个计数器与 closed 标志清零。

        Args:
            payload: read() 要返回的字节内容。
        """
        self._payload = payload
        self.enter_count: int = 0
        self.exit_count: int = 0
        self.close_count: int = 0
        self.closed: bool = False

    def __enter__(self) -> "_FakeResponse":
        """进入上下文，计数后返回自身（与 ``HTTPResponse.__enter__`` 行为一致）。

        Returns:
            _FakeResponse: 桩自身，供 ``as`` 绑定。
        """
        self.enter_count += 1
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> bool:
        """退出上下文：一律关闭响应，且**永不吞异常**。

        Args:
            exc_type: 退出时正在传播的异常类型，正常退出为 None。
            exc: 退出时正在传播的异常实例，正常退出为 None。
            tb: 回溯对象，正常退出为 None。

        Returns:
            bool: 恒为 False（返回 True 会把主异常咽掉，那会破坏异常语义）。
        """
        self.exit_count += 1
        self.close()
        return False

    def close(self) -> None:
        """记录一次关闭。刻意累计而不做幂等短路，以便断言「恰好关了一次」。"""
        self.close_count += 1
        self.closed = True

    def read(self, amt: int | None = None) -> bytes:
        """返回预设的响应体。

        Args:
            amt: 读取字节数，桩实现忽略该参数并一次返回全部。

        Returns:
            bytes: 预设响应体。
        """
        return self._payload


class _ExplodingResponse(_FakeResponse):
    """read() 必定抛错的响应对象，用于模拟「读取中途断流」。"""

    def __init__(self, exc: BaseException) -> None:
        """记录读取阶段要抛出的异常。

        Args:
            exc: read() 抛出的异常实例。
        """
        super().__init__(b"")
        self._exc = exc

    def read(self, amt: int | None = None) -> bytes:
        """直接抛出预设异常。

        Args:
            amt: 读取字节数，忽略。

        Returns:
            bytes: 永不返回，必定抛出。

        Raises:
            BaseException: 构造时传入的异常。
        """
        raise self._exc


def _install_fake_urlopen(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[], object],
    responses: list[_FakeResponse] | None = None,
) -> list[str]:
    """把 urllib.request.urlopen 换成桩，并返回记录调用入参的列表。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture，用于自动还原。
        handler: 无参工厂，返回响应对象或抛出异常。
        responses: 可选的响应收集器。工厂每产出一个 ``_FakeResponse`` 就追加一份，供
            「响应是否被关闭」一类用例读取计数器（H-02）。工厂自身先抛异常的场景
            （连接被拒、DNS 失败、5xx、畸形状态行）不会有任何追加——此时 ``with``
            尚未建立，确实没有需要关闭的对象。

    Returns:
        list[str]: 每次被调用时追加一条 URL 记录，其长度即 urlopen 调用次数。
    """
    calls: list[str] = []

    def fake_urlopen(url: object, *args: object, **kwargs: object) -> object:
        calls.append(str(url))
        response = handler()
        if responses is not None and isinstance(response, _FakeResponse):
            responses.append(response)
        return response

    monkeypatch.setattr(bmmhttp.urllib.request, "urlopen", fake_urlopen)
    return calls


def _forbid_request(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """安装一个「一旦被调用就立刻让测试失败」的 urlopen 桩。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。

    Returns:
        list[str]: 调用记录列表（期望恒为空）。
    """

    def handler() -> None:
        raise AssertionError("非白名单协议必须零请求：urlopen 不应被调用")

    return _install_fake_urlopen(monkeypatch, handler)


def _write_sentinel(path: str) -> None:
    """在指定路径写入 26 字节哨兵串。

    Args:
        path: 目标文件路径。
    """
    with open(path, "wb") as sink:
        sink.write(SENTINEL)


def _read_bytes(path: str) -> bytes:
    """读取文件全部字节。

    Args:
        path: 文件路径。

    Returns:
        bytes: 文件内容。
    """
    with open(path, "rb") as source:
        return source.read()


def _list_names(dir_path: str) -> list[str]:
    """返回目录内文件名列表（已排序），用于断言无临时文件残留。

    Args:
        dir_path: 目录路径。

    Returns:
        list[str]: 排序后的文件名列表。
    """
    return sorted(os.listdir(dir_path))


def _assert_target_intact(target: str) -> None:
    """只断言目标文件内容与大小未被改动（不检查目录里还有别的什么文件）。

    Args:
        target: 目标文件路径。
    """
    assert os.path.exists(target)
    assert _read_bytes(target) == SENTINEL
    assert os.path.getsize(target) == 26


def _assert_target_untouched(target: str, tmp_dir: str) -> None:
    """断言目标文件内容与大小完全未变，且目录里没有多余文件。

    Args:
        target: 目标文件路径。
        tmp_dir: 目标文件所在目录。
    """
    _assert_target_intact(target)
    # 目录里只应有目标文件本身：没有 .part，也没有任何别的临时产物
    assert _list_names(tmp_dir) == [os.path.basename(target)]


def test_sentinel_length_is_26() -> None:
    """自检：哨兵串确实是报告里的 26 字节。"""
    assert len(SENTINEL) == 26


@pytest.mark.parametrize(("url", "reason"), REJECTED_URLS, ids=REJECTED_IDS)
def test_scheme_rejected_by_helper(url: str, reason: str) -> None:
    """私有判定函数应把这些形态全部判为不允许（畸形形态矩阵，逻辑本轮未改）。

    Args:
        url: 待判定的 URL 原文。
        reason: 该形态的说明，仅用于失败时定位。
    """
    assert bmmhttp._is_allowed_scheme(url) is False, reason


@pytest.mark.parametrize("url", ALLOWED_URLS)
def test_scheme_allowed_by_helper(url: str) -> None:
    """http/https 的大小写变体、首尾空白形态都应判定为允许。

    Args:
        url: 待判定的 URL 原文。
    """
    assert bmmhttp._is_allowed_scheme(url) is True, url


def test_http_prefix_lookalikes_are_rejected_despite_their_prefix() -> None:
    """H-2 根因锁定：这一族**确实**以 ``http`` 开头，所以前缀匹配必然错放到它们。

    本用例一次锁两件事：① 族内每条 URL 都满足 ``url.strip().lower().startswith("http")``
    （即"前缀匹配"这一错误实现会把它们全部放行，这正是曾经的测试盲区）；② 真正的判定函数
    把它们全部判为不允许。两个断言同时成立，就永久记录了「按 scheme 判定」与「按前缀判定」
    的行为差异——谁想把判定退化成前缀匹配，这里会立刻指出差异，而不必依赖变异测试。
    """
    for url, reason in HTTP_PREFIX_LOOKALIKES:
        assert url.strip().lower().startswith("http"), f"该形态必须能骗过前缀匹配: {reason}"
        assert bmmhttp._is_allowed_scheme(url) is False, reason


def test_lookalike_family_is_rejected_by_both_public_functions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-2 收口：两个公开函数对整族前缀伪装形态都要抛 ValueError 且零请求。

    与参数化用例的差别在于这里逐条遍历整族，任何一条被放行都能在一次运行里全数暴露，
    便于把失败清单直接贴进审查材料。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    for url, reason in HTTP_PREFIX_LOOKALIKES:
        target = str(tmp_path / "lookalike.bin")
        _write_sentinel(target)
        calls = _forbid_request(monkeypatch)

        with pytest.raises(ValueError, match="白名单"):
            bmmhttp.get_data_by_re(url, r".+")

        with pytest.raises(ValueError, match="白名单"):
            bmmhttp.download_data(url, target)

        assert calls == [], reason
        _assert_target_untouched(target, str(tmp_path))


def test_legitimate_single_slash_forms_are_still_allowed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-2 反向锁：补拒绝族不得把合法的 ``http:/`` 单斜杠等形态一起误拒。

    ``http:/x`` 的 scheme 经 urlsplit 实测就是 ``http``，属白名单；若有人为了挡前缀伪装
    形态而收紧成"必须以 :// 结尾"，本用例立刻翻红。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    body = "命中 42".encode("utf-8")
    for url in ("http:/x", "https:/example.invalid/a", "https:", "http:///example.invalid/a"):
        calls = _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(body))
        assert bmmhttp.get_data_by_re(url, r"\d+") == ["42"], url
        assert len(calls) == 1, url

        target = str(tmp_path / "legit.bin")
        calls = _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW"))
        assert bmmhttp.download_data(url, target) is None, url
        assert _read_bytes(target) == b"NEW", url
        assert _list_names(str(tmp_path)) == ["legit.bin"], url
        assert bmmhttp.last_error is None, url


@pytest.mark.parametrize(("url", "reason"), REJECTED_URLS, ids=REJECTED_IDS)
def test_get_data_by_re_rejects_scheme_with_value_error(
    url: str,
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_data_by_re 对非白名单协议：抛 ValueError、零请求、原因可见。

    Args:
        url: 非白名单 URL。
        reason: 该形态的说明。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    calls = _forbid_request(monkeypatch)

    with pytest.raises(ValueError, match="白名单|无法解析"):
        bmmhttp.get_data_by_re(url, r".+")

    assert calls == []
    assert bmmhttp.last_error is not None and "get_data_by_re" in bmmhttp.last_error, reason


@pytest.mark.parametrize(("url", "reason"), REJECTED_URLS, ids=REJECTED_IDS)
def test_download_data_rejects_scheme_without_touching_disk(
    url: str,
    reason: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """download_data 对非白名单协议：抛 ValueError 之前目标文件分毫未动、零请求。

    Args:
        url: 非白名单 URL，含报告实测的 file:// 读取本机文件形态。
        reason: 该形态的说明。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    calls = _forbid_request(monkeypatch)

    with pytest.raises(ValueError, match="白名单|无法解析"):
        bmmhttp.download_data(url, target)

    assert calls == []
    _assert_target_untouched(target, str(tmp_path))
    assert bmmhttp.last_error is not None and "download_data" in bmmhttp.last_error, reason


@pytest.mark.parametrize(
    ("url", "needle"),
    [
        ("file:///etc/hostname", "file"),
        ("data:text/plain,secret", "data"),
        ("gopher://127.0.0.1:70/x", "gopher"),
        ("ftp://127.0.0.1/pub/x", "ftp"),
        ("//etc/hostname", "无 scheme"),
        ("http://[bad", "无法解析"),
    ],
)
def test_reject_message_names_actual_scheme(
    url: str,
    needle: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """拒绝消息必须写明实际协议（或解析失败），便于排障与审计。

    Args:
        url: 非白名单 URL。
        needle: 期望出现在消息里的协议标识。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _forbid_request(monkeypatch)

    with pytest.raises(ValueError) as caught:
        bmmhttp.get_data_by_re(url, r".+")

    assert needle in str(caught.value)


@pytest.mark.parametrize("url", ALLOWED_URLS)
def test_get_data_by_re_allows_http_and_https(
    url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """白名单协议应放行到请求层，并正常返回正则匹配结果。

    Args:
        url: http/https 形态的 URL。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    body = "访问 42 次，编号 7".encode("utf-8")
    calls = _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(body))

    assert bmmhttp.get_data_by_re(url, r"\d+") == ["42", "7"]
    assert len(calls) == 1
    assert bmmhttp.last_error is None


@pytest.mark.parametrize("url", ALLOWED_URLS)
def test_download_data_allows_http_and_https(
    url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """白名单协议应真正落盘，且不留临时文件。

    Args:
        url: http/https 形态的 URL。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "out.bin")
    calls = _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW-PAYLOAD"))

    assert bmmhttp.download_data(url, target) is None
    assert len(calls) == 1

    assert _read_bytes(target) == b"NEW-PAYLOAD"
    assert _list_names(str(tmp_path)) == ["out.bin"]
    assert bmmhttp.last_error is None


def test_file_url_can_no_longer_read_local_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """报告 H-06 的读取复现场景必须失效：读不到 /etc/hostname，且抛 ValueError。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    calls = _forbid_request(monkeypatch)

    with pytest.raises(ValueError):
        bmmhttp.get_data_by_re("file:///etc/hostname", r".+")

    assert calls == []


def test_file_url_can_no_longer_copy_local_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """报告 H-06 的落盘复现场景必须失效：file:// 下载既不落盘也非零退出。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "stolen.txt")
    calls = _forbid_request(monkeypatch)

    with pytest.raises(ValueError):
        bmmhttp.download_data("file:///etc/hostname", target)

    assert calls == []
    assert not os.path.exists(target)
    assert _list_names(str(tmp_path)) == []


@pytest.mark.parametrize("case", _FAILURE_CASES, ids=_FAILURE_IDS)
def test_download_failure_raises_head_compatible_type(
    case: tuple[str, Callable[[], object], type[BaseException]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07 核心：失败必须抛与 HEAD 同一类型的异常，且原文件逐字节不变、无残留。

    Args:
        case: (场景名, 响应工厂, HEAD 异常类型) 三元组。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _name, factory, expected = case
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    calls = _install_fake_urlopen(monkeypatch, factory)

    with pytest.raises(expected):
        bmmhttp.download_data("http://download.invalid/big", target)

    assert len(calls) == 1
    _assert_target_untouched(target, str(tmp_path))
    assert bmmhttp.last_error is not None  # 补充诊断信息，不是唯一失败信号


@pytest.mark.parametrize("case", _FAILURE_CASES, ids=_FAILURE_IDS)
def test_download_failure_does_not_create_placeholder_file(
    case: tuple[str, Callable[[], object], type[BaseException]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """目标文件原本不存在时，失败后也不应出现 0 字节占位文件。

    Args:
        case: (场景名, 响应工厂, HEAD 异常类型) 三元组。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _name, factory, expected = case
    target = str(tmp_path / "brand-new.bin")
    _install_fake_urlopen(monkeypatch, factory)

    with pytest.raises(expected):
        bmmhttp.download_data("http://download.invalid/big", target)

    assert not os.path.exists(target)
    assert _list_names(str(tmp_path)) == []


@pytest.mark.parametrize("case", _FAILURE_CASES, ids=_FAILURE_IDS)
def test_download_data_closes_response_on_every_exit_path(
    case: tuple[str, Callable[[], object], type[BaseException]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-02 关键锁定：取数阶段的每一条退出路径，响应对象都必须已经关闭（关闭计数恰为 1）。

    靶心是「响应已到手、``read()`` 中途抛错」这三条（断流 / IncompleteRead / 读超时）：
    裸调用写法下响应对象连名字都没有，异常一抛就直接冒泡，响应与其底层连接一起悬着
    （实测关闭计数为 0）。包进 ``with`` 后必须是 1。
    工厂在产出响应对象之前就抛错的场景（连接被拒 / DNS 失败 / 5xx / 畸形状态行）里
    ``with`` 根本还没建立，不存在可关的对象，因此断言「没有响应对象产出」即可。

    Args:
        case: (场景名, 响应工厂, HEAD 异常类型) 三元组。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _name, factory, expected = case
    responses: list[_FakeResponse] = []
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    _install_fake_urlopen(monkeypatch, factory, responses)

    with pytest.raises(expected):
        bmmhttp.download_data("http://download.invalid/big", target)

    if responses:
        assert len(responses) == 1
        assert responses[0].enter_count == 1  # 经过 with 建立；裸调用这里会是 0
        assert responses[0].exit_count == 1  # 经 __exit__ 收尾，而非手工 close
        assert responses[0].close_count == 1  # 关闭恰好一次
        assert responses[0].closed is True
    else:
        # 取数最早期就失败：无响应对象产出，with 未建立，与裸调用行为一致
        assert responses == []
    _assert_target_untouched(target, str(tmp_path))  # 关闭动作不得影响"原文件完好"


def test_download_data_closes_response_on_success(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-02 成功路径同样要关闭：正常下载返回时响应已 close，且只 close 一次。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    responses: list[_FakeResponse] = []
    target = str(tmp_path / "out.bin")
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW-PAYLOAD"), responses)

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert len(responses) == 1
    for response in responses:
        assert (response.enter_count, response.exit_count) == (1, 1)  # 经 with 建立并收尾
        assert (response.close_count, response.closed) == (1, True)  # 恰好关闭一次
    assert _read_bytes(target) == b"NEW-PAYLOAD"


def test_get_data_by_re_closes_response_on_success_and_on_decode_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-02 的另一半：``get_data_by_re`` 的成功路径与解码失败路径都必须已关闭响应。

    解码失败（``UnicodeDecodeError``）发生在 ``with`` 块**内部**，是最容易漏的一条：
    裸调用链 ``urlopen(url).read().decode(...)`` 里响应对象从未被命名，异常一抛就没人能关它。
    本用例同时验证 ``__exit__`` 没有把这条异常咽掉（异常类型仍为 UnicodeDecodeError）。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    responses: list[_FakeResponse] = []
    _install_fake_urlopen(
        monkeypatch,
        lambda: _FakeResponse("命中 42 次".encode("utf-8")),
        responses,
    )
    assert bmmhttp.get_data_by_re("http://download.invalid/", r"\d+") == ["42"]
    assert len(responses) == 1  # 必须真的产出了响应对象，否则下面的循环会空过
    for response in responses:
        assert (response.enter_count, response.exit_count) == (1, 1)  # 经 with 建立并收尾
        assert (response.close_count, response.closed) == (1, True)  # 恰好关闭一次

    responses.clear()
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"\xff\xfe\x00bad"), responses)
    with pytest.raises(UnicodeDecodeError):
        bmmhttp.get_data_by_re("http://download.invalid/", r".+")
    assert len(responses) == 1
    assert responses[0].enter_count == 1
    assert responses[0].close_count == 1  # 解码异常也没妨碍关闭
    assert responses[0].closed is True


@pytest.mark.parametrize(
    ("factory", "expected"),
    [
        (
            _raiser(urllib.error.URLError(ConnectionRefusedError(111, "refused"))),
            urllib.error.URLError,
        ),
        (
            _raiser(urllib.error.HTTPError("http://x", 404, "Not Found", None, None)),
            urllib.error.HTTPError,
        ),
        (lambda: _ExplodingResponse(http.client.IncompleteRead(b"x")), http.client.IncompleteRead),
        (lambda: _FakeResponse(b"\xff\xfe\x00bad"), UnicodeDecodeError),
        (_raiser(http.client.BadStatusLine("garbage")), http.client.BadStatusLine),
    ],
    ids=["url_error", "http_404", "incomplete_read", "bad_utf8", "bad_status_line"],
)
def test_get_data_by_re_failure_raises_head_compatible_type(
    factory: Callable[[], object],
    expected: type[BaseException],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_data_by_re 的各类取数/解码失败同样保持 HEAD 的异常类型（不静默返回空）。

    Args:
        factory: 响应工厂。
        expected: HEAD 在同场景抛出的异常类型。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _install_fake_urlopen(monkeypatch, factory)

    with pytest.raises(expected):
        bmmhttp.get_data_by_re("http://download.invalid/", r".+")

    assert bmmhttp.last_error is not None


def test_download_writes_only_after_response_is_received(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07 顺序证明：请求发出的那一刻，磁盘上一切都还没动。

    旧实现先 ``open(file_name, "wb+")`` 再请求，所以「请求发出时」文件已被截断；
    新实现必须先取到数据再落盘，因此桩里看到的应当是原文件完好、目录里没有临时文件。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    observed: dict[str, object] = {}

    def handler() -> object:
        observed["content_at_request"] = _read_bytes(target)
        observed["size_at_request"] = os.path.getsize(target)
        observed["entries_at_request"] = _list_names(str(tmp_path))
        return _FakeResponse(b"fresh")

    _install_fake_urlopen(monkeypatch, handler)

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert observed["content_at_request"] == SENTINEL
    assert observed["size_at_request"] == 26
    assert observed["entries_at_request"] == ["important.bin"]
    assert _read_bytes(target) == b"fresh"
    assert _list_names(str(tmp_path)) == ["important.bin"]
    assert bmmhttp.last_error is None


def test_missing_parent_dir_raises_filenotfounderror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """父目录不存在：抛 FileNotFoundError（与 HEAD 同类型），且不创建目录或文件。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    missing_parent = str(tmp_path / "nope")
    target = os.path.join(missing_parent, "out.bin")
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"x"))

    with pytest.raises(FileNotFoundError):
        bmmhttp.download_data("http://download.invalid/ok", target)

    assert not os.path.exists(missing_parent)
    assert _list_names(str(tmp_path)) == []


def test_target_is_directory_raises_isadirectoryerror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """目标是一个已存在的目录：抛 IsADirectoryError（与 HEAD 同类型）。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "adir")
    os.mkdir(target)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"x"))

    with pytest.raises(IsADirectoryError):
        bmmhttp.download_data("http://download.invalid/ok", target)

    assert _list_names(str(tmp_path)) == ["adir"]
    assert _list_names(target) == []


def test_empty_file_name_raises_filenotfounderror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """退化入参 ``file_name=""``：抛 FileNotFoundError，与 HEAD 保持同一类型。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    monkeypatch.chdir(tmp_path)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"x"))

    with pytest.raises(FileNotFoundError):
        bmmhttp.download_data("http://download.invalid/ok", "")

    assert _list_names(str(tmp_path)) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root 忽略权限位，无法构造不可写目录")
def test_download_to_unwritable_dir_raises_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """目标目录不可写（本地错误）：抛 PermissionError，原文件不被破坏、无残留。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"x"))
    os.chmod(str(tmp_path), 0o555)
    try:
        with pytest.raises(PermissionError):
            bmmhttp.download_data("http://download.invalid/ok", target)
    finally:
        os.chmod(str(tmp_path), 0o755)

    _assert_target_untouched(target, str(tmp_path))


def test_write_failure_during_fsync_keeps_original_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """写入落盘阶段失败（注入 ENOSPC）：抛 OSError，原文件不变、临时文件被清掉。

    注入点是 ``os.fsync``：新实现用 ``os.open`` 创建临时文件，不再经过 ``builtins.open``，
    所以改在 fsync 处模拟，验证的仍是「写盘阶段失败」这一族行为。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"x" * 4096))

    def fake_fsync(fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(bmmhttp.os, "fsync", fake_fsync)

    with pytest.raises(OSError, match="No space left"):
        bmmhttp.download_data("http://download.invalid/ok", target)

    _assert_target_untouched(target, str(tmp_path))


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
def test_existing_target_mode_is_inherited_like_head(
    mode: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """权限继承不回退：目标已存在时，下载后权限位与下载前逐位相同（等价 HEAD）。

    HEAD 用 ``open(target, "wb+")`` 复用目标 inode，权限天然不变；改名方案必须显式对齐。

    Args:
        mode: 下载前给目标设置的权限位。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "secret.bin")
    _write_sentinel(target)
    os.chmod(target, mode)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"new"))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert stat.S_IMODE(os.stat(target).st_mode) == mode
    assert _read_bytes(target) == b"new"
    assert _list_names(str(tmp_path)) == ["secret.bin"]


# H-1 权限决策表：(下载前目标权限, 期望的下载后权限, 是否应触发兜底留痕)。
# 期望值来自实现的兜底策略，并已逐条实测复核：owner 段读写位是下限，缺失者补成
# ``mode | 0o600``；group / other 段一律逐位保留（不扩大暴露面）；owner 读写齐全者原样
# 继承（0600 / 0640 / 0644 三者与 HEAD 的实测结果逐位一致）。
_MODE_MATRIX: list[tuple[int, int, bool]] = [
    (0o000, 0o600, True),  # 无人可读的病态权限：兜底成 owner 专属读写
    (0o400, 0o600, True),  # owner 只读：补 owner 写位，可读主体集合不变
    (0o040, 0o640, True),  # owner 无任何权限、同组只读：group 位原样保留
    (0o004, 0o604, True),  # owner 无任何权限、其他用户只读：other 位原样保留
    (0o600, 0o600, False),  # 合理受限权限：逐位继承，不得放宽成 0644
    (0o640, 0o640, False),  # 合理受限权限：逐位继承
    (0o644, 0o644, False),  # 常规权限：逐位继承
    (0o444, 0o644, True),  # 全局只读（AC-01 报备的"可覆盖"场景）：只补 owner 写位
]

_MODE_IDS: list[str] = [
    f"in-{initial:o}-out-{expected:o}-fallback-{str(fell_back).lower()}"
    for initial, expected, fell_back in _MODE_MATRIX
]


@pytest.mark.parametrize(("initial", "expected", "fell_back"), _MODE_MATRIX, ids=_MODE_IDS)
def test_download_never_produces_a_file_the_owner_cannot_read(
    initial: int,
    expected: int,
    fell_back: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-1 端到端：无论目标权限多苛刻，下载后 owner 必须读得到自己刚下载的内容。

    一次断言同时锁住三条要求：① 内容可读（否则"下载成功"无意义）；② 不放大暴露面
    （group / other 段逐位不变，0600 仍是 0600、0640 仍是 0640）；③ 兜底必须留痕，
    而未兜底时 ``last_error`` 必须保持安静。

    Args:
        initial: 下载前给目标设置的权限位。
        expected: 期望的下载后权限位。
        fell_back: 该输入是否应触发兜底。
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    os.chmod(target, initial)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW"))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    result = stat.S_IMODE(os.stat(target).st_mode)
    assert result == expected  # 决策表：继承结果 or 兜底结果
    assert _read_bytes(target) == b"NEW"  # ① owner 读得到刚下载的内容
    assert result & 0o077 == initial & 0o077  # ② group / other 段一个 bit 都没多
    assert result & _OWNER_RW == _OWNER_RW  # ② owner 读写位是下限
    assert _list_names(str(tmp_path)) == ["important.bin"]  # 无 .part 残留
    if fell_back:  # ③ 触发兜底要可观测
        assert bmmhttp.last_error is not None
        assert "目标权限对 owner 不可读/写" in bmmhttp.last_error
        assert "最小可用权限" in bmmhttp.last_error
        assert oct(expected) in bmmhttp.last_error
    else:
        assert bmmhttp.last_error is None  # 正常继承不得制造噪音


@pytest.mark.parametrize(("initial", "expected", "fell_back"), _MODE_MATRIX, ids=_MODE_IDS)
def test_desired_mode_matrix(
    initial: int,
    expected: int,
    fell_back: bool,
    tmp_path: Path,
) -> None:
    """决策表的纯函数级复核：``_desired_mode`` 的继承值、兜底值与留痕文案。

    与端到端用例的区别是这里不经过下载流程，能确认「兜底发生在权限计算这一步」，
    因此 ``os.fchmod`` 一定拿到的就是兜底后的值。

    Args:
        initial: 目标文件的权限位。
        expected: 期望的权限计算结果。
        fell_back: 该输入是否应触发兜底。
        tmp_path: pytest 临时目录 fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    os.chmod(target, initial)
    pending = str(tmp_path / "pending.part")
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        mode, reason = bmmhttp._desired_mode(fd, target)
    finally:
        os.close(fd)

    assert mode == expected
    assert mode & 0o077 == initial & 0o077  # 只动 owner 段
    if fell_back:
        assert reason is not None
        assert oct(initial) in reason  # 文案里要说清"继承来了什么"
    else:
        assert reason is None


def test_desired_mode_falls_back_when_umask_denies_owner_read(tmp_path: Path) -> None:
    """H-1 的下限同样约束「目标不存在」分支：极端 umask 也不能写出 owner 读不到的新文件。

    本用例是全文件唯一动用进程级 ``os.umask()`` 的地方：它是被测分支（umask 把新建文件
    掩成 0000）成立的前提，无法用桩替代。窗口只有 ``os.open`` 一行，且立刻在 ``finally``
    里恢复原值；pytest 在本仓库为单进程顺序执行，不存在并发建文件被改掩码的风险。

    Args:
        tmp_path: pytest 临时目录 fixture。
    """
    original_umask = os.umask(0o777)
    try:
        pending = str(tmp_path / "pending.part")
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    finally:
        os.umask(original_umask)
    try:
        mode, reason = bmmhttp._desired_mode(fd, str(tmp_path / "brand-new.bin"))
    finally:
        os.close(fd)

    assert stat.S_IMODE(os.stat(pending).st_mode) == 0o000  # umask 确实把新文件掩成了 0000
    assert mode == 0o600  # 兜底把它拉回 owner 可读可写
    assert reason is not None and "umask" in reason


def test_permission_fallback_is_still_applied_before_any_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-1 不得重新打开 CWE-377 窗口：兜底后的权限照样在写入任何字节之前生效。

    若有人把兜底改成"先按 0000 写、写完再补救"，``at_fchmod`` 的 size 就不再是 0，
    且 ``requested_mode`` 不再是 0600，本用例立刻翻红。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    payload = b"SENSITIVE-DATA" * 3
    target = str(tmp_path / "locked.bin")
    _write_sentinel(target)
    os.chmod(target, 0o000)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(payload))
    samples = _capture_write_window(monkeypatch, str(tmp_path))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert samples["requested_mode"] == (0o600, 0)  # fchmod 拿到的就是兜底后的值
    assert samples["at_fchmod"][1] == 0  # 收紧权限先于任何字节
    assert samples["at_fsync"] == (0o600, len(payload))
    assert samples["before_replace"] == (0o600, len(payload))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert _read_bytes(target) == payload


def test_fallback_leaves_last_error_note_but_download_still_succeeds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """兜底是「成功但降级」：函数正常返回，``last_error`` 只留中文说明，不代表失败。

    锁住这条口径是为了防止后人把"下载后 last_error 非 None"误当成失败信号来处理，
    也防止有人反过来把留痕删掉（那会让 0000 目标的降级重新变成无声的）。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "locked.bin")
    _write_sentinel(target)
    os.chmod(target, 0o000)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW"))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert bmmhttp.last_error is not None
    assert "已按最小可用权限 0o600 落盘" in bmmhttp.last_error
    assert "未新增任何组/其他用户权限" in bmmhttp.last_error
    # 下一次调用开始时照旧复位：降级说明不会污染后续调用的成败判读
    assert bmmhttp.download_data("http://download.invalid/ok", target) is None
    assert bmmhttp.last_error is None


def test_symlink_to_unreadable_target_also_gets_owner_access(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-1 与 CWE-59 的交叉场景：目标是指向 0000 文件的符号链接时，链接被替换且兜底生效。

    被指向的文件权限照抄同样会产出无人可读的结果，因此权限判定跟随符号链接取到的 mode
    做兜底；而落盘仍是 ``os.replace`` 替换链接本身，不透过链接写。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    victim = tmp_path.parent / f"victim-{tmp_path.name}.bin"
    victim.write_bytes(SENTINEL)
    os.chmod(str(victim), 0o000)
    link = str(tmp_path / "download.bin")
    os.symlink(str(victim), link)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW"))

    assert bmmhttp.download_data("http://download.invalid/ok", link) is None

    assert not os.path.islink(link)  # 链接被普通文件替换
    assert stat.S_IMODE(os.stat(link).st_mode) == 0o600  # 兜底生效
    assert _read_bytes(link) == b"NEW"  # owner 读得到
    # 被指向的文件权限仍是 0000，owner 读不动它，但 owner 有权 chmod 自己的文件，
    # 故先恢复可读再核对内容，证明「替换的是链接本身，不是链接指向的文件」。
    victim.chmod(0o600)
    assert victim.read_bytes() == SENTINEL  # 链接指向的文件分毫未动
    victim.unlink()


def test_new_file_mode_matches_plain_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """目标不存在时新建文件的权限必须等于同目录 ``open(path, "wb")`` 的实际结果。

    即「沿用进程 umask」这条既有行为不因 fchmod 改造而改变；用同目录建参照文件来比对，
    避免在用例里调用进程级 ``os.umask()``（那会影响同进程的其他代码）。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"new"))
    reference = str(tmp_path / "reference.bin")
    with open(reference, "wb") as sink:
        sink.write(b"x")
    expected = stat.S_IMODE(os.stat(reference).st_mode)
    target = str(tmp_path / "brand-new.bin")

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert stat.S_IMODE(os.stat(target).st_mode) == expected


def _capture_write_window(
    monkeypatch: pytest.MonkeyPatch,
    tmp_dir: str,
) -> dict[str, tuple[int, int]]:
    """给 os.fchmod / os.fsync / os.replace 打点，采集临时文件各时刻的 (权限, 字节数)。

    三个采样点覆盖临时文件生命周期的关键边界：收紧权限的当口、数据全部写入之后、
    原子改名之前。其中 fsync 采样还额外按「攻击者的手法」走一遍目录枚举 + stat，
    证明防护靠的是权限位，而不是临时文件名的随机性。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
        tmp_dir: 目标与临时文件所在目录。

    Returns:
        dict[str, tuple[int, int]]: 采样点名字到 (权限位, 文件大小) 的映射。
    """
    samples: dict[str, tuple[int, int]] = {}
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace

    def spy_fchmod(fd: int, mode: int) -> None:
        st = os.fstat(fd)
        samples["at_fchmod"] = (stat.S_IMODE(st.st_mode), st.st_size)
        samples["requested_mode"] = (mode, 0)
        return real_fchmod(fd, mode)

    def spy_fsync(fd: int) -> None:
        st = os.fstat(fd)
        samples["at_fsync"] = (stat.S_IMODE(st.st_mode), st.st_size)
        found = [n for n in os.listdir(tmp_dir) if n.endswith(".part")]
        assert len(found) == 1, found
        st_dir = os.stat(os.path.join(tmp_dir, found[0]))
        samples["at_fsync_via_listdir"] = (stat.S_IMODE(st_dir.st_mode), st_dir.st_size)
        return real_fsync(fd)

    def spy_replace(src: str, dst: str) -> None:
        st = os.stat(src)
        samples["before_replace"] = (stat.S_IMODE(st.st_mode), st.st_size)
        return real_replace(src, dst)

    monkeypatch.setattr(bmmhttp.os, "fchmod", spy_fchmod)
    monkeypatch.setattr(bmmhttp.os, "fsync", spy_fsync)
    monkeypatch.setattr(bmmhttp.os, "replace", spy_replace)
    return samples


def _prepare_0600_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: bytes) -> str:
    """铺好「0600 敏感目标 + 返回 payload 的 urlopen 桩」，返回目标路径。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
        payload: 桩响应体。

    Returns:
        str: 目标文件路径。
    """
    target = str(tmp_path / "secret.bin")
    _write_sentinel(target)
    os.chmod(target, 0o600)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(payload))
    return target


def test_tmp_file_mode_is_restricted_before_any_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CWE-377 窗口证明之一：fchmod 发生时文件还是空的，改名前已是目标权限。

    若有人把 fchmod 挪回写入之后，``at_fchmod`` 的 size 就不再是 0，本用例立刻翻红。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    payload = b"SENSITIVE-DATA" * 3
    target = _prepare_0600_target(tmp_path, monkeypatch, payload)
    samples = _capture_write_window(monkeypatch, str(tmp_path))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert samples["requested_mode"] == (0o600, 0)
    assert samples["at_fchmod"][1] == 0  # 收紧权限先于任何字节
    assert samples["at_fsync"] == (0o600, len(payload))
    assert samples["before_replace"] == (0o600, len(payload))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600


def test_tmp_file_is_enumerable_but_not_readable_while_holding_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CWE-377 窗口证明之二：别人能 listdir 枚举到 .part，但没有读权限。

    随机后缀不构成防护（同机任意用户列目录即可拿到名字），所以真正的防线必须是
    「含数据期间的权限不宽于目标」。本用例直接按攻击者手法采样并断言。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    payload = b"SENSITIVE-DATA" * 3
    target = _prepare_0600_target(tmp_path, monkeypatch, payload)
    samples = _capture_write_window(monkeypatch, str(tmp_path))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    mode, size = samples["at_fsync_via_listdir"]
    assert size == len(payload) and size > 0
    assert not (mode & stat.S_IROTH)  # 其他用户不可读
    assert not (mode & stat.S_IRGRP)  # 同组用户也不可读（目标是 0600）
    assert mode & ~0o600 == 0  # 不宽于最终目标权限


def test_repeated_overwrite_keeps_restricted_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """补充不变量：连续两次覆盖写同一 0600 目标，权限与内容都稳定（继承不是偶发）。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "secret.bin")
    _write_sentinel(target)
    os.chmod(target, 0o600)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"FIRST"))
    assert bmmhttp.download_data("http://download.invalid/ok", target) is None
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600

    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"SECOND"))
    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert _read_bytes(target) == b"SECOND"
    assert _list_names(str(tmp_path)) == ["secret.bin"]


def test_tmp_path_collision_does_not_touch_foreign_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``O_EXCL`` 撞名：抛 FileExistsError，且绝不删除属于别人的同名文件。

    用例把 ``os.urandom`` 固定下来以复现可预测的临时名。同时确认正常路径不会被历史残留
    误拒：每次失败都会清掉自己创建的临时文件，能撞上的只可能是别人的文件。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "download.bin")
    _write_sentinel(target)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"new"))
    monkeypatch.setattr(os, "urandom", lambda size: b"\xaa\xbb\xcc\xdd")
    foreign = os.path.join(str(tmp_path), f"download.bin.{os.getpid()}.aabbccdd.part")
    with open(foreign, "wb") as sink:
        sink.write(b"FOREIGN-CONTENT")

    with pytest.raises(FileExistsError):
        bmmhttp.download_data("http://download.invalid/ok", target)

    assert _read_bytes(foreign) == b"FOREIGN-CONTENT"  # 别人的文件不能被我们删掉
    _assert_target_intact(target)
    # 目录里只有目标文件与那份「别人的」同名文件：没有我们新造的残留
    assert _list_names(str(tmp_path)) == ["download.bin", os.path.basename(foreign)]


def test_preplanted_part_symlink_is_not_written_through(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CWE-59 对抗：``.part`` 被预埋成指向 victim 的符号链接时，拒绝且不写穿。

    ``O_CREAT | O_EXCL`` 对已存在的符号链接（无论指向何处、是否悬空）一律 EEXIST，
    因此既不写穿链接指向的文件，也不把攻击者的链接当垃圾删掉。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    victim = tmp_path.parent / f"victim-{tmp_path.name}.txt"
    victim.write_bytes(b"CROWN-JEWELS")
    target = str(tmp_path / "download.bin")
    _write_sentinel(target)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"ATTACKER"))
    monkeypatch.setattr(os, "urandom", lambda size: b"\xaa\xbb\xcc\xdd")
    part = os.path.join(str(tmp_path), f"download.bin.{os.getpid()}.aabbccdd.part")
    os.symlink(str(victim), part)

    with pytest.raises(FileExistsError):
        bmmhttp.download_data("http://download.invalid/ok", target)

    assert victim.read_bytes() == b"CROWN-JEWELS"  # 未被写穿
    assert os.path.islink(part)  # 攻击者的链接没被我们删掉
    _assert_target_intact(target)
    # 目录里只有目标文件与攻击者预埋的那个链接：没有我们新造的残留
    assert _list_names(str(tmp_path)) == ["download.bin", os.path.basename(part)]
    victim.unlink()


def test_symlink_target_is_replaced_not_followed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """目标本身是指向他处文件的符号链接时：替换链接本身，不透过链接写。

    这是改名方案顺带修掉的 HEAD 缺陷（HEAD 的 ``open(target, "wb+")`` 会跟随符号链接
    覆盖被指向的文件，即 CWE-59 任意文件覆盖）。本用例把「新行为」锁成契约。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    victim = tmp_path.parent / f"victim-link-{tmp_path.name}.bin"
    victim.write_bytes(b"CROWN-JEWELS")
    link = str(tmp_path / "download.bin")
    os.symlink(str(victim), link)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"NEW"))

    assert bmmhttp.download_data("http://download.invalid/ok", link) is None

    assert victim.read_bytes() == b"CROWN-JEWELS"  # 链接指向的文件分毫未动
    assert not os.path.islink(link)  # 符号链接被普通文件替换
    assert _read_bytes(link) == b"NEW"
    assert _list_names(str(tmp_path)) == ["download.bin"]
    victim.unlink()


@pytest.mark.skipif(os.geteuid() == 0, reason="root 忽略权限位，无法构造只读目录")
def test_readonly_dir_with_writable_file_now_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """已知限制固化：只读目录 + 可写文件时，新实现抛 PermissionError（HEAD 会成功）。

    这是保留 ``.part`` 原子性的代价，用例存在是为了让该取舍变成显式、可回归的契约，
    而不是悄悄发生。负责人需向用户报备（详见交付说明「有意的对外行为变更」）。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"new"))
    os.chmod(str(tmp_path), 0o555)
    try:
        with pytest.raises(PermissionError):
            bmmhttp.download_data("http://download.invalid/ok", target)
    finally:
        os.chmod(str(tmp_path), 0o755)

    _assert_target_untouched(target, str(tmp_path))


@pytest.mark.skipif(os.geteuid() == 0, reason="root 忽略权限位，无法构造只读文件")
def test_readonly_target_file_is_replaced_by_rename(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """已知语义变化固化：目标文件 0444 只读时，新实现改名覆盖成功（HEAD 抛错）。

    POSIX 下覆盖写需要的是**所在目录**的写权限，而非文件本身的写权限；用例锁定当前
    行为，避免日后被无意识改回去。负责人需向用户报备。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "important.bin")
    _write_sentinel(target)
    os.chmod(target, 0o444)
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"new"))

    assert bmmhttp.download_data("http://download.invalid/ok", target) is None

    assert _read_bytes(target) == b"new"
    assert _list_names(str(tmp_path)) == ["important.bin"]


def test_concurrent_downloads_to_same_target_do_not_mangle_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """并发写同一目标路径：内容必须是某一次完整响应，且无临时文件残留。

    实现靠「pid 加随机后缀的唯一 .part + os.replace」避免互相踩踏；本用例让两个
    线程的请求阶段真正重叠，验证不会写出混合内容、也不会留下半截文件。

    Args:
        tmp_path: pytest 临时目录 fixture。
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    target = str(tmp_path / "shared.bin")
    payload_queue: queue.Queue = queue.Queue()
    for payload in (b"A" * 4096, b"B" * 4096):
        payload_queue.put(payload)
    barrier = threading.Barrier(2)

    def handler() -> object:
        barrier.wait(timeout=5)
        return _FakeResponse(payload_queue.get_nowait())

    _install_fake_urlopen(monkeypatch, handler)

    errors: list[str] = []
    finished: list[str] = []

    def worker(url: str) -> None:
        try:
            bmmhttp.download_data(url, target)
        except Exception as exc:
            errors.append(repr(exc))
        finished.append(url)

    threads = [
        threading.Thread(target=worker, args=(f"http://download.invalid/{index}",))
        for index in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert errors == []
    assert len(finished) == 2
    assert _read_bytes(target) in (b"A" * 4096, b"B" * 4096)
    assert _list_names(str(tmp_path)) == ["shared.bin"]
    assert bmmhttp.last_error is None


def test_last_error_is_written_before_raising(monkeypatch: pytest.MonkeyPatch) -> None:
    """抛异常之前 last_error 必须已写入：可观测性不能晚于失败。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
    """

    def refused() -> object:
        raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))

    _install_fake_urlopen(monkeypatch, refused)

    with pytest.raises(urllib.error.URLError):
        bmmhttp.get_data_by_re("http://download.invalid/", r".+")
    assert bmmhttp.last_error is not None
    assert "取数失败" in bmmhttp.last_error

    _forbid_request(monkeypatch)
    with pytest.raises(ValueError):
        bmmhttp.get_data_by_re("file:///etc/hostname", r".+")
    assert bmmhttp.last_error is not None
    assert "白名单" in bmmhttp.last_error


def test_last_error_resets_between_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """可观测出口 last_error 在每次调用开始时复位为 None。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _forbid_request(monkeypatch)
    with pytest.raises(ValueError):
        bmmhttp.get_data_by_re("file:///etc/hostname", r".+")
    assert bmmhttp.last_error is not None

    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse("没有数字".encode("utf-8")))
    assert bmmhttp.get_data_by_re("https://example.invalid/", r"\d+") == []
    assert bmmhttp.last_error is None


def test_invalid_regex_still_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    """非法正则属于调用方编码缺陷，与 HEAD 一样向上抛出。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse(b"abc"))

    with pytest.raises(re.error):
        bmmhttp.get_data_by_re("https://example.invalid/", r"(?P<")


def test_empty_match_still_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """「URL 合法但正则没匹配到」必须仍返回空列表，且与协议拒绝可区分。

    这条正是把 H-06 拒绝路径改为抛 ValueError 的理由：空列表不能再同时表示
    「没匹配到」和「协议被拒绝」两种含义。

    Args:
        monkeypatch: pytest 的 monkeypatch fixture。
    """
    _install_fake_urlopen(monkeypatch, lambda: _FakeResponse("没有数字".encode("utf-8")))

    assert bmmhttp.get_data_by_re("https://example.invalid/", r"\d+") == []
    assert bmmhttp.last_error is None


def test_public_signature_is_unchanged() -> None:
    """对外契约：两个函数的签名、参数注解与返回类型保持不变。"""
    get_sig = inspect.signature(bmmhttp.get_data_by_re)
    assert list(get_sig.parameters) == ["url", "re_str"]
    assert get_sig.parameters["url"].annotation is str
    assert get_sig.parameters["re_str"].annotation is str
    # list[str] 每次求值都是新的泛型别名对象，只能用 == 比较
    assert get_sig.return_annotation == list[str]

    download_sig = inspect.signature(bmmhttp.download_data)
    assert list(download_sig.parameters) == ["url", "file_name"]
    assert download_sig.return_annotation is None


def test_typechecked_decorator_is_kept() -> None:
    """对外契约：@typechecked 仍在，传错类型依旧抛 TypeError（与 HEAD 一致）。"""
    with pytest.raises(TypeError):
        bmmhttp.get_data_by_re(123, r".+")
    with pytest.raises(TypeError):
        bmmhttp.download_data(123, "x")
