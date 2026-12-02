# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief `bmmpy.bmmfile.exec_cmd_in_files` 命令注入修复（缺陷 S-01）的桩测试。

缺陷原文（bmmpy/bmmfile.py 改造前）：

    files = find_files(dir_name)
    for f in files:
        os.system(cmd + '"' + f + '"')

文件名被当作 shell 脚本片段拼进命令串，**仅凭文件名**即可在宿主机执行任意命令；
退出码被丢弃，失败全程静默。修复后走 subprocess.run(argv, shell=False)，
argv = shlex.split(cmd) + [文件路径]，文件路径永远是独立的一个 argv 元素。

本文件的三条硬性约定：
    1. 全部子进程入口都是桩（_RunSpy），用例期间不创建任何真实进程、不执行外部命令；
       同时把 os.system / os.popen 换成「一被调用就 fail」的桩，锁死回退风险。
    2. dir_name 是 **glob 模式**（find_files → glob.glob），不是裸目录；这是本函数既有
       语义，传裸目录会匹配到 0 个文件、从而一次 subprocess.run 都不发出。
    3. 对外约定是「恒返回 None、恒不抛新异常」，所以断言的是可观测出口
       get_last_exec_status() 的字段，而不是 pytest.raises。

跨版本兼容：本机 typeguard 2.2.2 与 requirements 声明的 4.x 都要能跑；本文件不触碰
类型不匹配场景，因此没有版本分支。
"""

import ast
import inspect
import os
import shlex
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from bmmpy import bmmfile

# 5 类注入载荷，全部以「文件名」为载体（与负责人的取证手法一致，payload 只 touch 标记文件）。
# 标记名与被 touch 的命令名不同名，便于断言「argv 中没有独立的 S01_PWNED 元素」。
MARK = "S01_PWNED"
INJECTION_PAYLOADS: list[str] = [
    'x"; touch S01_PWNED; "',  # 分号串行执行 + 双引号闭合逃逸
    'f" | touch S01_PWNED #"',  # 管道 + 行尾注释吞掉后半句
    'g"$(touch S01_PWNED)"',  # 命令替换
    'h"`touch S01_PWNED`"',  # 反引号命令替换
    'i";touch S01_PWNED;#"',  # 紧凑分号串 + # 注释掉收尾引号
]
INJECTION_IDS = ["semicolon", "pipe", "command_sub", "backtick", "quote_escape"]


class _RunSpy:
    """subprocess.run 的替身：记录 argv / kwargs，按需返回结果或抛异常，绝不启动进程。"""

    def __init__(
        self,
        returncode: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        raises: BaseException | None = None,
        returncodes: list[int] | None = None,
        codes_by_path: dict[str, int] | None = None,
    ) -> None:
        """初始化桩。

        Args:
            returncode: 所有调用的统一退出码。
            stdout: 所有调用统一返回的 stdout 字节。
            stderr: 所有调用统一返回的 stderr 字节。
            raises: 不为 None 时每次调用都抛这个异常（模拟超时 / 命令不存在）。
            returncodes: 按调用序号逐个给退出码（调用顺序随 glob 变化，慎用）。
            codes_by_path: 按 argv 末尾的文件路径给退出码，优先级最高、结果确定。
        """
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.raises = raises
        self.returncodes = returncodes
        self.codes_by_path = codes_by_path
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        """记录本次调用，并返回（或抛出）预定结果。

        Args:
            argv: 被测代码传入的参数列表，期望恒为「命令名 + 若干固定参数 + 文件路径」。
            kwargs: shell / capture_output / timeout 等关键字。

        Returns:
            subprocess.CompletedProcess[bytes]: 预定好的假结果，args 回填 argv 快照。
        """
        snapshot = [str(a) for a in argv]
        self.calls.append((snapshot, dict(kwargs)))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(
            args=snapshot,
            returncode=self._code_for(snapshot),
            stdout=self.stdout,
            stderr=self.stderr,
        )

    def _code_for(self, argv: list[str]) -> int:
        """按预定规则挑出本次调用该返回的退出码。

        Args:
            argv: 本次调用的 argv 快照。

        Returns:
            int: 退出码。codes_by_path 按文件路径命中优先，其次按调用序号，最后取统一值。
        """
        if self.codes_by_path is not None:
            return self.codes_by_path.get(argv[-1], 0)
        if self.returncodes is not None:
            index = len(self.calls) - 1
            return self.returncodes[index % len(self.returncodes)]
        return self.returncode

    @property
    def argvs(self) -> list[list[str]]:
        """每次调用收到的 argv 快照。"""
        return [argv for argv, _ in self.calls]

    @property
    def all_kwargs(self) -> list[dict[str, object]]:
        """每次调用收到的 kwargs 快照。"""
        return [kwargs for _, kwargs in self.calls]


# subprocess.run 桩工厂的类型别名；写成别名是为了把测试方法的签名压进 100 列。
_SpyFactory = Callable[..., _RunSpy]


def _boom(*args: object, **kwargs: object) -> None:
    """被调用即判定失败的桩，用来锁死 os.system / os.popen 的回退。

    Args:
        *args: 任意位置参数（正常情况下不该出现）。
        **kwargs: 任意关键字参数（正常情况下不该出现）。

    Raises:
        AssertionError: 由 pytest.fail 抛出，表示被测代码又走了字符串拼接执行命令的老路。
    """
    pytest.fail("exec_cmd_in_files 不得再经 os.system / os.popen 拼接字符串执行命令")


def _make_files(tmp_path: Path, names: list[str]) -> list[str]:
    """在 tmp_path 下按名创建空文件，返回绝对路径列表。

    Args:
        tmp_path: pytest 的 tmp_path fixture。
        names: 文件名列表，可以是含 shell 元字符的恶意名。

    Returns:
        list[str]: 创建出的文件绝对路径，顺序与 names 一致。
    """
    paths: list[str] = []
    for name in names:
        path = os.path.join(str(tmp_path), name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("")
        paths.append(path)
    return paths


def _pattern(tmp_path: Path) -> str:
    """给出匹配 tmp_path 下全部文件的 glob 模式（注意不是裸目录）。

    Args:
        tmp_path: pytest 的 tmp_path fixture。

    Returns:
        str: 形如 "/tmp/pytest-of-user/pytest-12/test_xxx0/*" 的 glob 模式。
    """
    return os.path.join(str(tmp_path), "*")


@pytest.fixture()
def spy(monkeypatch: pytest.MonkeyPatch) -> _RunSpy:
    """把 subprocess.run 换成记录型桩，同时把 os.system / os.popen 换成必失败桩。

    Args:
        monkeypatch: pytest 内置 fixture，用例结束自动复原。

    Returns:
        _RunSpy: 桩对象，可从 .calls / .argvs 读取实际收到的参数。
    """
    bmmfile.reset_last_exec_status()
    holder = _RunSpy()
    monkeypatch.setattr(bmmfile.subprocess, "run", holder)
    monkeypatch.setattr(os, "system", _boom)
    monkeypatch.setattr(os, "popen", _boom)
    return holder


@pytest.fixture()
def spy_factory(monkeypatch: pytest.MonkeyPatch) -> _SpyFactory:
    """返回「按自定义行为构造并安装 subprocess.run 桩」的工厂。

    Args:
        monkeypatch: pytest 内置 fixture。

    Returns:
        _SpyFactory: 参数透传给 _RunSpy 构造函数，返回已安装好的桩。
    """

    def _factory(
        returncode: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        raises: BaseException | None = None,
        returncodes: list[int] | None = None,
        codes_by_path: dict[str, int] | None = None,
    ) -> _RunSpy:
        """构造并安装一个定制行为的 subprocess.run 桩。

        Args:
            returncode: 统一退出码。
            stdout: 统一 stdout 字节。
            stderr: 统一 stderr 字节。
            raises: 每次调用都抛的异常（超时 / OSError）。
            returncodes: 按调用序号给退出码。
            codes_by_path: 按文件路径给退出码。

        Returns:
            _RunSpy: 已安装到 bmmfile.subprocess.run 上的桩。
        """
        bmmfile.reset_last_exec_status()
        holder = _RunSpy(
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            raises=raises,
            returncodes=returncodes,
            codes_by_path=codes_by_path,
        )
        monkeypatch.setattr(bmmfile.subprocess, "run", holder)
        monkeypatch.setattr(os, "system", _boom)
        monkeypatch.setattr(os, "popen", _boom)
        return holder

    return _factory


class TestArgvStructure:
    """结构性断言：argv 的形状与 shell=False。"""

    def test_file_path_is_a_standalone_last_argv(self, tmp_path: Path, spy: _RunSpy) -> None:
        """文件路径必须是独立且位于末尾的一个 argv，绝不与 cmd 拼接。"""
        path = _make_files(tmp_path, ["data.zip"])[0]

        bmmfile.exec_cmd_in_files("unzip -o -q ", _pattern(tmp_path))

        assert len(spy.calls) == 1
        argv, kwargs = spy.calls[0]
        assert argv == ["unzip", "-o", "-q", path]
        assert argv[-1] == path
        assert argv[:-1] == shlex.split("unzip -o -q ")

    def test_shell_is_always_false_and_output_captured(self, tmp_path: Path, spy: _RunSpy) -> None:
        """shell 必须显式为 False，且开启 capture_output 与正数超时。"""
        _make_files(tmp_path, ["a.zip", "b.zip"])

        bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        assert len(spy.calls) == 2
        for _, kwargs in spy.calls:
            assert kwargs.get("shell") is False
            assert kwargs.get("capture_output") is True
            assert kwargs.get("timeout") == bmmfile.DEFAULT_EXEC_TIMEOUT
            assert kwargs.get("timeout") is not None
            assert float(str(kwargs["timeout"])) > 0.0

    def test_no_metacharacter_becomes_separate_argv(self, tmp_path: Path, spy: _RunSpy) -> None:
        """正常载荷下也不得出现被拆散的 shell 元字符元素。"""
        _make_files(tmp_path, ["a.zip"])

        bmmfile.exec_cmd_in_files("tar -xzf ", _pattern(tmp_path))

        argv = spy.argvs[0]
        for token in (";", "|", "&", "$", "(", ")", "`", '"'):
            assert token not in argv


class TestInjectionMatrix:
    """注入矩阵：恶意文件名只是「一个普通参数」。"""

    @pytest.mark.parametrize("payload", INJECTION_PAYLOADS, ids=INJECTION_IDS)
    def test_malicious_filename_stays_one_argv_element(
        self,
        tmp_path: Path,
        spy: _RunSpy,
        payload: str,
    ) -> None:
        """5 类载荷下 argv 只比命令前缀多一个元素，且不含独立的 touch / 标记名元素。"""
        path = _make_files(tmp_path, [payload])[0]
        prefix = shlex.split("true ")

        bmmfile.exec_cmd_in_files("true ", _pattern(tmp_path))

        assert len(spy.calls) == 1
        argv, kwargs = spy.calls[0]
        assert kwargs.get("shell") is False
        # 恶意文件名整体是「单个 argv 元素」：长度只比命令前缀多 1
        assert len(argv) == len(prefix) + 1
        assert argv == prefix + [path]
        # argv 中不存在独立的 touch / 标记文件 / shell 元字符元素
        assert "touch" not in argv
        assert MARK not in argv
        assert ";" not in argv
        assert "|" not in argv

    @pytest.mark.parametrize("payload", INJECTION_PAYLOADS, ids=INJECTION_IDS)
    def test_no_marker_file_is_created_on_disk(
        self,
        tmp_path: Path,
        spy: _RunSpy,
        payload: str,
    ) -> None:
        """执行后沙箱、/tmp、当前工作目录下都不得出现标记文件（旧实现会创建它）。"""
        _make_files(tmp_path, [payload])
        marker_in_tmp = os.path.join("/tmp", MARK)
        marker_here = os.path.join(os.getcwd(), MARK)

        bmmfile.exec_cmd_in_files("true ", _pattern(tmp_path))

        assert spy.calls, "桩未被调用，说明执行路径没走到，注入断言将失去意义"
        assert not os.path.exists(os.path.join(str(tmp_path), MARK))
        assert not os.path.exists(marker_in_tmp)
        assert not os.path.exists(marker_here)

    def test_multiple_malicious_files_each_one_argv(self, tmp_path: Path, spy: _RunSpy) -> None:
        """多个恶意文件同时匹配时，逐个都是独立 argv，绝不合并成一条 shell 串。"""
        paths = _make_files(tmp_path, INJECTION_PAYLOADS)

        bmmfile.exec_cmd_in_files("true ", _pattern(tmp_path))

        assert len(spy.calls) == len(paths)
        for argv in spy.argvs:
            assert len(argv) == 2
            assert argv[0] == "true"
            assert argv[1] in paths
            assert "touch" not in argv
        assert sorted(argv[1] for argv in spy.argvs) == sorted(paths)


class TestShellPathIsDead:
    """旧执行路径必须彻底消失。"""

    def test_os_system_and_popen_never_called(self, tmp_path: Path, spy: _RunSpy) -> None:
        """os.system / os.popen 已被换成必失败桩，用例保持绿色即代表从未被调用。"""
        _make_files(tmp_path, ["a.zip", "b.zip"])

        bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        assert len(spy.calls) == 2

    def test_module_ast_has_no_shell_execution_primitives(self) -> None:
        """AST 层面锁死：模块中不存在 os.system / os.popen / os.startfile / Popen / shell=True。

        用 AST 而不是读源码文本，是因为 Docstring 里必须保留旧缺陷写法作为改造依据，
        纯文本匹配会把那段说明误判成违规调用。
        """
        source = Path(str(bmmfile.__file__)).read_text(encoding="utf-8")
        tree = ast.parse(source)
        banned_attrs = {"os.system", "os.popen", "os.startfile", "subprocess.Popen"}
        offenders: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                pair = "%s.%s" % (node.value.id, node.attr)
                if pair in banned_attrs:
                    offenders.append(pair)
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant):
                        if keyword.value.value is True:
                            offenders.append("shell=True")

        assert offenders == []


class TestZeroMatchedFiles:
    """glob 命中 0 个文件时不得发出任何 subprocess.run。"""

    def test_no_call_when_glob_matches_nothing(
        self,
        tmp_path_factory: pytest.TempPathFactory,
        spy: _RunSpy,
    ) -> None:
        """模式匹配不到文件：一次调用都不发出，快照全零且不算失败。"""
        empty = tmp_path_factory.mktemp("s01_empty")

        bmmfile.exec_cmd_in_files("unzip ", os.path.join(str(empty), "*.zip"))

        assert spy.calls == []
        status = bmmfile.get_last_exec_status()
        assert status.attempted == 0
        assert status.failed == 0
        assert status.rejected is False
        assert status.last_failed_files == ()

    def test_bare_directory_matches_nothing_and_calls_nothing(
        self,
        tmp_path: Path,
        spy: _RunSpy,
    ) -> None:
        """裸目录不是 glob 模式：匹配到 0 个文件，因此 subprocess.run 一次都不发出。"""
        _make_files(tmp_path, ["a.zip"])

        bmmfile.exec_cmd_in_files("unzip ", str(tmp_path))

        assert spy.calls == []
        assert bmmfile.get_last_exec_status().attempted == 0

    def test_directories_are_filtered_out(self, tmp_path: Path, spy: _RunSpy) -> None:
        """glob 命中的目录条目被 find_files 过滤掉，不会作为参数发出命令。"""
        _make_files(tmp_path, ["a.zip"])
        os.mkdir(os.path.join(str(tmp_path), "sub"))

        bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        assert len(spy.calls) == 1
        assert spy.argvs[0][-1].endswith("a.zip")


class TestFailureObservability:
    """非零退出码 / 超时 / 无法启动：不抛异常，但必须读得到。"""

    def test_nonzero_returncode_does_not_raise_but_is_observable(
        self,
        tmp_path: Path,
        spy_factory: _SpyFactory,
    ) -> None:
        """退出码非零：返回 None、不抛异常，快照里 failed / last_returncode 可见。"""
        spy = spy_factory(returncode=9, stderr=b"unzip: cannot find zipfile directory")
        path = _make_files(tmp_path, ["broken.zip"])[0]

        result = bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        assert result is None
        assert len(spy.calls) == 1
        status = bmmfile.get_last_exec_status()
        assert status.attempted == 1
        assert status.succeeded == 0
        assert status.failed == 1
        assert status.timed_out == 0
        assert status.last_returncode == 9
        assert status.last_failed_files == (path,)
        assert "cannot find zipfile" in status.last_stderr
        assert status.rejected is False

    def test_partial_failure_keeps_every_failed_path(
        self,
        tmp_path: Path,
        spy_factory: _SpyFactory,
    ) -> None:
        """部分文件失败：成功与失败分别计数，全部失败路径留痕（按路径给码，与顺序无关）。"""
        paths = _make_files(tmp_path, ["ok1.zip", "bad.zip", "ok2.zip", "bad2.zip"])
        spy_factory(
            codes_by_path={paths[0]: 0, paths[1]: 1, paths[2]: 0, paths[3]: 2},
            stderr=b"bad entry",
        )

        bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        status = bmmfile.get_last_exec_status()
        assert status.attempted == 4
        assert status.succeeded == 2
        assert status.failed == 2
        assert sorted(status.last_failed_files) == sorted([paths[1], paths[3]])
        assert status.last_returncode in {1, 2}

    def test_timeout_is_observable_and_not_raised(
        self,
        tmp_path: Path,
        spy_factory: _SpyFactory,
    ) -> None:
        """超时：计入 failed 与 timed_out，last_returncode 为 None，且不逃逸异常。"""
        expired = subprocess.TimeoutExpired(
            cmd=["unzip"],
            timeout=bmmfile.DEFAULT_EXEC_TIMEOUT,
            output=b"partial",
            stderr=b"stuck",
        )
        spy = spy_factory(raises=expired)
        path = _make_files(tmp_path, ["huge.zip"])[0]

        assert bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path)) is None

        status = bmmfile.get_last_exec_status()
        assert status.attempted == 1
        assert status.succeeded == 0
        assert status.failed == 1
        assert status.timed_out == 1
        assert status.last_returncode is None
        assert status.last_failed_files == (path,)
        assert "超时" in status.last_stderr
        assert str(bmmfile.DEFAULT_EXEC_TIMEOUT) in status.last_stderr
        assert len(spy.calls) == 1

    def test_missing_executable_is_observable_and_not_raised(
        self,
        tmp_path: Path,
        spy_factory: _SpyFactory,
    ) -> None:
        """命令不存在（FileNotFoundError）：降级为可观测失败，不逃逸异常。"""
        missing = FileNotFoundError(2, "No such file or directory")
        missing.filename = "no_such_tool"
        spy = spy_factory(raises=missing)
        _make_files(tmp_path, ["a.zip"])

        assert bmmfile.exec_cmd_in_files("no_such_tool ", _pattern(tmp_path)) is None

        status = bmmfile.get_last_exec_status()
        assert status.attempted == 1
        assert status.failed == 1
        assert status.timed_out == 0
        assert status.last_returncode is None
        assert "命令无法启动" in status.last_stderr
        assert "FileNotFoundError" in status.last_stderr
        assert len(spy.calls) == 1

    def test_oversized_output_is_clipped(self, tmp_path: Path, spy_factory: _SpyFactory) -> None:
        """超长 stderr 被截断进快照，避免无上限缓存吃掉内存。"""
        blob = b"E" * (bmmfile.MAX_CAPTURED_CHARS + 500)
        spy_factory(returncode=1, stderr=blob)
        _make_files(tmp_path, ["a.zip"])

        bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        status = bmmfile.get_last_exec_status()
        assert "已截断" in status.last_stderr
        assert len(status.last_stderr) < len(blob)

    def test_undecodable_output_does_not_raise(
        self,
        tmp_path: Path,
        spy_factory: _SpyFactory,
    ) -> None:
        """输出不是合法 UTF-8（例如 GBK 的老程序）时只做替换，绝不因解码而抛错。"""
        spy_factory(returncode=1, stderr=bytes([0xFF, 0xFE, 0x00, 0x41]))
        _make_files(tmp_path, ["a.zip"])

        assert bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path)) is None

        status = bmmfile.get_last_exec_status()
        assert status.failed == 1
        assert isinstance(status.last_stderr, str)

    def test_success_output_is_captured_for_troubleshooting(
        self,
        tmp_path: Path,
        spy_factory: _SpyFactory,
    ) -> None:
        """capture_output 吞掉的 stdout 仍能在快照里读到（os.system 时代它直写终端）。"""
        spy_factory(stdout=b"Archive:  a.zip\n")
        _make_files(tmp_path, ["a.zip"])

        bmmfile.exec_cmd_in_files("unzip ", _pattern(tmp_path))

        assert "Archive" in bmmfile.get_last_exec_status().last_stdout


class TestFailClosed:
    """cmd 非法时 fail-closed：不发出请求 + 留痕。"""

    @pytest.mark.parametrize("blank", ["", "   ", "\t", "\n", " \t\n "])
    def test_blank_cmd_is_rejected(self, tmp_path: Path, spy: _RunSpy, blank: str) -> None:
        """空白命令串：一条请求都不发出，快照 rejected=True 且 last_reason 带降级前缀。"""
        _make_files(tmp_path, ["a.zip"])

        assert bmmfile.exec_cmd_in_files(blank, _pattern(tmp_path)) is None

        assert spy.calls == []
        status = bmmfile.get_last_exec_status()
        assert status.rejected is True
        assert status.attempted == 0
        assert status.failed == 0
        assert status.last_reason.startswith(bmmfile._ABORTED)
        assert "为空" in status.last_reason

    @pytest.mark.parametrize("leading_dash", ["-", "--version", " -o ", "-x -y"])
    def test_cmd_starting_with_dash_is_rejected(
        self,
        tmp_path: Path,
        spy: _RunSpy,
        leading_dash: str,
    ) -> None:
        """命令名以 - 开头会被目标程序当成自己的选项：整条拒绝，不发出请求。"""
        _make_files(tmp_path, ["a.zip"])

        assert bmmfile.exec_cmd_in_files(leading_dash, _pattern(tmp_path)) is None

        assert spy.calls == []
        status = bmmfile.get_last_exec_status()
        assert status.rejected is True
        assert status.last_reason.startswith(bmmfile._ABORTED)
        assert "-" in status.last_reason

    @pytest.mark.parametrize("broken", ['unzip "a', "tar --file='x", 'echo "'])
    def test_unclosed_quote_is_rejected(self, tmp_path: Path, spy: _RunSpy, broken: str) -> None:
        """引号不闭合拆不出确定 argv：拒绝执行，绝不猜调用方的意图。"""
        _make_files(tmp_path, ["a.zip"])

        assert bmmfile.exec_cmd_in_files(broken, _pattern(tmp_path)) is None

        assert spy.calls == []
        status = bmmfile.get_last_exec_status()
        assert status.rejected is True
        assert "未闭合" in status.last_reason

    def test_rejected_cmd_never_reaches_the_filesystem_side(
        self,
        tmp_path: Path,
        spy: _RunSpy,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """cmd 被拒时连 find_files 都不应走，fail-closed 发生在更早的位置。"""
        seen: list[str] = []
        monkeypatch.setattr(bmmfile, "find_files", lambda pattern: seen.append(pattern) or [])

        bmmfile.exec_cmd_in_files("   ", _pattern(tmp_path))

        assert seen == []
        assert spy.calls == []
        assert bmmfile.get_last_exec_status().rejected is True

    def test_rejected_status_has_no_failed_files(self, spy: _RunSpy) -> None:
        """被拒的调用不产生失败文件列表（一个文件都没有去看）。"""
        bmmfile.exec_cmd_in_files("", "whatever/*")

        status = bmmfile.get_last_exec_status()
        assert status.last_failed_files == ()
        assert status.last_returncode is None


class TestNormalUsageEquivalence:
    """正常用法与改造前语义等价：每个匹配文件恰好一次、参数就是该文件。"""

    def test_echo_on_two_files_matches_legacy_effect(self, tmp_path: Path, spy: _RunSpy) -> None:
        """cmd="echo " 场景。

        旧实现是 os.system('echo "<file>"')，把文件名打印到终端；新实现是
        subprocess.run(["echo", "<file>"], shell=False)——shell 不再参与，引号也就不再需要，
        对外等价点在于：每个匹配文件恰好执行一次、命令收到的参数就是该文件本身、
        成功时不产生任何失败信号。
        """
        paths = _make_files(tmp_path, ["one.txt", "two.txt"])

        result = bmmfile.exec_cmd_in_files("echo ", _pattern(tmp_path))

        assert result is None
        assert len(spy.calls) == 2
        for argv in spy.argvs:
            assert argv[0] == "echo"
            assert len(argv) == 2
        assert sorted(argv[1] for argv in spy.argvs) == sorted(paths)
        for _, kwargs in spy.calls:
            assert kwargs.get("shell") is False
        status = bmmfile.get_last_exec_status()
        assert (status.attempted, status.succeeded, status.failed) == (2, 2, 0)
        assert status.timed_out == 0
        assert status.rejected is False
        assert status.last_returncode == 0
        assert status.last_reason == ""
        assert status.last_failed_files == ()

    def test_multiple_cmd_tokens_are_all_preserved(self, tmp_path: Path, spy: _RunSpy) -> None:
        """cmd 里的多个固定参数逐个保留为独立 argv，顺序不变。"""
        _make_files(tmp_path, ["log.tar.gz"])
        expected_prefix = shlex.split("tar -xzvf --directory /tmp ")

        bmmfile.exec_cmd_in_files("tar -xzvf --directory /tmp ", _pattern(tmp_path))

        argv = spy.argvs[0]
        assert argv[:-1] == expected_prefix
        assert argv[-1] == os.path.join(str(tmp_path), "log.tar.gz")


class TestStatusApiAndCompat:
    """可观测出口本身与对外兼容性。"""

    def test_signature_and_return_type_unchanged(self) -> None:
        """签名仍是 (cmd, dir_name)、返回注解仍是 None，且未新增任何参数。"""
        sig = inspect.signature(bmmfile.exec_cmd_in_files)

        assert list(sig.parameters) == ["cmd", "dir_name"]
        assert sig.return_annotation is None
        for param in sig.parameters.values():
            assert param.default is inspect.Parameter.empty

    def test_status_snapshot_is_immutable(self, spy: _RunSpy) -> None:
        """快照是不可变的 NamedTuple，外部改不动，避免观测值被悄悄篡改。"""
        bmmfile.exec_cmd_in_files("", "x/*")

        status = bmmfile.get_last_exec_status()

        with pytest.raises(AttributeError):
            setattr(status, "failed", 0)

    def test_reset_clears_the_snapshot(self, spy: _RunSpy) -> None:
        """reset_last_exec_status() 把快照清回全零初值。"""
        bmmfile.exec_cmd_in_files("-", "x/*")
        assert bmmfile.get_last_exec_status().rejected is True

        bmmfile.reset_last_exec_status()

        assert bmmfile.get_last_exec_status() == bmmfile.ExecStatus(
            attempted=0,
            succeeded=0,
            failed=0,
            timed_out=0,
            rejected=False,
            last_returncode=None,
            last_failed_files=(),
            last_stderr="",
            last_stdout="",
            last_reason="",
        )

    def test_exec_status_exposes_all_observability_fields(self) -> None:
        """ExecStatus 的字段名是对外契约的一部分，改名即视为破坏兼容。"""
        assert set(bmmfile.ExecStatus._fields) == {
            "attempted",
            "succeeded",
            "failed",
            "timed_out",
            "rejected",
            "last_returncode",
            "last_failed_files",
            "last_stderr",
            "last_stdout",
            "last_reason",
        }

    def test_docstring_declares_observability_contract(self) -> None:
        """Docstring 必须写明「不抛异常 + 靠 get_last_exec_status 读失败」的约定。"""
        doc = bmmfile.exec_cmd_in_files.__doc__ or ""

        assert "get_last_exec_status" in doc
        assert "subprocess.run" in doc
        assert "shell=False" in doc
        assert "不抛新异常" in doc

    def test_timeout_constant_is_a_reasonable_float(self) -> None:
        """超时常量是正数 float，且落在 adbutils 分档中最重一档的量级。"""
        assert isinstance(bmmfile.DEFAULT_EXEC_TIMEOUT, float)
        assert 30.0 <= bmmfile.DEFAULT_EXEC_TIMEOUT <= 600.0


class TestSplitCmdPlatform:
    """shlex 拆分的平台分支（本机是 Linux，Windows 分支只能靠显式开关覆盖）。"""

    def test_windows_path_backslashes_survive(self) -> None:
        """Windows 分支必须保住绝对路径：posix=True 会把反斜杠当转义符吃掉。"""
        cmd = "C:\\tools\\7z.exe a "

        assert bmmfile._split_cmd(cmd, is_windows=True) == ["C:\\tools\\7z.exe", "a"]
        # 对照组：这正是本模块不能不分平台的原因——posix 模式把路径拆坏了
        assert bmmfile._split_cmd(cmd, is_windows=False) == ["C:tools7z.exe", "a"]

    def test_posix_split_drops_wrapping_quotes(self) -> None:
        """POSIX 分支按 shell 语义剥掉包裹引号，得到干净的 token。"""
        assert bmmfile._split_cmd('tar --file="my archive.tar" ') == [
            "tar",
            "--file=my archive.tar",
        ]

    def test_windows_quoted_token_gets_stripped(self) -> None:
        """posix=False 会把成对引号留在 token 里，由 _strip_quotes 剥掉一层。"""
        assert bmmfile._split_cmd('7z a -tzip "out file.zip" ', is_windows=True) == [
            "7z",
            "a",
            "-tzip",
            "out file.zip",
        ]

    def test_strip_quotes_only_touches_wrapping_pairs(self) -> None:
        """_strip_quotes 只处理首尾成对引号，内部引号与单侧引号原样保留。"""
        assert bmmfile._strip_quotes('"a b"') == "a b"
        assert bmmfile._strip_quotes("'a'") == "a"
        assert bmmfile._strip_quotes('"a') == '"a'
        assert bmmfile._strip_quotes('a"b"c') == 'a"b"c'
        assert bmmfile._strip_quotes('"') == '"'

    def test_unclosed_quote_returns_none(self) -> None:
        """词法错误统一返回 None，由上层转成 fail-closed，而不是抛 ValueError 给调用方。"""
        assert bmmfile._split_cmd('unzip "a') is None
        assert bmmfile._split_cmd('unzip "a', is_windows=False) is None

    def test_prepare_argv_rejects_without_reason_leak_of_paths(self) -> None:
        """_prepare_argv 的拒绝原因里不掺入文件路径（路径由调用方另行留痕）。"""
        argv, reason = bmmfile._prepare_argv("  ")

        assert argv == []
        assert reason
        assert "/" not in reason

    def test_prepare_argv_accepts_a_normal_command(self) -> None:
        """正常命令返回非空 argv 与空原因。"""
        argv, reason = bmmfile._prepare_argv("unzip -o ")

        assert argv == ["unzip", "-o"]
        assert reason == ""
