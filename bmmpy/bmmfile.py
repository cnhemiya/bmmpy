# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2
@author  cnhemiya@qq.com
@date    2024-10-28 00:15

@brief 文件目录相关
"""

import glob
import locale
import logging
import os
import shlex
import subprocess
from typing import NamedTuple

from bmmpy import bmmstring
from typeguard import typechecked

logger = logging.getLogger(__name__)

# 子进程超时（秒）。本函数跑的是 unzip / 压缩 / 批量格式转换一类「耗时随文件大小线性增长」的
# 重活（Docstring 示例即 c:/*.zip → unzip），不能照抄 adbutils 的 30 秒快命令档，否则一个
# 稍大的压缩包必被误杀；取与 adbutils.LONG_TIMEOUT 同级的 300 秒——该模块把「传输 + 校验大
# APK」这一最重档定为 5 分钟，语义与本处「解压整个压缩包」同级。刻意做成模块级常量：
# exec_cmd_in_files 的对外签名必须保持 (cmd, dir_name) 不变、不能新增 timeout 形参，
# 调用方要调档就直接改这个常量（改后对本模块所有调用生效）。
DEFAULT_EXEC_TIMEOUT = 300.0

# 写进可观测状态的输出上限（字符）。unzip -v / 7z 这类命令能刷出几十万字符，不设上限会白吃
# 内存；截断只影响留痕，不影响命令本身执行。
MAX_CAPTURED_CHARS = 4000

# 与 adbutils 一致的降级前缀：凡是「一条请求都没发出」的调用，last_reason 都以它开头，
# 便于调用方区分「命令跑了但失败」与「压根没跑」。
_ABORTED = "<未发出请求>"


class ExecStatus(NamedTuple):
    """一次 exec_cmd_in_files 调用的结果快照（不可变）。

    本次改造把「静默失败」改成「不抛异常但读得到失败」：exec_cmd_in_files 的返回值仍是
    None（对外兼容），全部结果都写进本快照，用 get_last_exec_status() 取。

    Attributes:
        attempted: 实际发出的子进程请求数。0 且 rejected 为 False 时，表示 glob 没匹配到文件。
        succeeded: 退出码为 0 的请求数。
        failed: 失败请求数，等于「非零退出码 + 超时 + 进程无法启动」之和。
        timed_out: 其中因超时而失败的次数。
        rejected: True 表示 cmd 被 fail-closed 拦下，一个请求都没发出。
        last_returncode: 最近一次**已发出**请求的退出码；超时或无法启动时为 None。
        last_failed_files: 本次调用中所有失败请求对应的文件路径，按失败先后排列。
        last_stderr: 最近一次请求的 stderr（截断后）；请求被拒时是降级说明。
        last_stdout: 最近一次请求的 stdout（截断后）。
        last_reason: 空串表示无降级；非空时以 _ABORTED 开头，表示请求根本没发出。
    """

    attempted: int
    succeeded: int
    failed: int
    timed_out: int
    rejected: bool
    last_returncode: int | None
    last_failed_files: tuple[str, ...]
    last_stderr: str
    last_stdout: str
    last_reason: str


_INITIAL_STATUS = ExecStatus(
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

# 进程级「最近一次调用」快照。多线程并发调用 exec_cmd_in_files 时会相互覆盖，
# 该状态只用于留痕与观测，不作为并发安全的返回值——见 exec_cmd_in_files 的 Note。
_last_exec_status: ExecStatus = _INITIAL_STATUS


def get_last_exec_status() -> ExecStatus:
    """读取最近一次 exec_cmd_in_files 的结果快照。

    Returns:
        ExecStatus: 不可变快照。模块刚加载、尚未调用过 exec_cmd_in_files（或已
            reset_last_exec_status()）时返回全零初值：attempted=0、failed=0、
            rejected=False、last_reason 为空串。
    """
    return _last_exec_status


def reset_last_exec_status() -> None:
    """把可观测快照清回全零初值（长驻进程与单元测试清场用）。

    Returns:
        None
    """
    global _last_exec_status
    _last_exec_status = _INITIAL_STATUS


@typechecked
def replace_text_in_file(file_path: str, str_dict: dict[str, str], encoding="utf-8") -> None:
    """
    根据提供的字符串字典替换文件中的文本。

    Args:
        file_path (str): 要操作的文件路径。
        str_dict (dict[str, str]): 字符串字典，格式为 {"text_old1": "text_new1", "text_old2": "text_new2"}。
        encoding (str): 文件编码，默认为 "utf-8"。

    Returns:
        None
    """
    text = read_text(file_path=file_path, encoding=encoding)
    result = bmmstring.replace_string_by_dict(string_=text, str_dict=str_dict)
    write_text(file_path=file_path, text=result, encoding=encoding)


@typechecked
def read_text(file_path: str, encoding: str = "utf-8") -> str:
    """
    读取文件的所有文本内容

    Args:
        file_path (str): 文件路径
        encoding (str): 文件编码，默认为 "utf-8"

    Returns:
        str: 文件内容

    Raises:
        FileNotFoundError: 当指定的文件不存在时抛出
        IOError: 当文件无法读取时抛出
    """
    with open(file=file_path, mode="rt", encoding=encoding) as f:
        result = f.read()
    return result


@typechecked
def write_text(file_path: str, text: str, encoding: str = "utf-8") -> None:
    """
    将文本写入文件。

    Args:
        file_path (str): 文件路径
        text (str): 要写入的文本内容
        encoding (str): 文件编码，默认为 "utf-8"

    Returns:
        None

    Examples:
        >>> write_text("example.txt", "Hello, World!")
        >>> write_text("data.txt", "Python is awesome!", encoding="gbk")
    """
    with open(file_path, "w", encoding=encoding) as file:
        file.write(text)


@typechecked
def find_files(dir_name: str) -> list[str]:
    """
    使用通配符查找目录中的文件

    Args:
        dir_name (str): 目录路径，例如 "c:/*"

    Returns:
        list: 找到的文件列表

    Examples:
        >>> find_files("test/*")
        ['test/file1.txt', 'test/file2.py']

    Note:
        该函数会递归查找所有匹配模式的文件。
    """
    # 使用 glob 模块进行通配符匹配
    # 支持如 *、?、[abc] 等通配符语法
    pattern = dir_name

    # 获取所有匹配的文件路径
    matched_files = glob.glob(pattern, recursive=True)

    # 过滤掉目录，只保留文件
    files_only = [f for f in matched_files if os.path.isfile(f)]

    return files_only


def _clip(text: str) -> str:
    """把留痕文本截断到 MAX_CAPTURED_CHARS 字符。

    Args:
        text: 原始文本。

    Returns:
        str: 原文；超长时截断并附上被丢弃的字符数。
    """
    if len(text) <= MAX_CAPTURED_CHARS:
        return text
    return "%s...<已截断 %d 字符>" % (text[:MAX_CAPTURED_CHARS], len(text) - MAX_CAPTURED_CHARS)


def _decode(raw: bytes | str | None) -> str:
    """把子进程输出统一成文本，任何情况下都不抛异常。

    Args:
        raw: 子进程输出，可能是 bytes、已解码的 str，或 None。

    Returns:
        str: 解码并截断后的文本；None 与空输出都返回空串。

    Note:
        Linux 下首选编码通常是 UTF-8，但 Windows 上 unzip 一类老程序会把 GBK 写进 stderr。
        统一用 errors="replace" 兜住解码失败，编码名本身非法时退回 UTF-8——绝不能因为
        「输出解码不了」就往调用方身上抛异常，那会破坏本模块「不抛新异常」的对外约定。
    """
    if raw is None:
        return ""
    if isinstance(raw, str):
        return _clip(raw)
    encoding = locale.getpreferredencoding(False) or "utf-8"
    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        logger.warning("locale.getpreferredencoding() 给出非法编码名 %r，退回 utf-8", encoding)
        text = raw.decode("utf-8", errors="replace")
    return _clip(text)


def _strip_quotes(token: str) -> str:
    """剥掉 shlex posix=False 拆分后残留在 token 首尾的成对引号（只剥一层）。

    Args:
        token: 拆分出的单个 token。

    Returns:
        str: 去掉成对包裹引号后的 token；不满足条件时原样返回。
    """
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return token[1:-1]
    return token


def _split_cmd(cmd: str, is_windows: bool | None = None) -> list[str] | None:
    """按目标平台的 shell 词法把命令串拆成 argv 前缀。

    Args:
        cmd: 调用方给的命令串，例如 "unzip -o "。
        is_windows: 平台开关，仅供测试覆盖另一平台的分支；None 表示取当前平台。

    Returns:
        list[str] | None: 拆分结果；引号不闭合等词法错误时返回 None，由调用方 fail-closed。

    Note:
        分平台是真实的坑而非防御性冗余：Windows 下调用方习惯写绝对路径
        （形如 C:\\tools\\7z.exe），posix=True 会把反斜杠当转义符吃掉、把路径拆坏；
        posix=False 保留反斜杠，代价是成对引号会留在 token 里，故再统一剥一层。
        POSIX 平台维持 posix=True，与 adbutils 里 shlex.split 的口径一致。
    """
    windows = (os.name == "nt") if is_windows is None else is_windows
    try:
        if windows:
            return [_strip_quotes(t) for t in shlex.split(cmd, posix=False) if t]
        return shlex.split(cmd)
    except ValueError:
        return None


def _prepare_argv(cmd: str, is_windows: bool | None = None) -> tuple[list[str], str]:
    """把 cmd 转成「不含文件名的 argv 前缀」，并按 fail-closed 口径校验。

    Args:
        cmd: 调用方给的命令串。
        is_windows: 平台开关，仅供测试；None 表示取当前平台。

    Returns:
        tuple[list[str], str]: (argv 前缀, 拒绝原因)。可以安全发出时原因为空串；被拒时
        argv 为空列表、原因是一句不含文件路径的中文说明（由调用方再加 _ABORTED 前缀）。

    Note:
        拒绝的三种情形，与 adbutils「判定非法就不发请求」的既有口径一致：
          1. cmd 为空白、或拆分后一个 token 都没有 —— 空 argv 交给 execve 只会 EINVAL；
          2. argv[0] 以 "-" 开头 —— 会被目标程序当成自己的选项，语义不可控；
          3. 引号不闭合等词法错误 —— 拆不出确定的 argv，绝不猜测调用方的意图。
        三种都只留痕、不发出请求、不抛异常。
    """
    tokens = _split_cmd(cmd, is_windows=is_windows)
    if tokens is None:
        return [], "命令串存在未闭合的引号，无法拆成确定的参数"
    if not tokens:
        return [], "命令串为空或仅含空白字符，未拆出任何可执行参数"
    if tokens[0].startswith("-"):
        return [], "命令名以 - 开头（%r），会被目标程序当作选项，拒绝执行" % (tokens[0][:40],)
    return tokens, ""


@typechecked
def exec_cmd_in_files(cmd: str, dir_name: str) -> None:
    """在 glob 模式匹配到的每个文件上执行一条外部命令。

    S-01 修复说明：旧实现是 ``os.system(cmd + '"' + f + '"')``，把文件路径当 shell 脚本片段
    拼接，于是**仅凭文件名**（例如 ``x"; touch evil; "``）就能在宿主机执行任意命令，同时
    退出码被完全丢弃、失败全程静默。现改为 ``subprocess.run(argv, shell=False)``，
    其中 ``argv = shlex.split(cmd) + [文件路径]``：文件路径永远是**独立的一个 argv 元素**，
    不再参与任何字符串拼接，``; | & $() 反引号 "`` 对它而言都只是文件名的普通字符。

    对外兼容：签名 ``(cmd, dir_name)`` 与返回类型 ``None`` 均保持不变，非零退出码、超时、
    命令不存在都**不抛新异常**（与 adbutils 已确立的口径一致）。失败由「静默」改为「可观测」：
    每次调用都会刷新进程级快照，用 get_last_exec_status() 读取 ExecStatus（字段含义见该类），
    同时写日志（失败 WARNING、正常 DEBUG）。判断一次调用是否全部成功：

        >>> status = get_last_exec_status()
        >>> status.failed == 0 and not status.rejected
        True

    Args:
        cmd: 命令及其固定参数，例如 "unzip -o "。按 shell 词法拆成多个 argv；待处理的文件路径
            由本函数追加为**最后一个** argv，所以不要（也无法）在 cmd 里为它写占位符或引号。
        dir_name: **glob 模式**而不是裸目录（透传给 find_files → glob.glob），例如
            "d/*.zip"。传 "d" 或 "d/" 都匹配不到文件，于是什么都不会执行（既有语义，未改）。

    Returns:
        None: 恒不返回结果、恒不抛异常；成败必须靠 get_last_exec_status() 观测。

    Note:
        - fail-closed：cmd 为空白、拆出的 argv 为空、argv[0] 以 "-" 开头、引号不闭合时，
          一条请求都不发出，只留痕（快照 rejected=True 且 last_reason 以 _ABORTED 开头 +
          WARNING 日志）。
        - 超时：每个文件独立计时 DEFAULT_EXEC_TIMEOUT 秒。用的是 subprocess.run（超时由它
          自行 kill + wait），不会留下孤儿进程；超时计入 failed 与 timed_out，
          last_returncode 记 None。
        - 输出：stdout / stderr 不再像 os.system 那样直写终端，而是捕获后截断
          MAX_CAPTURED_CHARS 字符存进快照；正常走 DEBUG，失败走 WARNING。
        - 线程安全：可观测状态是进程级的「最近一次调用」快照，多线程并发调用时相互覆盖。

    Examples:
        >>> exec_cmd_in_files("unzip -o ", "d/*.zip")
        >>> get_last_exec_status().failed
        0
    """
    global _last_exec_status

    argv_prefix, reason = _prepare_argv(cmd)
    if not argv_prefix:
        aborted = "%s %s" % (_ABORTED, reason)
        _last_exec_status = ExecStatus(
            attempted=0,
            succeeded=0,
            failed=0,
            timed_out=0,
            rejected=True,
            last_returncode=None,
            last_failed_files=(),
            last_stderr=aborted,
            last_stdout="",
            last_reason=aborted,
        )
        logger.warning("exec_cmd_in_files %s：%s", _ABORTED, reason)
        return

    files = find_files(dir_name)
    attempted = 0
    succeeded = 0
    failed = 0
    timed_out = 0
    last_returncode: int | None = None
    last_stderr = ""
    last_stdout = ""
    failed_files: list[str] = []

    for f in files:
        # S-01 的命门：文件路径作为「独立的一个 argv 元素」追加，绝不与 cmd 拼接成字符串，
        # 于是 shell 元字符对它没有任何语义。
        argv = argv_prefix + [f]
        attempted += 1
        logger.debug("执行命令: %r (timeout=%ss)", argv, DEFAULT_EXEC_TIMEOUT)
        try:
            completed = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                timeout=DEFAULT_EXEC_TIMEOUT,
            )
        except subprocess.TimeoutExpired as exc:
            failed += 1
            timed_out += 1
            last_returncode = None
            last_stdout = _decode(exc.stdout)
            last_stderr = "命令超时（%ss）: %s" % (DEFAULT_EXEC_TIMEOUT, _decode(exc.stderr))
            failed_files.append(f)
            logger.warning(
                "命令超时（%ss）: %r -> %r（subprocess.run 已回收子进程）",
                DEFAULT_EXEC_TIMEOUT,
                argv_prefix,
                f,
            )
            continue
        except OSError as exc:
            # FileNotFoundError（命令不存在）/ PermissionError 等一并收口：FileNotFoundError
            # 是 OSError 的子类，一个分支就够。旧实现 os.system 遇到不存在的命令同样不抛异常，
            # 只返回非 0，这里保持「不抛新异常」的对外约定。
            failed += 1
            last_returncode = None
            last_stdout = ""
            last_stderr = "命令无法启动: %s: %s" % (type(exc).__name__, exc)
            failed_files.append(f)
            logger.warning("%s -> %r", last_stderr, f)
            continue

        last_returncode = completed.returncode
        last_stdout = _decode(completed.stdout)
        last_stderr = _decode(completed.stderr)
        if completed.returncode == 0:
            succeeded += 1
            continue
        failed += 1
        failed_files.append(f)
        logger.warning(
            "命令退出码 %s: %r -> %r；stderr=%r",
            completed.returncode,
            argv_prefix,
            f,
            last_stderr,
        )

    _last_exec_status = ExecStatus(
        attempted=attempted,
        succeeded=succeeded,
        failed=failed,
        timed_out=timed_out,
        rejected=False,
        last_returncode=last_returncode,
        last_failed_files=tuple(failed_files),
        last_stderr=last_stderr,
        last_stdout=last_stdout,
        last_reason="",
    )
    if failed:
        logger.warning(
            "exec_cmd_in_files 结束：%d/%d 个请求失败（其中超时 %d 次），失败路径见 last_failed_files",
            failed,
            attempted,
            timed_out,
        )


@typechecked
def find_sub_dirs(dir_name: str) -> list[str]:
    """
    查找目录中的一层子文件夹。

    Args:
        dir_name (str): **目录路径本身**，不是 glob 模式，例如 "c:/temp"。
            路径里的 ``*`` ``?`` ``[`` ``]`` 一律按**字面**理解（入参经 glob.escape 转义）。

    Returns:
        list[str]: dir_name 下全部一层子目录的完整路径。目录不存在、入参是文件、
            或该目录下没有子目录时返回空列表；不抛异常。

    Note:
        入参语义（AC-07 钉死，修复 NEWP-01 / NEWP-02 / NEWP-03）：

        | 函数 | 入参含义 | 入参里的 ``*?[]`` |
        | :-- | :-- | :-- |
        | find_files(dir_name) | **glob 模式** | 有通配语义 |
        | find_sub_dirs(dir_name) | **字面目录** | 无通配语义，按字符本身匹配 |

        因此 ``find_sub_dirs("d/*")`` 不是"多列一层"，而是去找名字真叫 ``d/*`` 的目录，
        找不到就返回空列表。改造前它会静默下探一层返回孙子目录（错值不报错），
        这条失效是 AC-07 明确接受的破坏点。改造前更严重的两种错值已一并消除：
        目录名含 ``[`` ``]`` 时整个枚举落空（NEWP-01）、目录名含 ``*`` 或 ``?`` 时
        把兄弟目录的内容一并端走（NEWP-02，越权枚举）。

        有意保留、均不视为缺陷：以 ``.`` 开头的子目录不被收（glob 规则，而
        get_file_list 走 os.listdir/os.walk 会收，见 NEWP-04）；返回**顺序不保证**
        （NEWP-06）。指向目录的符号链接算子目录（os.path.isdir 跟随链接），悬空链接不算。

    Examples:
        >>> find_sub_dirs("/var")
        ['/var/log', '/var/tmp']
        >>> find_sub_dirs("/tmp/backup[2024]")     # 中括号按字面，能正常枚举
        ['/tmp/backup[2024]/kid']
        >>> find_sub_dirs("/tmp/data/*")           # 不再下探一层，按字面找不到
        []
    """
    # AC-07：转义的是入参，本函数自己补的 "/*" 仍是唯一的通配段。
    # glob.escape 只转义 * ? [ ]，不动路径分隔符与反斜杠（本机实测），
    # 所以 "d/*" 这类入参会被还原成"名为 d 的目录下的字面分量 [*]"，即找不到。
    dir_list: list[str] = []
    for d in glob.glob(glob.escape(dir_name) + "/*"):
        if os.path.isdir(d):
            dir_list.append(d)
    return dir_list


@typechecked
def get_file_list(path: str, recursive: bool) -> list[str]:
    """
    获取给定路径下的所有文件路径，包含子目录

    Args:
        path (str): 路径
        recursive (bool): 是否递归子目录

    Returns:
        list: 包含所有文件的路径列表
    """
    # os.walk 的 files 与 os.listdir 的返回值在 path 为 str 时元素均为 str，
    # os.path.join(str, str) 亦返回 str，故此处列表元素类型确定为 str。
    file_list: list[str] = []
    if not os.path.exists(path):
        return file_list
    if recursive:
        for root, dirs, files in os.walk(path):
            for i in files:
                i_path = os.path.join(root, i)
                if os.path.isfile(i_path):
                    file_list.append(i_path)
    else:
        files = os.listdir(path)
        for i in files:
            i_path = os.path.join(path, i)
            if os.path.isfile(i_path):
                file_list.append(i_path)
    return file_list
