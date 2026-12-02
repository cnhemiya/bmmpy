# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2
@author  cnhemiya@qq.com
@date    2024-10-28 00:12

@brief 网络 http 相关

@note 本模块两个公开函数共同遵守的安全与失败口径：
    * **协议白名单**：URL 解析出的 scheme 只放行 ``http`` / ``https``；``file``、``data``、
      ``gopher``、``ftp`` 等一律**抛 :exc:`ValueError` 拒绝，且不发起任何网络访问、
      不触碰目标文件**。
    * **异常语义与 HEAD 一致**：网络错误、HTTP 错误码、超时、读取中途断流、解码失败、
      本地写盘失败等**原本会抛的路径仍然抛出同一类型**，不降级为静默的空值。唯一的
      新增异常是白名单拒绝的 ``ValueError``（属"入参非法"语义，见各函数 ``Raises:``）。
    * **取数不留悬挂连接**（H-02）：两处 ``urlopen`` 一律包在 ``with`` 里，任何退出路径
      （HTTPError / URLError / 超时 / 读取中途断流 / 解码失败）都会先关闭响应对象及其底层
      连接再向上抛。``__exit__`` 返回 False（``IOBase`` 与 ``tempfile._TemporaryFileWrapper``
      两条链路都如此），因此**既不吞也不替换主异常**；实测裸调用返回的
      ``http.client.HTTPResponse`` 在 ``read()`` 之后 ``closed`` 仍为 ``False``，包进 ``with``
      后为 ``True``。唯一被有意保留不关闭的是抛给调用方的 :exc:`urllib.error.HTTPError`
      自带的 ``fp``——那是对外契约（调用方约定可以 ``err.read()`` 读错误体）。
    * **失败可观测**：抛异常之前先把中文原因写入模块级可观测出口 :data:`last_error`，
      它是**补充诊断信息**，不改变异常语义，也不作为唯一的失败信号。落盘权限走了兜底
      降级（见下条）时也会写入一句中文说明，但那种情况**函数是成功的**，说明只是降级留痕。
    * **落盘不破坏原文件**：``download_data`` 先把数据完整取回，再经同目录唯一的
      ``.part`` 临时文件 + ``os.replace`` 原子改名；任何失败路径都不改动目标文件。
    * **临时文件不泄密**（CWE-377/CWE-276）：临时文件以 ``O_CREAT | O_EXCL`` 创建，
      并在**写入任何字节之前** ``os.fchmod`` 到最终期望权限（目标已存在则继承其权限，
      不存在则用 umask 的实际结果），使「含数据的整个生命周期」权限都不宽于目标；
      ``O_EXCL`` 同时挡掉「他人预埋 ``.part`` 符号链接」的写穿攻击（CWE-59）。
    * **不会写出无人可读的文件**（H-1）：上述"继承目标权限"若继承到一个 owner 自己都
      没有读写位的权限（如 ``0000``、``0040``、``0004``），照抄会产出一个「下载正常返回、
      但连文件主都读不到」的文件。因此 owner 段的读写位是**下限**：缺失时按 ``mode | 0o600``
      补齐，**只补 owner 段、绝不新增 group/other 位**，故可读主体集合不变；``0600`` /
      ``0640`` / ``0644`` 这类合理受限权限仍逐位原样继承。详见 :func:`_desired_mode`。
"""

import http.client
import os
import re
import stat
import urllib.request
from urllib.parse import urlsplit

from typeguard import typechecked

# 协议白名单（H-06）。判定一律基于 urlsplit 解析出的 scheme，不做字符串前缀匹配。
# 刻意不放行 ftp：仓库内没有任何 ftp 调用方（grep 实测 download_data/get_data_by_re
# 零调用点），放行只会额外打开「匿名 FTP 读取 + 内网探测」两类面，与白名单的最小权限
# 目的相悖。将来确有需求应以显式开关（如 allow_ftp 参数）单独评审，而非默认放行。
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

# 「取数」阶段的异常族。**只用于捕获后写入 last_error 再原样 raise**，绝不吞掉，
# 因此对外抛出的异常类型与 HEAD 逐字一致。
# 覆盖面：URLError / HTTPError / socket.timeout / socket.gaierror / ConnectionError
# 全部是 OSError 的子类；http.client.IncompleteRead、BadStatusLine 等 HTTP 协议层
# 错误只继承 HTTPException（RemoteDisconnected 两者都继承），故必须并列列出；
# urlopen 对畸形 URL 会抛 ValueError，硬编码 utf-8 解码失败抛 UnicodeDecodeError。
# 刻意不含 re.error：正则写错与 HEAD 一样直接向上抛，本就不需要在此登记。
_FETCH_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    http.client.HTTPException,
    ValueError,
    UnicodeDecodeError,
)

# owner 段读写位（H-1 的权限下限）。用作权限判定的掩码：继承来的权限若不含这两位，
# 就意味着"文件主自己既不能读也不能（或不能只）写"，必须兜底补齐，见 _desired_mode。
_OWNER_RW_MODE: int = stat.S_IRUSR | stat.S_IWUSR  # 0o600

# 模块级可观测出口：最近一次失败的中文原因，正常成功时为 None。
# **定位是补充诊断信息**：失败的真实信号仍是向上抛出的异常（与 HEAD 一致），last_error
# 只是额外给出"哪次调用、哪个 URL、底层原因是什么"的中文说明。
# 唯一的例外：落盘权限触发 H-1 兜底降级时也会写入一句说明，而那次调用是**成功**的，
# 所以"last_error 非 None"绝不能当"失败"读（成败判据始终是异常本身）。
# 语义为「进程级、最后写入者胜」，每次调用开始时清空；多线程下只适合日志排查，
# 不能作为成败判据（成败判据是异常本身）。
last_error: str | None = None


def _is_allowed_scheme(url: str) -> bool:
    """判断 URL 的协议是否落在白名单内。

    判定基于 ``urlsplit`` 解析出的 ``scheme``，而不是字符串前缀匹配，因此可以正确归类
    这些畸形形态：``HTTP://``、``HTTPS://`` 等大小写变体；``" http://x"`` 等前导空白
    （urlsplit 会剥掉首尾空白与制表符后仍能识别出真实 scheme）；``//etc/hostname``
    这类省略 scheme 的形态（scheme 为空串 → 拒绝）；``file:/etc/passwd`` 单斜杠形态
    （scheme 仍是 ``file`` → 拒绝）。urlsplit 自身解析失败（如 ``http://[bad`` 抛
    ``ValueError``）时按「不安全」处理，宁可拒绝也绝不带着可疑输入去发请求。

    Args:
        url: 待判定的 URL 原文。

    Returns:
        bool: 协议在白名单内返回 True，否则（含解析失败）返回 False。
    """
    try:
        # urlsplit 已把 scheme 归一为小写；再 .lower() 一次，避免依赖实现细节。
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        return False
    return scheme in _ALLOWED_SCHEMES


def _record_error(message: str | None) -> None:
    """写入模块级可观测出口 :data:`last_error`。

    Args:
        message: 失败原因描述；传 None 表示在本次调用开始时清空旧值。
    """
    global last_error
    last_error = message


def _scheme_reject_reason(url: str) -> str:
    """生成非白名单协议的拒绝原因，供 :data:`last_error` 与 ``ValueError`` 消息共用。

    Args:
        url: 被拒绝的 URL 原文。

    Returns:
        str: 含实际协议（或「无法解析」说明）与被拒原因的中文描述。
    """
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError as exc:
        return f"URL 无法解析（{exc}），按不安全处理，仅允许 http/https: {url!r}"
    shown = scheme if scheme else "无 scheme"
    return f"URL 协议不在白名单内（实际协议: {shown}），仅允许 http/https: {url!r}"


def _reject_scheme(func_name: str, url: str) -> None:
    """记录拒绝原因并抛出白名单异常（抛出前不发起请求、不触碰任何文件）。

    Args:
        func_name: 调用方函数名，用作 last_error 的前缀。
        url: 被拒绝的 URL 原文。

    Raises:
        ValueError: URL 协议不在白名单内。
    """
    reason = _scheme_reject_reason(url)
    _record_error(f"{func_name}: {reason}")
    raise ValueError(reason)


def _remove_quietly(path: str) -> None:
    """尽力删除临时文件；删除失败时不再抛异常。

    Args:
        path: 待删除的临时文件路径。
    """
    try:
        os.remove(path)
    except OSError:
        pass  # 已被 os.replace 改名走、或本就无删除权限：都不该影响主流程结果


def _desired_mode(fd: int, target: str) -> tuple[int, str | None]:
    """算出临时文件在**写入任何字节之前**就应当具备的权限位。

    两条取值规则与原实现的兼容性都是实测确认的：

    * 目标已存在 → 直接继承目标现有权限。HEAD 的 ``open(target, "wb+")`` 复用目标 inode，
      权限位天然不变；改名方案必须显式对齐，否则会把 0600 的敏感文件放宽成 0644。
    * 目标不存在 → 取 ``os.open`` 传入 ``0o666`` 后被进程 umask 掩出的**实际**权限
      （即 ``fstat`` 的返回），与 HEAD 新建文件的权限完全等价。刻意不用成对
      ``os.umask()`` 去反推：那是进程级写操作，多线程下会给无关线程的建文件行为改掩码；
      也不用固定 ``0o644``：在 umask=077 的进程里那反而比 HEAD 更宽。

    H-1 兜底（owner 段读写位是下限）：上面"无条件继承"遇到 owner 自己都没有读写位的权限
    就会出严重问题——目标为 ``0000`` 时照抄 ``0000``，``download_data`` **正常返回**，却
    落下一个连文件主自己都读不到的文件（实测：HEAD 在该场景抛 ``PermissionError``，失败
    可见；改名方案把这份失败变成了无声的成功，比 HEAD 更糟）。``0040``、``0004`` 同理会
    写出 owner 读不到的文件。因此只要继承结果 ``mode & 0o600`` 不含 owner 读写位，就不原样
    照抄，而是补成 ``mode | 0o600``。该兜底的边界由实测与"最小改动"共同决定：

    * **只补 owner 段**，不新增任何 group / other 位，因此可读可写的主体集合不变
      （``0040`` → ``0640`` 的 group 读位、``0004`` → ``0604`` 的 other 读位都原样保留），
      不会造成 CWE-276 意义上的暴露面扩大；这是"不得放大受限但合理的权限"的落点。
    * owner 读写齐全的权限（``0600`` / ``0640`` / ``0644``）**逐位原样继承**，与 HEAD 一致。
    * ``0400`` / ``0444`` 这类只读场景仍会补上 owner 写位（``0400`` → ``0600``、
      ``0444`` → ``0644``）：读权限集合完全不变，只是让"刚下载完的 owner"能正常处理自己的
      文件。这是本函数唯一改变 owner 自身能力之处，属有意取舍，需随 AC-01 一并报备。
    * 目标不存在这条分支同样受该下限约束：极端 umask（如 0777）会把新文件掩成 ``0000``，
      兜底后至少 owner 可用。
    * setuid / setgid / sticky 三个特殊位不参与判定、不增不减，随继承结果原样保留
      （与改造前一致）。

    Args:
        fd: 刚创建、尚未写入任何数据的临时文件描述符。
        target: 最终目标路径。

    Returns:
        tuple[int, str | None]: (在写入任何数据之前就要设置到位的权限位, 兜底说明)。
            走了兜底时第二项为一句中文原因，由调用方写入 :data:`last_error` 留痕；
            未走兜底（正常继承）时为 None。
    """
    try:
        existing = os.stat(target)
    except OSError:
        # 目标不存在（含指向空洞的符号链接）：用 umask 已经生效的实际权限
        raw = stat.S_IMODE(os.fstat(fd).st_mode)
        origin = "权限取自 umask 的实际结果"
    else:
        raw = stat.S_IMODE(existing.st_mode)
        origin = f"权限继承自目标现有权限 {oct(raw)}"
    if raw & _OWNER_RW_MODE == _OWNER_RW_MODE:
        return raw, None
    # 下限兜底：只在 owner 段补齐读写位，group / other 段一个 bit 都不动
    mode = raw | _OWNER_RW_MODE
    reason = (
        f"目标权限对 owner 不可读/写（{origin}，owner 段 {oct(raw & 0o700)} 缺读写位），"
        f"已按最小可用权限 {oct(mode)} 落盘：仅补齐 owner 读写位，未新增任何组/其他用户权限"
    )
    return mode, reason


def _write_atomically(tmp_path: str, target: str, data: bytes) -> None:
    """把 data 原子写到 target：创建即受限 → 写入前 fchmod → fsync → 改名。

    顺序刻意如此，用来消除两处由「临时文件 + 改名」自身引入的安全回退：

    * **CWE-377/CWE-276 权限窗口**：若在写入之后才 chmod，临时文件会有一段时间
      「已含完整数据却仍是 umask 默认的 0644」，同机任意用户 ``os.listdir()`` 枚举到
      ``.part`` 即可直接读取（随机后缀不构成防护，枚举不需要猜测）。改成先
      ``fchmod`` 再写，文件在整个含数据生命周期内都不宽于最终目标权限。
    * **CWE-59 符号链接写穿**：用 ``O_CREAT | O_EXCL`` 创建，路径已存在（含符号链接）
      时直接失败，绝不透过他人预埋的链接去写链接指向的文件。

    清理只针对本函数成功创建出来的文件：``os.open`` 因 ``O_EXCL`` 撞名失败时该路径属于
    别人，不能删。

    收紧到的"最终期望权限"由 :func:`_desired_mode` 计算：继承目标权限（或 umask 实际结果），
    并对其 owner 段读写位做 H-1 下限兜底。

    Args:
        tmp_path: 同目录下的唯一临时文件路径。
        target: 最终目标路径。
        data: 已经完整取回的响应体。

    Raises:
        OSError: 创建（含 FileExistsError 撞名）、fchmod、写入、改名失败，原样抛出。
    """
    # O_EXCL：路径已存在（哪怕是符号链接）就失败；0o666 让 umask 决定新建文件的缺省权限
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    owned = True
    try:
        _restrict_mode_before_write(fd, tmp_path, target)  # 收紧发生在任何字节之前
        with os.fdopen(fd, "wb") as sink:
            owned = False  # 描述符所有权自此交给文件对象，由 with 负责关闭
            sink.write(data)
            sink.flush()
            os.fsync(sink.fileno())  # 先确保数据真正落盘，再让目标路径指向它
        os.replace(tmp_path, target)  # 同目录内原子改名
    except BaseException:
        if owned:
            os.close(fd)
        _remove_quietly(tmp_path)  # 只清理我们自己创建的文件
        raise


def _restrict_mode_before_write(fd: int, tmp_path: str, target: str) -> None:
    """在写入任何字节之前，把临时文件的权限对齐到最终期望权限。

    期望权限由 :func:`_desired_mode` 给出（继承目标权限，并按 H-1 兜底保证 owner 至少
    可读写）；走了兜底时，本函数负责把那句中文说明写入 :data:`last_error` 留痕。

    优先用 ``os.fchmod``（POSIX）：它作用于我们自己握有的描述符，即便同目录的攻击者在
    此刻把路径换成符号链接，也改不到我们的 inode 上，因此不存在「chmod 落到别人文件、
    我们的文件仍是 0644 就开始写数据」的错位。``os.fchmod`` 在 Windows 上不存在，退化为
    按路径 ``os.chmod``：时序仍然是「先收紧、后写入」，且 Windows 没有 POSIX 的
    other-readable 位（mode 参数实质只切换只读位），风险面与 POSIX 不同。

    Args:
        fd: 刚创建、尚未写入任何数据的临时文件描述符。
        tmp_path: 临时文件路径（仅 Windows 回退路径按路径 chmod 时使用）。
        target: 最终目标路径。
    """
    mode, fallback = _desired_mode(fd, target)
    if fallback is not None:
        # H-1 兜底留痕：这次调用仍然是**成功**的（数据照样落盘），写 last_error 只为让
        # "权限被降级补齐"这件事可观测。本模块只有 download_data 会走到落盘路径，
        # 因此前缀写死为 download_data；口径仍是"补充诊断信息，不是失败判据"。
        _record_error(f"download_data: {fallback}: {target!r}")
    if hasattr(os, "fchmod"):
        os.fchmod(fd, mode)
    else:  # pragma: no cover - Windows 专属分支，Linux 上不可达
        os.chmod(tmp_path, mode)


@typechecked
def get_data_by_re(url: str, re_str: str) -> list[str]:
    """
    从指定 URL 中根据给定的正则表达式提取数据

    Args:
        url (str): 要访问的 URL，协议必须是 http 或 https
        re_str (str): 正则表达式，用于匹配数据

    Returns:
        list[str]: 匹配到的数据列表（可能为空列表，表示"取到页面但没有匹配"）

    Raises:
        ValueError: URL 协议不在白名单内（仅允许 http/https）。**这是本批有意引入的
            对外行为变更**：HEAD 上 ``file://`` 会成功读出本机文件，现在一律抛
            ValueError，且抛出前不发起任何请求。
        urllib.error.URLError: 网络不可达、DNS 失败、连接被拒（含子类 HTTPError）。
        http.client.HTTPException: HTTP 协议层错误（状态行畸形、响应不完整等）。
        OSError: 读取超时、连接被重置等。
        UnicodeDecodeError: 页面无法按 utf-8 解码。
        re.error: ``re_str`` 不是合法正则表达式。

    Note:
        抛异常前会把中文原因写入模块级可观测出口 ``bmmpy.bmmhttp.last_error``（成功时为
        None，每次调用开始时清空）。异常类型与 HEAD 完全一致，``last_error`` 只是补充
        诊断信息，失败信号仍以异常为准。协议不在白名单内时**不会发起任何请求**。

    Examples:
        >>> get_data_by_re("https://example.com", r"\\d+")
        ['123', '456']
        >>> get_data_by_re("file:///etc/passwd", r".+")   # 协议被拒绝，零请求
        Traceback (most recent call last):
            ...
        ValueError: URL 协议不在白名单内（实际协议: file），仅允许 http/https: ...
    """
    _record_error(None)
    if not _is_allowed_scheme(url):
        _reject_scheme("get_data_by_re", url)
    try:
        # H-02：响应对象必须进上下文管理器。3.11 实测 http/https 路径下 urlopen 返回的是
        # ``http.client.HTTPResponse``，其 ``__enter__`` 返回自身、``__exit__`` 调 ``close()``
        # 且返回 False（与 IOBase 同义：绝不吞主异常），因此异常类型与异常链都和裸调用逐字
        # 一致；裸调用则要靠引用计数归零才关连接，中途抛错时连接会悬着。
        with urllib.request.urlopen(url, timeout=60) as response:
            html = response.read().decode("utf-8")
    except _FETCH_ERRORS as exc:
        # 只记录原因，不吞异常：原样向上抛出，异常类型与 HEAD 保持一致
        _record_error(f"get_data_by_re: 取数失败: {url!r} -> {exc!r}")
        raise
    data = re.findall(re_str, html)
    return data


@typechecked
def download_data(url: str, file_name: str) -> None:
    """
    从指定 URL 下载数据并保存到文件

    采用「先取数、后落盘」+「同目录唯一 ``.part`` 临时文件 + ``os.replace`` 原子改名」，
    因此取数失败或写盘失败都**不会截断、不会破坏**已存在的目标文件，也不会留下垃圾文件。

    Args:
        url (str): 要下载数据的 URL，协议必须是 http 或 https
        file_name (str): 保存数据的文件名

    Returns:
        None

    Raises:
        ValueError: URL 协议不在白名单内（仅允许 http/https）。**这是本批有意引入的
            对外行为变更**：HEAD 上 ``file://`` 会把本机文件复制过去，现在一律抛
            ValueError，且抛出前不发起任何请求、不创建也不改动目标文件。
        urllib.error.URLError: 网络不可达、DNS 失败、连接被拒（含子类 HTTPError）。
        http.client.HTTPException: HTTP 协议层错误（状态行畸形、响应不完整等）。
        OSError: 读取超时、连接被重置，以及本地写盘失败（父目录不存在
            FileNotFoundError、目录不可写 PermissionError、目标是目录
            IsADirectoryError、磁盘空间不足 ENOSPC 等）。

    Note:
        抛异常前会把中文原因写入模块级可观测出口 ``bmmpy.bmmhttp.last_error``（正常成功时
        为 None，每次调用开始时清空）。异常类型与 HEAD 一致，``last_error`` 只是补充诊断
        信息，失败信号仍以异常为准。目标文件原本不存在时，失败后仍然不存在（不会留下
        0 字节占位文件）。
        **权限口径（H-1）**：目标文件已存在时落盘后继承其权限位（``0600`` / ``0640`` /
        ``0644`` 等与 HEAD 逐位一致）；但若继承结果对 owner 自己没有读写位（``0000``、
        ``0040``、``0004`` 这类），照抄会产出"下载正常返回、连文件主都读不到"的文件，
        因此改为按最小可用权限 ``mode | 0o600`` 补齐 owner 读写位后再写入——只补 owner 段，
        不新增任何组/其他用户权限。这种情况函数**仍属成功**，只在 ``last_error`` 留下一句
        中文降级说明。``0400`` / ``0444`` 等只读目标会被补上 owner 写位（读权限集合不变）。
        与 HEAD 的顺序差异：HEAD 先 ``open(file_name, "wb+")`` 再请求，因此本地路径错误
        会**先于**网络错误暴露；本实现反过来（这正是 H-07 修复的关键），故同一场景下
        先抛出的异常可能从 OSError 变为网络异常，但失败后目标文件必然完好。

    Examples:
        >>> download_data("https://example.com/a.bin", "/tmp/a.bin")
        >>> last_error is None
        True
        >>> download_data("file:///etc/passwd", "/tmp/x")   # 协议被拒绝，不碰磁盘
        Traceback (most recent call last):
            ...
        ValueError: URL 协议不在白名单内（实际协议: file），仅允许 http/https: ...
    """
    _record_error(None)
    if not _is_allowed_scheme(url):
        _reject_scheme("download_data", url)
    # H-07 关键点一：此刻还没有打开任何文件。连接被拒、4xx/5xx、读取中途断流都在这一步
    # 抛出（异常类型与 HEAD 相同），而目标文件保持逐字节不变——不再出现「请求失败但文件
    # 已被无声截成 0 字节」。
    try:
        # H-02：与 get_data_by_re 同理，响应对象一律进上下文管理器；HTTPError / URLError /
        # IncompleteRead / 超时等任何退出路径都会先 close() 再向上抛，异常类型不变。
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
    except _FETCH_ERRORS as exc:
        _record_error(f"download_data: 取数失败，目标文件未被改动: {file_name!r} -> {exc!r}")
        raise
    # H-07 关键点二：数据已完整到手，才允许写盘。临时文件名带 pid + 随机后缀，保证并发
    # 写同一目标路径时各用各的临时文件互不踩踏；os.replace 在同目录内是原子操作，最终
    # 内容必然是某一次完整写入，不会是多份数据的混合体。
    # 刻意不做 abspath 规范化：临时文件与目标文件必须由同一个 dirname() 解析到同一个
    # 目录（保证同文件系统内的原子改名），且像 file_name="" 这种退化入参要与 HEAD 抛出
    # 同一异常（HEAD 的 open("", "wb+") 抛 FileNotFoundError，此处 os.replace 同样抛
    # FileNotFoundError，而不是规范化成 cwd 后变成 IsADirectoryError）。
    parent = os.path.dirname(file_name)
    tmp_path = os.path.join(
        parent,
        f"{os.path.basename(file_name)}.{os.getpid()}.{os.urandom(4).hex()}.part",
    )
    try:
        # 临时文件的创建、写入前收紧权限、fsync、改名与失败清理，全部收在
        # _write_atomically 里；那里的清理只删本模块自己创建的文件。
        _write_atomically(tmp_path, file_name, data)
    except OSError as exc:
        # 写盘或改名失败：此刻目标文件尚未被替换（改名失败同样是原样保留），原内容完好；
        # 这里同样只记录原因再原样抛出，异常仍是 HEAD 会抛的 OSError 家族。
        _record_error(f"download_data: 写盘失败，目标文件保持原状: {file_name!r} -> {exc!r}")
        raise
