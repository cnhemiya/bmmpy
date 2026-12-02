# -*    coding: utf-8 -*-

import codecs
import locale
import logging
import math
import platform
import posixpath
import re
import shlex
import subprocess
import time
from collections.abc import Sequence

# 子进程超时分档（秒）。adb 各命令耗时跨度极大，统一一档会把大 APK 安装误杀，太短又会永久挂起：
#   * DEFAULT_TIMEOUT：devices / getprop / keyevent / tap 一类，正常毫秒级完成；
#   * MEDIUM_TIMEOUT：tcpip 会重启 adbd、connect 要等 TCP 握手、am start -W 可能是冷启动、
#     截屏要经 adb 传回整张 PNG，都可能拖到十秒量级，放宽到 2 分钟；
#   * LONG_TIMEOUT：install 大 APK 需传输 + 校验，按 5 分钟。
DEFAULT_TIMEOUT = 30.0
MEDIUM_TIMEOUT = 120.0
LONG_TIMEOUT = 300.0

logger = logging.getLogger(__name__)

# 本机 shell 的操作符集合。shell=False 之后这些字符只会是 adb 的普通参数字符，
# 不再具有任何语义；检测到入参含它们时只留痕提示，不拦截（S6）
_LOCAL_SHELL_OPERATORS = "|;&<>`$(){"

# adb 设备序列号的实际可打印集，第 5 轮按负责人裁决收窄：
#   保留 . _ : -（USB 序列号常见字母数字，网络设备是 host:port，emulator 是 emulator-5554）；
#   去掉 ;（实测 "EMU;rm" 会被放行，虽然 shlex.quote 使它不构成注入，但序列号本不应含
#     分号，放行只会掩盖被污染的配置）与 + @ = ,（无任何已知 adb 序列号用例）。
# 拿不准的字符一律留在拒绝侧：本表白名单不匹配时整条命令拒绝发出（见 __device_argv），
# 「功能不可用」远好于「破坏性操作打到非预期设备」。
_SERIAL_RE = re.compile(r"^(?!-)[A-Za-z0-9._:-]{1,128}$")

# 无法安全执行的降级说明统一用这个前缀写进 last_stderr，便于调用方识别
_ABORTED = "<未发出请求>"

# 解析失败的降级说明前缀（AC-08）。与 _ABORTED 并列：前者=命令没发出，后者=命令发了但
# 输出无法解析成可信取值。调用方靠这两个前缀区分「没做」与「做了但结果不可信」。
_PARSE_FAILED = "<解析失败>"

# dumpsys display 里承载屏幕分辨率的字段名（__findAll 按子串包含匹配，区分大小写）
_RESOLUTION_MARKER = "mStableDisplaySize"

# 解析失败时写进 last_stderr 的原文上限（字符数）。日志路径不落原文，只落长度（C-03）；
# 有限原文只留在 last_stderr 里供调用方诊断（与 last_stderr 保留 stderr 原文同口径）。
_PARSE_TRACE_LIMIT = 120


def _is_blank(value: object) -> bool:
    """判断设备号之类的可选配置是否等同于「未设置」。

    Args:
        value: 原始配置值，可能是 None、空串或纯空白。

    Returns:
        True 表示应按「未设置」处理，而不是当成一个真实取值。
    """
    return value is None or str(value).strip() == ""


def _is_pure_digits(value: str) -> bool:
    """判断解析出来的取值是不是「非空 ASCII 纯数字串」（AC-08 的统一判据）。

    刻意不用 str.isdigit() 单独判定：它把全角数字「１２３」、阿拉伯-印度数字「١٢٣」与
    上标「²」也算数字，而这些取值喂给调用方的 int() 会直接抛错。isascii() 把这类挡掉。

    Args:
        value: 从设备输出里切出来的候选取值。

    Returns:
        True 表示可以当作数值返回给调用方；False 表示解析失败。
    """
    return value != "" and value.isascii() and value.isdigit()


def _quote_arg(value: object) -> str:
    """把来自调用方的数据转义成「一个」安全参数（R-01 的逐点转义入口）。

    Args:
        value: 任意取值，先 str() 再转义。数值型参数同样要处理——形参没有类型约束，
            调用方完全可以传 "; rm -rf /"。

    Returns:
        经 shlex.quote 包裹的串。只含字母数字与 .-:/=,_+ 等 shell 安全字符时原样返回，
        这类取值的命令串与 HEAD 逐字相同；含空格或 ; | & $ ` 等元字符时会加上单引号，
        此时 adb / 设备 sh 看到的内容与 HEAD **不同**——那正是修复点：HEAD 把这类取值
        直接拼进命令串，会被拆成多个 token（实测 installApp("/data/my app.apk") 在 HEAD
        下拆成 2 个 argv）。
    """
    return shlex.quote(str(value))


def _mask(value: object) -> str:
    """把敏感取值收缩成「长度 + 首字符」摘要，供日志使用（S5）。

    Args:
        value: 任意取值。

    Returns:
        形如 ``e***<len=12>`` 的摘要；不含完整原文，无法据此还原口令或序列号。
    """
    text = str(value)
    if not text:
        return "<empty>"
    return "%s***<len=%d>" % (text[0], len(text))


def _type_of(item: object) -> str:
    """只暴露类型名，不暴露取值（用于非 str 的 argv 元素）。"""
    return "<%s>" % type(item).__name__


class AdbUtils:
    """adb 命令行封装。

    全部子进程调用都收敛到私有执行器 __run：shell=False + argv 列表 + capture_output +
    timeout。**方法名、参数签名、返回类型**与 HEAD 完全一致（41 个公有成员 0 丢失 / 0 签名
    变化，另新增 4 个只读属性）；但**部分调用的实际行为是有意变更**的，不在此声称"与原实现
    一致"。已实测确认的有意差异清单：

    1. 入参不再交给本机 shell：``|`` ``;`` ``&&`` ``>`` 通配符 反引号 ``$( )`` 等本机 shell
       语义不再可用（只留 WARNING 痕迹，字符作为普通参数传给 adb）。因此原本靠本机 shell 实现
       的管道 / 重定向写法失效，例如 adbCmd("logcat -d | grep x")。
    2. 设备侧命令串整体作为单个 argv 传给 adb shell，因此含空格的取值不再被拆词：
       sendText("i am unique")、startWebpage("...&...") 由「HEAD 下被截断/失效」变为正常工作；
       含空格的本机路径（installApp("/data/my app.apk")）由「HEAD 拆成 2 个 argv」变为 1 个。
    3. swipe(..., duration=None/空白) 现在**省略**该参数，而不是发出一个空串参数。
    4. adbDeviceID 的 **setter 读回值**与 HEAD 不同（HEAD 构造与 setter 语义自相矛盾，本轮
       统一为一条路径）：详见 adbDeviceID 属性 docstring。adbPath 的读写与 HEAD 完全一致。
    5. 非法数据从「抛异常或静默错发」变为「返回空串 + last_stderr 留痕」：可疑设备序列号、
       形态不符的参数（见 __arg 的 kind 分档）、含 NUL 的取值、被判定不合法的参数位等。
    6. 非法 encoding（如 HEAD 默认值 "ansi"、None）不再外泄 LookupError / TypeError，
       构造期退回 utf-8；currentActivity / currentPackage 在 HEAD 下必抛 AttributeError，
       现已修复为返回 str。
    """

    # 单个参数值的长度上限：足够容纳路径 / URL / 一段文本，又能挡住畸形巨串
    _MAX_ARG_LEN = 2000

    # 「值会被哪一层当选项解析」决定校验强度（§7.3 / FR-07，第 5 轮按负责人裁决拆出
    # local_path / device_path 两种语义完全不同的路径）：
    #   local_path  本机 adb 通路的**本地文件读取**（installApp）：攻击面只有「选项注入」，
    #     路径穿越对它没有安全意义——读哪个文件由调用方决定，不是攻击者可控的机密边界，
    #     因此允许相对路径，只要求「非空/非纯空白」且「不以 - 开头」。
    #   device_path 设备上的**写入目标**（screencapTo*）：目录穿越是真风险（../../etc/hosts、
    #     /data/misc/adb/adb_keys），必须绝对路径；再加 posixpath.normpath + 目录白名单。
    #   package/component/host 同属本机或设备通路的强语义标识，形态正则顺带排除前导 -。
    #   number/text 走设备 sh 通路，值已被 shlex.quote 封成单个 token，前导 - 不会改变
    #     本机语义，按 HEAD 行为放行，只受长度 / NUL 与「命令形状不变」约束。
    _KIND_PATTERN = {
        "local_path": re.compile(r"^(?![\s]*$)(?!-)[^\x00]+$"),
        "device_path": re.compile(r"^(?:/[^\x00]*|[A-Za-z]:[^\x00]*)$"),
        "package": re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,255}$"),
        "component": re.compile(r"^[A-Za-z][A-Za-z0-9_./]{0,255}$"),
        "host": re.compile(r"^(?!-)[A-Za-z0-9._:+-]{1,253}$"),
        "number": re.compile(r"^-?\d{1,15}(?:\.\d{1,6})?$"),
    }

    # 只有这些词来自我们自己代码里的模板字面量，才可以安全写进日志（§7.2 / FR-03）；
    # 两个直通口（adbCmd / adb / shell）的第一个词由调用方控制，不在白名单时只显示长度
    _TEMPLATE_KEYWORDS = frozenset(
        {
            "am",
            "bootloader",
            "connect",
            "devices",
            "disconnect",
            "dumpsys",
            "get-serialno",
            "get-state",
            "getprop",
            "input",
            "install",
            "kill-server",
            "pm",
            "reboot",
            "screencap",
            "start-server",
            "tcpip",
            "uninstall",
        }
    )

    # 主机级 adb 子命令 + 各自的**完整 argv 形状**：配置了可疑序列号时，只有命令词与参数
    # 形状都命中这张表才放行（第六批收口 + 第七批 F-08 修正）。
    #
    # 命令词集合的判据不是「我猜它不需要设备」，而是本机 adb 发行版自带的两份权威材料
    # 交叉印证：
    #   1) /usr/share/bash-completion/completions/adb 里显式维护的
    #      cmds_not_need_device="connect devices disconnect help keygen kill-server
    #                              start-server version"
    #   2) /usr/share/man/man1/adb.1 的 COMMANDS 分节（前三条排在 "Device commands" 小节
    #      之前）与 Scripting 小节对 start-server / kill-server 的描述
    # 形状取值：none=不接受任何参数；arg:<kind>=恰好 1 个该形态参数；
    # optional:<kind>=0 或 1 个；flag:<flag>=只允许重复该旗标（devices [-l]）。
    # <kind> 复用 _KIND_PATTERN（host / local_path 两档自带 (?!-) 前视，参数不可能以 - 开头），
    # 未登记的 kind 一律判不匹配 → 白名单是 fail-closed 的。
    # 刻意不收的邻项及理由：get-state / get-serialno / get-devpath、wait-for-* 在补全脚本里
    # 属于 cmds 且不在 cmds_not_need_device，man 描述也都是「那台设备」的状态/序列号/等待，
    # 属设备定向；track-devices / track-jdwp 同上；reconnect / features / host-features /
    # nodaemon 未列入 not_need_device 且本机版本行为无法实测，宁缺勿滥。
    _HOST_ARG_SHAPES: dict[str, str] = {
        "devices": "flag:-l",  # man: "List all connected devices"，SYNOPSIS 只给 [-l]
        "connect": "arg:host",  # man: "Connect to a device via TCP/IP" —— 目标来自参数
        "disconnect": "optional:host",  # man: 无参时断开**全部** TCP/IP 设备
        "help": "none",  # man: "Show help message." —— 纯客户端自述
        "version": "none",  # man: "Show version number." —— 同上
        "keygen": "arg:local_path",  # man: "Generate adb public/private key" —— 只写本地文件
        "start-server": "none",  # man: "Ensure that there is a server running."
        "kill-server": "none",  # man: "Kill the server if it is running." —— 自救手段
    }

    # 截屏落盘目录白名单：path 类型的正则放行不了 ..，必须 normpath 后再判定（§4.3）
    _SCREENCAP_DIRS = ("/sdcard", "/data/local/tmp")

    def __init__(self, adb_path="", adb_device_id="", encoding="", line_char=""):
        system = platform.system()
        # 先置可观测字段与超时：设备号 / 编码的规范化过程本身就可能触发降级留痕（__reject），
        # 放在后面会把构造期的痕迹覆盖掉
        self.__timeout: float | None = None
        self.__last_returncode: int | None = None
        self.__last_stderr: str = ""

        self.__adbPath = adb_path

        # 属性对外仍是「-s <serial>」这一整串。注意这**不等于**HEAD 的读写语义：HEAD 的
        # 构造函数加 "-s " 前缀而 setter 直接赋值不加前缀，两条路径自相矛盾；这里统一成
        # 一条规范化路径（代价是 setter 的读回值与 HEAD 不同，见 adbDeviceID docstring）。
        # 内部同时留一份序列号本体 self.__serial，供日志掩掉设备自己回显的序列号（FR-04）；
        # self.__device_block 非空表示「写入了可疑序列号」，此时除主机级命令外一律拒绝发出
        self.__adb_deviceID, self.__serial, self.__device_block = "", "", ""
        self.__set_device_id(adb_device_id)

        if line_char != "":
            self.__linechar = line_char
        elif system == "Windows":
            self.__linechar = "\r\n"
        elif system in ("Linux", "Darwin"):
            # R-18：原分支写作 "MacOS"，而 platform.system() 在 macOS 返回 "Darwin"，
            # 该行永不命中（macOS 实际一直走 else 拿 "\n"）。这里显式并列 Darwin → "\n"，
            # 属于把死分支改成等价的事实行为，macOS 上取到的行分隔符不变。
            self.__linechar = "\n"
        else:
            self.__linechar = "\n"

        if _is_blank(encoding):
            if system == "Windows":
                # R-03：原值 "ansi" 不是合法的 Python 编解码名（实测 codecs.lookup("ansi")
                # 抛 LookupError），Windows 用户每次解码都会崩。改为区域首选编码，仍可用
                # 构造参数 encoding 覆盖。
                self.__encoding = self.__default_encoding()
            else:
                self.__encoding = "utf8"
        else:
            # FR-02：显式传入的编码名同样要校验，否则「非法编码名每次解码必崩」只是换了
            # 触发条件（HEAD 的 encoding="ansi" / None 首次解码就抛 LookupError / TypeError）
            self.__encoding = self.__validated_encoding(str(encoding), "构造参数 encoding")

    @staticmethod
    def __validated_encoding(name: str, source: str) -> str:
        """校验编解码名是否可被 codecs 接受，非法则退回 utf-8（FR-02）。

        Args:
            name: 待校验的编解码名。
            source: 取值来源，仅用于日志定位（不含敏感数据）。

        Returns:
            能安全用于 bytes.decode 的编码名。
        """
        try:
            codecs.lookup(name)
        except (LookupError, TypeError):
            logger.warning("%s 给出的编码名不可用，已退回 utf-8", source)
            return "utf-8"
        return name

    def __normalize_device_id(self, device_id: object) -> tuple[str, str, str]:
        """把设备标识规范化成「-s <serial>」片段 + 序列号本体 + 拒绝原因。

        同时接受两种写法（构造参数与 setter 都接受，这正是对 HEAD 的修正点）：
            1) 序列号本体：  "emulator-5554"     → "-s emulator-5554"
            2) 已拼好片段：  "-s emulator-5554"  → "-s emulator-5554"（剥掉前缀再存）
        HEAD 只各自支持一种：构造函数无条件加前缀（传片段得到 "-s -s emulator-5554"，传
        None 得到 "-s None"），setter 则原样存下不转义（传本体读回不带 -s）。两者都不安全
        也不自洽，所以这里统一，代价是 setter 的读回值与 HEAD 不同（详见 adbDeviceID）。
        剥前缀只在「首个 token 恰为 -s」时发生；序列号本体还要过 _SERIAL_RE 白名单，
        所以 "A shell rm -rf /x" 这类注入串既不会被拆成游离 argv，也不会带着畸形 -s 发出去
        —— 防护不因兼容而让步，且 getter→setter 往返幂等。

        两种「拿不到序列号」的情形必须分清（第 5 轮负责人裁决，也是过去风险的根因）：
            * 未设置（None / 空串 / 纯空白）：**合法**，返回空片段，命令不带 -s 正常发出，
              由 adb 走默认设备。
            * 非空但含可疑字符：**拒绝发出**（第三元素给出原因），因为那可能是被污染的
              配置值；若按「未设置」继续发，多设备环境会把破坏性操作打到非预期设备上。

        Args:
            device_id: 构造参数 adb_device_id 或 adbDeviceID 属性写入值。

        Returns:
            (片段, 序列号本体, 拒绝原因)。未设置时前两者为空串且原因为空串；被判定可疑
            时三者中只有原因非空。
        """
        if _is_blank(device_id):
            return "", "", ""
        text = str(device_id)
        try:
            tokens = shlex.split(text)
        except ValueError:
            # 调用方写入含未闭合引号的串：无法判断它是不是片段，整体当本体走白名单
            tokens = [text]
        if tokens[:1] == ["-s"]:
            text = " ".join(tokens[1:]) if len(tokens) > 1 else ""
        if _is_blank(text):
            # 只写了个 "-s" 而没有本体：等同于没有可用序列号，但那是「未设置」而非污染
            return "", "", ""
        if not _SERIAL_RE.fullmatch(text):
            # 这里只记录状态，不留痕：留痕要发生在「本该发出的那一次调用」上，
            # 这样 last_stderr / WARNING 与最近一次调用对齐（见 __device_argv）
            return "", "", "设备序列号含可疑字符（长度 %d）" % len(text)
        return "-s %s" % _quote_arg(text), text, ""

    def __set_device_id(self, device_id: object) -> None:
        """写入设备标识的唯一入口（构造与 adbDeviceID setter 共用，S1 的对称性所在）。"""
        fragment, serial, block = self.__normalize_device_id(device_id)
        self.__adb_deviceID, self.__serial, self.__device_block = fragment, serial, block

    def __reject(self, reason: str) -> None:
        """记录一次「未发出请求」的降级，并把原因写进 last_stderr（不落原文，S5）。

        Args:
            reason: 不含调用方数据的降级原因。
        """
        self.__last_returncode = None
        self.__last_stderr = "%s %s" % (_ABORTED, reason)
        logger.warning("%s（降级返回空串）", reason)

    @staticmethod
    def __default_encoding() -> str:
        """取当前区域的首选编码名，不可用时退回 utf-8。

        Returns:
            能被 codecs.lookup 接受的编码名。
        """
        preferred = locale.getpreferredencoding(False) or "utf-8"
        try:
            codecs.lookup(preferred)
        except LookupError:
            logger.warning("locale.getpreferredencoding() 给出非法编码名 %r，退回 utf-8", preferred)
            return "utf-8"
        return preferred

    @property
    def adbPath(self):
        """adbPath 属性 读"""
        return self.__adbPath

    @adbPath.setter
    def adbPath(self, adb_path):
        """adbPath 属性 写"""
        self.__adbPath = adb_path

    @property
    def adbDeviceID(self):
        """adbDeviceID 属性 读：规范化后的设备标识片段（"-s <序列号>"；无值时为空串）

        与 HEAD 的差异（有意变更，不是"保持原样"）：HEAD 的构造函数与 setter 语义互相矛盾
        （构造无条件加 "-s " 前缀、setter 原样存不转义），本轮把两条路径统一，代价是
        **setter 的读回值与 HEAD 不同**——实测：写 "emulator-5554" 读回 "-s emulator-5554"
        （HEAD 读回 "emulator-5554"）；写 None 读回 ""（HEAD 读回 None）；写 "   " 读回 ""
        （HEAD 读回 "   "）。构造函数传合法本体时读回值与 HEAD 完全相同。

        ⚠️ 本属性的返回值**无法区分**「未设置设备」与「序列号被判可疑而拒绝」——两种情况
        读回都是空串 ""。要分辨请读 device_blocked（未设置 → False；被拒 → True）：

            u = AdbUtils(adb_path="adb", adb_device_id=cfg.adb_serial)
            if u.device_blocked:
                # 配置里的序列号可疑：除 devices / kill-server 等主机级命令外一律不发
                logger.error("adb 序列号配置可疑，请检查配置来源")
            elif u.adbDeviceID == "":
                # 未设置设备：合法配置，命令不带 -s 发出，由 adb 使用默认设备
                pass
        """
        return self.__adb_deviceID

    @adbDeviceID.setter
    def adbDeviceID(self, device_id):
        """adbDeviceID 属性 写：序列号本体或已拼好的 "-s <serial>" 片段都接受

        与构造参数 adb_device_id 走完全相同的规范化路径（S1），getter→setter 往返幂等。
        两种取值的效果必须分清（第 5 批负责人裁决）：
            * None / 空串 / 纯空白 = **未设置设备**：合法，后续命令不带 -s 正常发出，
              由 adb 使用默认设备。
            * 非空但含可疑字符（空格、shell 元字符、以 - 开头、不在 _SERIAL_RE 白名单内）
              = **拒绝发出**：那可能是被污染的配置值，返回空串并在 last_stderr / WARNING
              留痕；绝不会降级成「不带 -s 照样发」而打到非预期设备。
        写入值本身不回显，读回的是规范化结果；被拒后读回 ""，与"未设置"同值，需用
        device_blocked 区分（见 getter docstring）。
        """
        self.__set_device_id(device_id)

    @property
    def timeout(self) -> float | None:
        """timeout 属性 读：调用方的超时覆盖值；None 表示使用各命令档位的默认值"""
        return self.__timeout

    @timeout.setter
    def timeout(self, seconds: float | None) -> None:
        """timeout 属性 写：非法取值一律拒绝生效（保留旧值）并留痕（S2）

        Args:
            seconds: 秒数。必须是正的有限数；``None`` 表示回落到各命令档位的默认值，
                **不是**无限等待——本属性无法表达「不设超时」，因为那正是 R-02 要消除的
                永久挂起风险。bool 被显式排除（True 会被当成 1 秒）。
        """
        if seconds is None:
            self.__timeout = None
            return
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            self.__reject(
                "timeout 必须是数字或 None，已忽略非法写入（类型 %s）" % type(seconds).__name__
            )
            return
        value = float(seconds)
        if not math.isfinite(value) or value <= 0.0:
            self.__reject("timeout 必须是正的有限秒数，已忽略非法写入（收到 %s）" % (value,))
            return
        self.__timeout = value

    @property
    def last_returncode(self) -> int | None:
        """last_returncode 属性 读：最近一次 adb 调用的退出码

        进程未能启动或超时（此时拿不到退出码）时为 None。只读，用于让原先被丢弃的
        失败信息可观测；它不参与任何方法的返回值计算。
        """
        return self.__last_returncode

    @property
    def last_stderr(self) -> str:
        """last_stderr 属性 读：最近一次 adb 调用的诊断文本

        只读。取值有三类，按前缀区分：
            * 无前缀 —— 子进程 stderr 原文（正常路径与失败退出码都是它）。
            * `<未发出请求>` —— 命令被闸门拒绝、超时或进程无法启动时的降级说明。
            * `<解析失败>` —— 命令发出了，但输出解析不出可信取值（AC-08，目前只有
              screenResolution 会写；此时 last_returncode 仍是命令真实的退出码）。

        注意：这里是被执行程序 stderr 的**原文**（含 adb 自己回显的设备序列号，例如
        "error: device <serial> not found"），刻意不做掩码——序列号本就是调用方自己
        配置的值，抹掉会让调用方失去诊断线索。日志路径（__brief）已单独掩码序列号，
        若你要把本属性写进日志，请自行处理。
        """
        return self.__last_stderr

    @property
    def device_blocked(self) -> bool:
        """device_blocked 属性 读：配置里的设备序列号是否被判定为可疑（只读）

        True 表示 adb_device_id / adbDeviceID 写入过非空但未通过 _SERIAL_RE 白名单的值
        （可能是被污染的配置），此时除 _HOST_ONLY_COMMANDS 里的主机级子命令外，所有 adb
        调用都被拒绝发出并返回空串。调用方可用它主动发现配置问题，而不必去读 last_stderr。

        注意：None / 空串 / 纯空白属于「未设置设备」，是合法配置，本属性为 False。
        """
        return bool(self.__device_block)

    def __findAll(self, line_txt, find_txt):
        line_txt = line_txt.split(self.__linechar)
        find_ok = []
        for i in line_txt:
            if i.find(find_txt) >= 0:
                find_ok.append(i)
        return find_ok

    def __parse_resolution(self, output: str) -> tuple[list[str], str, str]:
        """从 `dumpsys display` 输出里切出屏幕分辨率（AC-08 的新契约在这里落地）。

        统一判据：**切出来的宽与高必须都是非空 ASCII 纯数字串**，否则一律算解析失败。
        这一条判据同时兜住历史上所有「看起来像成功」的坏形态——大括号
        `Point{1080, 2340}`（宽带前缀、高带 `}`）、`)` 前带空格（高成空串）、非 ASCII
        脏字节替换符混进数字（`1080\ufffd`）、以及无匹配行与行内无逗号两处历史崩溃点。

        Args:
            output: `shell("dumpsys display")` 的返回文本；命令被拒时为空串。

        Returns:
            三元组 (结果, 原因, 诊断原文)。成功时为 ([宽, 高], "", "")；失败时为
            ([], 原因, 供 last_stderr 用的原文行)。原因里只有长度与类型，不含原文，
            因此可以安全写进日志（C-03）；原文只经 __brief 截断后进 last_stderr。
        """
        matched = self.__findAll(output, _RESOLUTION_MARKER)
        if not matched:
            # 历史崩溃点①（F-02）：a[0] 在空列表上取下标
            return (
                [],
                "未在 dumpsys display 输出中找到 %s 行（输出长度 %d）"
                % (_RESOLUTION_MARKER, len(output)),
                output,
            )
        line = matched[0]
        parts = line.split(",")
        if len(parts) < 2:
            # 历史崩溃点②（F-02）：size[1] 在只有一段时取下标
            return [], "命中的 %s 行不含逗号（行长 %d）" % (_RESOLUTION_MARKER, len(line)), line
        width = parts[0].split("(")[-1]
        height = parts[1].split(")")[0].split(" ")[-1]
        if not _is_pure_digits(width) or not _is_pure_digits(height):
            # 判据落地处：宁缺勿滥。返回 [] 而不是把前缀、} 或空串当分辨率交给调用方
            return (
                [],
                "分辨率切分结果不是非空纯数字（宽 <len=%d>、高 <len=%d>，行长 %d）"
                % (len(width), len(height), len(line)),
                line,
            )
        return [width, height], "", ""

    def __trace_parse_failure(self, reason: str, source: str) -> None:
        """解析失败留痕（AC-08）：last_stderr 写 `<解析失败>` + 有限原文；日志只报长度。

        与「命令被拒」的优先级（NEWP-11 的收口点）：序列号可疑时 `shell()` 返回空串，
        `last_stderr` 里已经是更具诊断价值的 `<未发出请求>` 痕迹。此时**保留原痕迹不覆盖**
        ——「命令根本没发出」比「输出解析不了」更接近根因；解析失败的原因仍然写日志，
        两条信息因此都能被看到。返回值在两种情况下都是空列表。

        Args:
            reason: 不含设备原文的失败原因（可直接入日志）。
            source: 命中的原始行（无命中时为整段输出），仅用于 last_stderr 的有限诊断。
        """
        if self.__last_stderr.startswith(_ABORTED):
            logger.warning("%s；已有 %s 痕迹，保留原痕迹不覆盖（返回空列表）", reason, _ABORTED)
            return
        self.__last_stderr = "%s %s；原文 <len=%d>=%s" % (
            _PARSE_FAILED,
            reason,
            len(source),
            self.__brief(source, _PARSE_TRACE_LIMIT),
        )
        logger.warning("%s（返回空列表）", reason)

    def __base_timeout(self) -> float:
        """普通 adb 调用的实际超时（S2）。

        Returns:
            调用方设定的覆盖值；未设定（None）时用 DEFAULT_TIMEOUT。任何情况下都不会
            返回 None，因此不存在「没有超时」这条路径。
        """
        return DEFAULT_TIMEOUT if self.__timeout is None else self.__timeout

    def __timeout_for(self, floor: float) -> float:
        """计算长耗时命令的实际超时。

        Args:
            floor: 该类命令的超时下限（MEDIUM_TIMEOUT / LONG_TIMEOUT）。

        Returns:
            未覆盖时取档位值；覆盖时取「档位与设定值」中的较大者——调用方上调 timeout
            会放宽全部命令（不会把大 APK 安装误杀），下调只影响默认档，不会把长任务
            压到必然超时的低值。
        """
        return floor if self.__timeout is None else max(floor, self.__timeout)

    def __device_argv(self) -> list[str] | None:
        """把 device 片段拆成独立 argv，形如 ["-s", serial]。

        Returns:
            * 未设置设备（None / 空串 / 纯空白）→ 空列表：调用方**照常发出**命令，
              不带 -s，由 adb 使用默认设备。这是合法配置。
            * 正常设置 → ["-s", <序列号本体>]。
            * 写入了可疑序列号 → None：调用方必须放弃本次请求（第 5 轮负责人裁决）。
              过去这种情形被当成「未设置」继续发不带 -s 的命令，实测
              clearAppData("com.example.app") 会真的打到非预期设备上执行 pm clear，
              因此现在整条拒绝；留痕（last_stderr / WARNING）也发生在这一刻，
              与「最近一次调用」的语义对齐。

        这里刻意不 try/except ValueError（M-B）：片段一律由 __normalize_device_id 产出，
        其本体既过了 _SERIAL_RE 白名单（不含空格与引号），又经 shlex.quote 包裹，
        shlex.split 对这种输入不可能失败——留着 except 分支只会假装「有防护」。
        该不变量由 test_serial_never_produces_extra_argv 穷举断言。
        """
        if self.__device_block:
            self.__reject("%s，拒绝发出请求" % self.__device_block)
            return None
        if not self.__adb_deviceID:
            return []
        return shlex.split(self.__adb_deviceID)

    def __host_argv(self, args: str) -> list[str] | None:
        """把本机侧 adb 参数串按 POSIX shell 词法拆成 argv。

        Args:
            args: 形如 "install '/data/my app.apk'" 的参数串。

        Returns:
            argv 片段，只拆词不执行，因此不存在任何本机 shell 注入面；含未闭合引号时
            返回 None 并放弃本次请求（S7）。
        """
        try:
            return shlex.split(args)
        except ValueError:
            self.__reject("本机侧参数串含未闭合引号，拒绝发出请求")
            return None

    def __host_args(self, args: object) -> str:
        """规范化公开入口 adbCmd / adb 收到的参数串，并对本机 shell 操作符留痕（S6）。

        Args:
            args: 调用方传入的参数串（保持历史行为：非 str 先 str()）。

        Returns:
            待拆词的参数串。
        """
        text = str(args)
        found = "".join(sorted(set(text) & set(_LOCAL_SHELL_OPERATORS)))
        if found:
            logger.warning(
                "入参含本机 shell 操作符 %r：当前实现 shell=False，这些字符不再具有语义，"
                "管道 / 重定向 / 通配符均不可用，只会作为普通字符传给 adb（入参长度 %d）",
                found,
                len(text),
            )
        return text

    def __arg(self, value: object, label: str, kind: str = "text") -> str | None:
        """按「值会被哪一层当选项解析」分档转义（§7.3 / FR-07，替代一刀切拒绝前导 -）。

        Args:
            value: 调用方传入的数据。
            label: 形参名，仅用于日志定位，不含取值本身。
            kind: "local_path"（本地文件读取，允许相对路径）/ "device_path"（设备写入目标，
                必须绝对路径并另过目录白名单）/ "package" / "component" / "host" 这几档由
                类型正则把形态钉死（从而不可能以 - 开头，installApp("-g") 这类被语义校验挡
                下）；"number" / "text" 走设备 sh 通路，已由 shlex.quote 封成单个 token，前导
                - 不会改变本机语义，按 HEAD 行为放行，只受长度 / NUL 上限与「命令形状不变」
                约束（sendText("-1")、touch(-1, 500) 因此恢复可用）。

        Returns:
            可安全拼进命令串的转义结果；被判定不合法时返回 None（调用方放弃发请求）。
        """
        try:
            text = str(value)
        except Exception as exc:
            # 极端情况：调用方对象的 __str__ 自己抛异常（FR-11），同样不外泄
            self.__reject("参数 %s 无法转成字符串（%s）" % (label, type(exc).__name__))
            return None
        if len(text) > self._MAX_ARG_LEN or "\x00" in text:
            self.__reject(
                "参数 %s 超过长度上限或含 NUL 字节，拒绝发出请求（长度 %d）" % (label, len(text))
            )
            return None
        pattern = self._KIND_PATTERN.get(kind)
        if pattern is not None and not pattern.fullmatch(text):
            self.__reject(
                "参数 %s 不符合 %s 形态，拒绝发出请求（长度 %d）" % (label, kind, len(text)),
            )
            return None
        return shlex.quote(text)

    def __screencap_path(self, value: object, label: str) -> str | None:
        """设备写入路径专用校验：绝对路径 + normpath 后落在白名单目录内（§4.3）。

        Args:
            value: 调用方给出的设备侧路径。
            label: 形参名，仅用于日志定位。

        Returns:
            转义后的路径；不在白名单内时返回 None。字符白名单挡不住 ``..``，
            必须先 posixpath.normpath 再判前缀，否则 /sdcard/../../etc/hosts 会放行。

        这一档刻意不跟随 local_path 放宽：screencap 的路径是**设备上的写入目标**，
        ../../etc/hosts、/data/misc/adb/adb_keys 这类穿越是真实的破坏面。
        """
        quoted = self.__arg(value, label, "device_path")
        if quoted is None:
            return None
        resolved = posixpath.normpath(str(value))
        allowed = False
        for folder in self._SCREENCAP_DIRS:
            if resolved == folder or resolved.startswith(folder + "/"):
                allowed = True
                break
        if not allowed:
            self.__reject(
                "参数 %s 解析后不在截屏目录白名单内，拒绝发出请求（白名单 %d 项）"
                % (label, len(self._SCREENCAP_DIRS)),
            )
            return None
        return quoted

    @staticmethod
    def __fmt(template: str, *parts: str | None) -> str | None:
        """按模板拼命令串：任一部分被防护判定为不安全（None）则整体放弃，返回 None。"""
        if any(part is None for part in parts):
            return None
        return template % parts

    @staticmethod
    def __redact(argv: Sequence[object]) -> str:
        """生成可安全写日志的 argv 摘要（S5 / FR-03：调用方数据一律不落原文）。

        保留：adb 可执行文件路径、``-s`` 这个开关本身，以及**出现在模板白名单里**的
        命令词。两个直通口（adbCmd / adb / shell）的第一个词完全由调用方控制，因此
        不能凭「它长得像标识符」就放行——必须查 _TEMPLATE_KEYWORDS，不在名单就只报长度。
        掩码：``-s`` 后面的设备序列号、``shell`` 之后的整条设备侧命令、以及本机通路上
        子命令之后的所有参数。

        形参刻意写成 Sequence[object] 而非 list[str]：argv 里确实可能出现非 str 元素
        （例如 adbPath 被写成数字），摘要函数必须比 subprocess 更早地 tolerate 它，
        否则脱敏本身就成了新的异常外泄点。

        Args:
            argv: 待执行的参数列表。

        Returns:
            可直接写进日志的字符串。
        """
        safe: list[str] = []
        index = 0
        if argv:
            first = argv[0]
            safe.append(first if isinstance(first, str) else _type_of(first))
            index = 1
        if index < len(argv) and argv[index] == "-s":
            serial = argv[index + 1] if len(argv) > index + 1 else ""
            safe += ["-s", _mask(serial)]
            index += 2
        if index < len(argv):
            keyword = argv[index]
            if keyword == "shell":
                tail = str(argv[index + 1]) if len(argv) > index + 1 else ""
                # 直通口 shell() 的 head 可能就是调用方原文：非白名单一律只显示长度
                head = tail.split(" ", 1)[0]
                head = head if head in AdbUtils._TEMPLATE_KEYWORDS else "?"
                safe += ["shell", "<cmd:%s len=%d>" % (head, len(tail))]
                return repr(safe)
            if isinstance(keyword, str) and keyword in AdbUtils._TEMPLATE_KEYWORDS:
                safe.append(keyword)
            elif isinstance(keyword, str):
                safe.append("<arg:len=%d>" % len(keyword))
            else:
                safe.append(_type_of(keyword))
            index += 1
        for rest in argv[index:]:
            safe.append(_type_of(rest) if not isinstance(rest, str) else "<arg:len=%d>" % len(rest))
        return repr(safe)

    def __brief(self, text: str, limit: int = 200) -> str:
        """截断设备侧 stderr，并把其中回显的设备序列号掩掉（FR-04）。

        Args:
            text: 被执行程序自己写到 stderr 的文本；adb 的报错常把序列号带出来。
            limit: 保留的最大字符数。

        Returns:
            可安全写日志的文本。
        """
        stripped = text.strip()
        if self.__serial:
            stripped = stripped.replace(self.__serial, _mask(self.__serial))
        if len(stripped) <= limit:
            return stripped
        return "%s…<截断 %d 字符>" % (stripped[:limit], len(stripped) - limit)

    def __decode(self, raw: bytes) -> str:
        """按实例编码解码子进程字节流（FR-02：解码本身也不得外泄异常）。

        Args:
            raw: 子进程输出的字节。

        Returns:
            解码文本；非法字节以 U+FFFD 替代；编码名万一不可用（例如私有属性被外部
            改写）则退回 utf-8，绝不把 LookupError 抛给调用方。
        """
        if not raw:
            return ""
        try:
            return str(raw, encoding=self.__encoding, errors="replace")
        except LookupError:
            logger.warning("实例编码名不可用，本次解码已退回 utf-8")
            return str(raw, encoding="utf-8", errors="replace")
        except TypeError:
            logger.warning("实例编码名不是字符串，本次解码已退回 utf-8")
            return str(raw, encoding="utf-8", errors="replace")

    def __run(self, argv: list[str], timeout: float) -> str:
        """唯一的子进程出口：shell=False + argv + 双流捕获 + 超时（R-01 / R-02）。

        Args:
            argv: 已组装好的参数列表，argv[0] 为 adb 可执行文件路径。
            timeout: 本次调用的超时秒数，恒为正有限数（见 __base_timeout）。

        Returns:
            子进程 stdout 的解码文本。超时、进程无法启动、参数非法（含 NUL 字节或非
            str 元素）时一律返回空串——这一点在**返回值层面**与原实现一致（实测 HEAD 在
            shell=True 下命令不存在时也是 stdout 空串、退出码被丢弃），但原因不同，且不
            涵盖其它行为差异（见类 docstring 的差异清单）。绝不把新异常抛给调用方（S3）。
        """
        # 日志只记脱敏摘要：设备序列号与设备侧命令原文（含口令、URL token）不落日志（S5）
        summary = self.__redact(argv)
        logger.debug("执行 adb 命令: %s (timeout=%s)", summary, timeout)
        try:
            completed = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            self.__last_returncode = None
            self.__last_stderr = "命令超时（%ss）: %s" % (timeout, summary)
            logger.error("%s", self.__last_stderr)
            return ""
        except OSError as exc:
            # adb_path 为空或指向不存在的程序：原实现由 sh 打印 "command not found" 后返回
            # 空串，这里保持返回空串的既有约定，仅把原因记录下来（R-06 可观测性）
            self.__last_returncode = None
            self.__last_stderr = str(exc)
            logger.error("无法启动 adb 进程: %s (%s)", summary, exc)
            return ""
        except (ValueError, TypeError) as exc:
            # argv 含 NUL 字节（ValueError: embedded null byte）或含非 str 元素（TypeError）：
            # 这两类原本会直接逃到调用方，违背「恒返回 str、不抛新异常」的对外约定（S3）
            self.__last_returncode = None
            self.__last_stderr = "%s: %s" % (type(exc).__name__, exc)
            logger.error("子进程参数非法，未发出请求: %s", type(exc).__name__)
            return ""

        self.__last_returncode = completed.returncode
        self.__last_stderr = self.__decode(completed.stderr)
        if completed.returncode != 0 and self.__last_stderr:
            logger.warning(
                "adb 命令退出码 %s: %s | stderr=%s",
                completed.returncode,
                summary,
                self.__brief(self.__last_stderr),
            )
        return self.__decode(completed.stdout)

    def __exec_adb(self, args: str | None, timeout: float, device: bool = False) -> str:
        """本机 adb 子命令通路：参数串拆成 argv，不需要设备上的 sh 参与。

        Args:
            args: adb 子命令及其参数串；None 表示入参已被防护拦截，不发请求（S4 / S7）。
            timeout: 超时秒数。
            device: 是否插入 ["-s", serial] 设备片段。

        Returns:
            stdout 解码文本；被防护拦下时为空串。

        序列号被判定可疑时，两条通路都拒绝发出：device 通路缺的就是这个 -s；非 device 通路
        （两个直通口）会退化成「不带 -s 打到默认设备」，危害与前者相同（§20① / §22.2④），
        因此只对 _HOST_ONLY_COMMANDS 里的主机级子命令放行。
        """
        if args is None:
            return ""
        host_argv = self.__host_argv(args)
        if host_argv is None:
            # 未闭合引号等畸形入参：先走既有拒绝路径，再谈白名单
            return ""
        argv = [self.__adbPath]
        if device:
            device_argv = self.__device_argv()
            if device_argv is None:
                return ""
            argv += device_argv
        elif not self.__host_command_allowed(host_argv):
            return ""
        argv += host_argv
        return self.__run(argv, timeout)

    def __host_command_allowed(self, host_argv: list[str]) -> bool:
        """序列号可疑时的主机级命令闸门：命令词与**参数形状**都要过白名单（fail-closed）。

        配置被污染后，任何指向设备的命令都不该在「设备未正确指定」的状态下发出；但
        devices / kill-server 这类不指向具体设备的命令必须仍可用，否则用户连「查看有哪些
        设备、把 server 重启一下再修」都做不到。

        只校验命令词是不够的：实测 adbCmd("devices -s OTHER shell x") 会带着 -s 与设备命令
        原样发出，直接违背「主机级命令不得带上可疑的 -s」这条本文件自己声明的不变量
        （F-08）。因此命令词命中后还要过 __argv_matches_shape 的形状校验。

        Args:
            host_argv: 已经 shlex.split 过的 adb 子命令 argv（不含可执行文件路径）。

        Returns:
            True 表示可以发出；False 表示已留痕拒绝，调用方必须返回空串。
        """
        if not self.__device_block:
            return True
        first = host_argv[0] if host_argv else ""
        shape = self._HOST_ARG_SHAPES.get(first)
        if shape is not None and self.__argv_matches_shape(host_argv[1:], shape):
            return True
        # 不落载荷原文：参数同样可能是调用方的敏感数据，只报数量与长度（S5 口径）
        self.__reject(
            "%s，该 adb 子命令需要指定设备或参数形态不在主机级白名单内，拒绝发出请求"
            "（首参数长度 %d，参数个数 %d）"
            % (self.__device_block, len(first), max(len(host_argv) - 1, 0)),
        )
        return False

    def __argv_matches_shape(self, rest: list[str], shape: str) -> bool:
        """按 _HOST_ARG_SHAPES 的形状描述校验主机级命令的参数序列。

        Args:
            rest: 命令词之后的参数（已拆词）。
            shape: "none" / "arg:<kind>" / "optional:<kind>" / "flag:<旗标>"。

        Returns:
            形状是否完全匹配；未登记的形状一律 False（fail-closed）。
        """
        head, _, detail = shape.partition(":")
        if head == "none":
            return not rest
        if head == "flag":
            return all(token == detail for token in rest)
        if head in ("arg", "optional"):
            # arg 恰好 1 个；optional 至多 1 个（可为 0）
            if len(rest) > 1 or (head == "arg" and len(rest) != 1):
                return False
            return all(self.__token_matches_kind(token, detail) for token in rest)
        return False

    @classmethod
    def __token_matches_kind(cls, token: str, kind: str) -> bool:
        """单个参数是否匹配 _KIND_PATTERN 里登记的形态（且不以 - 开头）。"""
        pattern = cls._KIND_PATTERN.get(kind)
        if pattern is None or token.startswith("-"):
            return False
        return bool(pattern.fullmatch(token))

    def __exec_shell(self, command: str | None, timeout: float) -> str:
        """设备 shell 通路：命令串整体作为「单个」argv 交给 adb。

        本方法刻意不做 shlex.split——这是本模块安全设计的命门：数据层的 shlex.quote
        只有在「不被中途 split」的前提下才有效。若在此拆词，形如 input text 'a; b' 的
        串会被剥掉引号变成 ['input', 'text', 'a; b']，adb 重新连接后设备上的 sh
        照样会执行 b，注入复活（对应 R-01 的二层转义问题）。

        Args:
            command: 已对数据逐项转义的设备侧命令串；None 表示入参被防护拦下（S4 / S7）。
            timeout: 超时秒数。

        Returns:
            stdout 解码文本；被防护拦下时为空串。
        """
        if command is None:
            return ""
        device_argv = self.__device_argv()
        if device_argv is None:
            return ""
        argv = [self.__adbPath] + device_argv + ["shell", command]
        return self.__run(argv, timeout)

    def adbCmd(self, args):
        """adb 命令（本机侧子命令通路）

        自安全重构起，args 不再交给本机 shell：``|`` ``;`` ``&&`` ``>`` 通配符 反引号
        ``$( )`` 等本机 shell 操作符**不再可用**，它们只会被拆成普通字符传给 adb 并由
        adb 报错（原本由本机 shell 实现的管道/重定向能力，正是本次要消除的注入面）。
        检测到这类字符会留一条 warning 痕迹（不落原文），返回值仍按既有约定是文本。

        若配置里的设备序列号被判定为可疑（见 device_blocked），本入口只放行不指向具体
        设备的主机级子命令（devices / connect / disconnect / help / version / keygen /
        start-server / kill-server）；其余一律拒绝发出——否则它会退化成「不带 -s 打到
        默认设备」，与设备通路被拒的危害相同。
        """
        return self.__exec_adb(self.__host_args(args), self.__base_timeout())

    def adb(self, args):
        """adb 带 deviceID 命令（本机侧子命令通路）

        与 adbCmd 一样不再经过本机 shell，管道 / 重定向 / 通配符均不可用（见 adbCmd
        的说明）。设备号以 ["-s", serial] 两个独立 argv 传入，不参与字符串拼接。
        """
        return self.__exec_adb(self.__host_args(args), self.__base_timeout(), device=True)

    def shell(self, args):
        """adb shell 带 deviceID 命令

        args 作为**单个** argv 交给 adb，由设备上的 sh 解释，因此其中的重定向与管道都是
        **设备侧**语义。这一点与重构前**不同**（有意修复）：实测 HEAD 把整串交给本机 sh，
        shell("ls > /tmp/x") 的 > 由**本机** sh 执行（在本机创建 /tmp/x，adb 收不到 >）；
        现在 > 原样抵达设备，由设备上的 sh 执行。
        """
        return self.__exec_shell(str(args), self.__base_timeout())

    def startServer(self):
        """启动 adb 服务"""
        return self.adbCmd("start-server")

    def killServer(self):
        """停止 adb 服务"""
        return self.adbCmd("kill-server")

    def deviceState(self):
        """获取设备状态： offline | bootloader | device"""
        return self.adb("get-state")

    def deviceID(self):
        """获取设备id号，return serialNo"""
        return self.adb("get-serialno")

    def deviceList(self):
        """获取设备列表"""
        devs = self.__findAll(self.adbCmd("devices"), "\t")
        result = []
        for i in devs:
            dev = []
            a = i.split("\t")
            dev.append(a[0])
            dev.append(a[1])
            result.append(dev)
        return result

    def setListenPort(self, port):
        """设置设备中的监听端口 ，通过无线连接调试模式设置为 5555"""
        return self.__exec_shell(
            self.__fmt("tcpip %s", self.__arg(port, "port", "number")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )

    def connectDevice(self, ip):
        """
        通过 IP 地址连接设备
        设备的 IP 地址，一般能在[设置]-[关于手机]-[状态信息]-[IP地址]找到
        """
        return self.__exec_adb(
            self.__fmt("connect %s", self.__arg(ip, "ip", "host")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )

    def disconnectDevice(self, ip):
        """断开无线连接的设备"""
        return self.__exec_adb(
            self.__fmt("disconnect %s", self.__arg(ip, "ip", "host")),
            self.__base_timeout(),
        )

    def androidVersion(self):
        """获取设备中的Android版本号，如4.2.2"""
        return self.shell("getprop ro.build.version.release")

    def sdkVersion(self):
        """获取设备SDK版本号"""
        return self.shell("getprop ro.build.version.sdk")

    def deviceModel(self):
        """获取设备型号"""
        return self.shell("getprop ro.product.model")

    def reboot(self):
        """重启设备"""
        self.__exec_adb("reboot", self.__timeout_for(MEDIUM_TIMEOUT), device=True)

    def fastboot(self):
        """进入fastboot模式"""
        self.__exec_adb("reboot bootloader", self.__timeout_for(MEDIUM_TIMEOUT), device=True)

    def __packageList(self, args):
        if args is None:
            # 上游 __arg 已拦下并留痕，这里只需返回「查无结果」
            return []
        packages = self.__findAll(self.shell(args), "package")
        apps = []
        for i in packages:
            s = i.split(":")
            apps.append(s[1])
        return apps

    def systemAppList(self):
        """获取设备中安装的系统应用包名列表"""
        return self.__packageList("pm list packages -s")

    def thirdAppList(self):
        """获取设备中安装的第三方应用包名列表"""
        return self.__packageList("pm list packages -3")

    def matchAppList(self, keyword):
        """
        模糊查询与 keyword 匹配的应用包名列表
        例子: matchAppList("qq")
        """
        return self.__packageList(
            self.__fmt("pm list packages %s", self.__arg(keyword, "keyword")),
        )

    def appStartTotalTime(self, component):
        """
        获取启动应用所花时间
        例子: appStartTotalTime("com.android.settings/.Settings")
        """
        time = self.__exec_shell(
            self.__fmt("am start -W %s", self.__arg(component, "component", "component")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )
        return time

    def installApp(self, appFile):
        """
        安装app，app名字不能含中文字符
        例子: installApp("build/app.apk")；installApp("d:\\qq.apk")

        appFile 走 local_path 档：这是**本地文件读取**，相对路径是主用法（在项目根目录
        装自己构建的 APK），因此不要求绝对路径；只要求「非空 / 非纯空白」且「不以 - 开头」
        —— "-g" 会被 adb 当选项（静默展开成 adb install -g，等于授予全部运行时权限），
        "-r /x.apk" 同理被拒，需要传 install 选项请改用 adbCmd("install -r /x.apk")。
        本方法**不做**目录穿越校验：读哪个文件由调用方决定，不构成机密边界（同一进程里
        调用方本来就能 open() 任意文件，也能直接用 adbCmd 发任意 adb 命令）。若你的场景
        需要限制可安装目录，请在调用方自行校验，或给本库加显式配置项。
        """
        return self.__exec_adb(
            self.__fmt("install %s", self.__arg(appFile, "appFile", "local_path")),
            self.__timeout_for(LONG_TIMEOUT),
            device=True,
        )

    def isInstall(self, packageName):
        """
        判断应用是否安装，已安装返回True，否则返回False
        例子: isInstall("com.android.settings")
        """
        return len(self.matchAppList(packageName)) != 0

    def removeApp(self, packageName):
        """
        卸载应用
        packageName: 应用包名，非apk名
        """
        return self.__exec_adb(
            self.__fmt("uninstall %s", self.__arg(packageName, "packageName", "package")),
            self.__base_timeout(),
            device=True,
        )

    def clearAppData(self, packageName):
        """
        清除应用用户数据
        packageName: 应用包名，非apk名
        """
        return self.__exec_shell(
            self.__fmt("pm clear %s", self.__arg(packageName, "packageName", "package")),
            self.__base_timeout(),
        )

    def startActivity(self, component):
        """
        启动一个Activity
        例子: startActivity("com.tencent.mm/.ui.LauncherUI")，表示调起微信主界面
        """
        return self.__exec_shell(
            self.__fmt("am start -n %s", self.__arg(component, "component", "component")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )

    def __currentPackageAndActivity(self, pack_tcti):
        """解析当前前台应用的 package / activity

        Args:
            pack_tcti: 取值下标，0 为 package，1 为 activity。

        Returns:
            解析出的字符串；设备无输出、无匹配行或字段不足 5 列时返回空字符串。
        """
        dump = self.shell("dumpsys window w")
        str_line = dump.split(self.__linechar)
        pa: list[str] = []
        for i in str_line:
            if i.find("mCurrentFocus=Window") >= 0:
                pa = i.split(" ")
        # 原实现在这里把 pa 重新赋值成 str，条件不成立时 pa 仍是 list，
        # 下面对 list 调 .split("/") 必抛 AttributeError；改为独立持有组件名的 str 变量
        component = ""
        if len(pa) > 4:
            component = pa[4].split("}")[0]
        result_list = component.split("/")
        result = ""
        if len(result_list) > pack_tcti:
            result = result_list[pack_tcti]
        return result

    def currentPackage(self):
        """获取当前运行应用的 package"""
        return self.__currentPackageAndActivity(0)

    def currentActivity(self):
        """获取当前运行应用的 activity"""
        return self.__currentPackageAndActivity(1)

    def startWebpage(self, url):
        """
        例子系统默认浏览器打开一个网页
        例子: startWebpage("http://www.baidu.com")
        """
        # url 常含 ? & = 等字符：原实现经本机 shell 拼接时 & 会把命令截断（同时也是注入面），
        # 转义后 & 位于单引号内，adb 与设备 sh 各解一次，功能恢复正常
        return self.__exec_shell(
            self.__fmt("am start -a android.intent.action.VIEW -d %s", self.__arg(url, "url")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )

    def callPhone(self, number):
        """
        启动拨号器拨打电话
        例子: callPhone(10010)
        """
        # 数据与字面量 tel: 粘连成一个 token（如 tel:-1），前导 - 不可能被当成选项，
        # 因此这里不需要 __arg 的 - 号防护，只要转义即可（否则反而误杀负数等取值）
        self.__exec_shell(
            self.__fmt("am start -a android.intent.action.CALL -d tel:%s", _quote_arg(number)),
            self.__base_timeout(),
        )

    def screenResolution(self):
        """
        获取设备屏幕分辨率，返回：width, high

        成功时返回 **[宽, 高]** 两个非空 ASCII 纯数字字符串（如 `["1080", "2340"]`）；
        **任何解析失败都返回空列表 `[]`** —— 不抛异常、不返回垃圾值（AC-08，关闭 `F-02`
        与 `NEWP-09`／`NEWP-10`）。

        新契约的判定口径（就是这条，实现在 __parse_resolution）：从含 `mStableDisplaySize`
        的行里切出的宽与高，**必须都是非空纯数字串**，否则视为解析失败。因此下列形态一律
        返回 `[]`：① 无匹配行（含命令被拒导致的空输出）；② 命中行内无逗号；③ 大括号
        `Point{1080, 2340}` 这类切不干净的形态；④ `)` 前带空格使高度成空串；⑤ 任何让
        切分结果混入非数字字符的形态（含设备输出的非 UTF-8 脏字节替换符）。

        可观测出口（C-01）：失败原因写进 `last_stderr`，前缀 `<解析失败>`，附有限长度原文；
        同时写 WARNING 日志（按 C-03 只报长度，不落设备原文）。若本次命令压根没发出
        （序列号被判可疑），`last_stderr` 保留优先级更高的 `<未发出请求>` 痕迹不被覆盖，
        解析失败的原因仍进日志（NEWP-11）。

        调用方自查：原先靠「解析失败抛 IndexError」发现问题的代码，现在必须改成判空——
            res = u.screenResolution()
            if not res:
                logger.error("分辨率解析失败：%s", u.last_stderr)
        """
        result, reason, source = self.__parse_resolution(self.shell("dumpsys display"))
        if reason:
            self.__trace_parse_failure(reason, source)
        return result

    def batteryInfo(self, args):
        """
        Args args（字符串）：
        status：获取电池充电状态
        health：健康状态
        level：电池电量百分比
        temperature：温度

        获取电池充电状态
        1：未知状态
        2：充电状态
        3：放电状态
        4：未充电
        5：充电已满

        例子: batteryInfo("level")
        """
        a = self.__findAll(self.shell("dumpsys battery"), args)
        val = 0
        if len(a) > 0:
            val = a[0].split(": ")[-1]
        return val

    def pressKey(self, keycode):
        """
        发送一个按键事件
        keycode: http://developer.android.com/reference/android/view/KeyEvent.html
        例子: pressKey(keycode.HOME)
        """
        self.__exec_shell(
            self.__fmt("input keyevent %s", self.__arg(keycode, "keycode", "number")),
            self.__base_timeout(),
        )
        time.sleep(0.5)

    def longPressKey(self, keycode):
        """
        发送一个按键长按事件，Android 4.4以上
        keycode: http://developer.android.com/reference/android/view/KeyEvent.html
        例子: longPressKey(keycode.HOME)
        """
        self.__exec_shell(
            self.__fmt("input keyevent --longpress %s", self.__arg(keycode, "keycode", "number")),
            self.__base_timeout(),
        )
        time.sleep(0.5)

    def touch(self, x, y):
        """
        点击屏幕的某个坐标位置
        """
        self.__exec_shell(
            self.__fmt(
                "input tap %s %s", self.__arg(x, "x", "number"), self.__arg(y, "y", "number")
            ),
            self.__base_timeout(),
        )
        time.sleep(0.5)

    def swipe(self, start_x, start_y, end_x, end_y, duration=""):
        """
        滑动事件，Android 4.4以上可选 duration(ms)(持续时间)
        例子:  swipe(800, 500, 200, 500)
        """
        command = self.__fmt(
            "input swipe %s %s %s %s",
            self.__arg(start_x, "start_x", "number"),
            self.__arg(start_y, "start_y", "number"),
            self.__arg(end_x, "end_x", "number"),
            self.__arg(end_y, "end_y", "number"),
        )
        # duration 的默认值是空串：原实现把它拼在末尾，经 sh 词法后等于不存在。
        # 这里保持「为空就不传该参数」——若照其余点一样转义，会产生 input swipe a b c d ''
        # 这一多余空参数，反而改变 swipe 的既有行为（input 会因参数个数不符而报错）。
        if command is not None and not _is_blank(duration):
            command = self.__fmt("%s %s", command, self.__arg(duration, "duration", "number"))
        self.__exec_shell(command, self.__base_timeout())
        time.sleep(0.5)

    def longTouch(self, x, y, duration=1000):
        """
        长按屏幕的某个坐标位置，duration(ms)(持续时间)
        """
        self.swipe(x, y, x, y, duration)

    def sendText(self, txt):
        """
        发送一段文本
        例子: sendText("i am unique")
        """
        # 注意语义变化：原实现把 txt 裸拼进命令串，含空格的文本会被 sh 拆成多个参数
        # （input text 只接受一个参数，即原来的 sendText("i am unique") 本就是坏的）。
        # 转义后整段文本作为单个参数送达 input，带空格文本由「不可用」变为「可用」。
        self.__exec_shell(
            self.__fmt("input text %s", self.__arg(txt, "txt")),
            self.__base_timeout(),
        )
        time.sleep(0.5)

    def screencapToPhone(self, file_name):
        """截屏到手机"""
        self.__exec_shell(
            self.__fmt("screencap -p %s", self.__screencap_path(file_name, "file_name")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )

    def screencapToPc(self, file_name):
        """截屏到电脑"""
        # 此处 > 是必须保留的设备侧结构性重定向，故只转义 file_name，> 保持字面量；
        # 命令串整体作为单个 argv 交给 adb，不经本机 shell，也绝不在本机拆词
        self.__exec_shell(
            self.__fmt("screencap -p > %s", self.__screencap_path(file_name, "file_name")),
            self.__timeout_for(MEDIUM_TIMEOUT),
        )
