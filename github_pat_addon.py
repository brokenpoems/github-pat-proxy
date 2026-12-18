"""
mitmproxy 插件：为 api.github.com 的匿名请求自动注入 GitHub PAT。

行为约定：
1. 仅处理 config.yaml 中 target_hosts 列出的域名（默认 api.github.com）；
2. 请求已携带有效 Authorization（非空、非占位符）时原样放行，不覆盖；
3. 请求为匿名（无 Authorization / 空值 / 占位符）时写入 Authorization 头；
4. 未配置 PAT 或 PAT 格式可疑时只告警，不改写请求，保证业务链路不受影响。

用法：
    mitmdump -s github_pat_addon.py --listen-host 127.0.0.1 --listen-port 8080
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from mitmproxy import ctx, http
from ruamel.yaml import YAML

# ---------------------------------------------------------------- 常量与默认配置

CONFIG_PATH = Path(__file__).with_name("config.yaml")
ENV_PATH = Path(__file__).with_name(".env")

DEFAULT_CONFIG: dict[str, Any] = {
    "pat": "",
    "auth_scheme": "Bearer",
    "target_hosts": ["api.github.com"],
    "inject_on_options": False,
    "ensure_user_agent": True,
    "user_agent": "github-pat-proxy/1.0",
    "log_file": "proxy.log",
    "console_log": True,
    "debug": False,
    "debug_body_limit": 2048,
}

# 调试模式下需要打码的敏感请求/响应头
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}

# 调试输出中需要打码的 GitHub Token 形态
TOKEN_PATTERN = re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})")

# 视为「无效认证」的占位值（小写比较），用于识别伪匿名请求
PLACEHOLDER_CREDENTIALS = {
    "",
    "token",
    "bearer",
    "basic",
    "none",
    "null",
    "xxx",
    "changeme",
    "your_token",
    "your-token",
    "your_github_token",
    "your_github_pat",
    "<token>",
    "<your-token>",
    "<your_token>",
    "ghp_xxx",
    "github_pat_xxx",
}


# ---------------------------------------------------------------- 工具函数

def load_config(path: Path) -> dict[str, Any]:
    """读取 YAML 配置，缺失项回落到默认值。"""
    config = dict(DEFAULT_CONFIG)
    if not path.exists():
        ctx.log.warn(f"配置文件不存在，使用默认配置：{path}")
        return config

    try:
        data = YAML(typ="safe").load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001 - 配置错误不应让代理崩溃
        ctx.log.error(f"配置文件解析失败（{path}）：{exc}，使用默认配置")
        return config

    if not isinstance(data, dict):
        ctx.log.error(f"配置文件格式应为键值对（{path}），使用默认配置")
        return config

    config.update({k: v for k, v in data.items() if v is not None})
    return config


def load_env_file(path: Path) -> None:
    """把 .env 中的 KEY=VALUE 读入环境变量；已存在的环境变量优先，不覆盖。"""
    if not path.exists():
        return
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def split_authorization(raw: str) -> tuple[str, str]:
    """拆解 Authorization 头，返回 (scheme, credential)。"""
    value = (raw or "").strip().strip('"').strip("'")
    if not value:
        return "", ""
    parts = value.split(None, 1)
    if len(parts) == 1:
        # GitHub 允许裸 token，无 scheme
        return "", parts[0].strip()
    return parts[0], parts[1].strip()


def has_valid_auth(request: http.Request) -> bool:
    """判断请求是否已携带有效的 Authorization 认证信息。"""
    raw = request.headers.get("Authorization")
    if raw is None:
        return False
    _scheme, credential = split_authorization(raw)
    if not credential:
        return False
    return credential.lower() not in PLACEHOLDER_CREDENTIALS


def mask_token(token: str) -> str:
    """日志脱敏：仅保留前缀与后 4 位。"""
    if not token:
        return "<empty>"
    if len(token) <= 8:
        return "***"
    prefix = token.split("_", 1)[0] + "_" if "_" in token[:12] else ""
    return f"{prefix}***{token[-4:]}"


def mask_header_value(name: str, value: str) -> str:
    """调试输出时对敏感头打码，非敏感头原样返回。"""
    if name.lower() not in SENSITIVE_HEADERS or not value:
        return value
    scheme, credential = split_authorization(value)
    if scheme and credential:
        return f"{scheme} {mask_token(credential)}"
    return mask_token(value)


def looks_binary(head: bytes) -> bool:
    """粗略判断前若干字节是否为二进制内容（gzip/protobuf/图片等）。"""
    if not head:
        return False
    suspicious = sum(1 for byte in head if byte < 9 or 13 < byte < 32 or byte > 126)
    return suspicious / len(head) > 0.3


def preview_body(content: bytes | None, limit: int) -> str:
    """把请求/响应体压缩成单行摘要，超长截断；二进制内容只显示大小。"""
    if not content:
        return "<空>"
    if looks_binary(content[:512]):
        hex_head = content[:32].hex(" ", 1)
        return f"<二进制 {len(content)} 字节 | 前 32 字节: {hex_head}>"
    chunk = content[:limit]
    text = chunk.decode("utf-8", errors="replace")
    text = TOKEN_PATTERN.sub(lambda m: mask_token(m.group(0)), text)
    text = text.replace("\r\n", "\n").replace("\n", " ⏎ ")
    if len(content) > limit:
        text += f" …(共 {len(content)} 字节，已截断)"
    return text


def describe_client(flow: http.HTTPFlow) -> str:
    """按客户端源端口反查发起连接的进程名（需要 psutil）。"""
    peer = flow.client_conn.peername
    if not peer:
        return "未知"
    port = peer[1]
    try:
        import psutil
    except ImportError:
        return "未知（未安装 psutil）"
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if not conn.laddr or conn.laddr.port != port:
                continue
            if conn.pid:
                try:
                    return f"{psutil.Process(conn.pid).name()} (PID {conn.pid})"
                except psutil.Error:
                    return f"PID {conn.pid}"
    except psutil.Error:
        return "未知"
    return "未知"


def format_headers(headers: Any) -> str:
    """逐行格式化头信息（敏感头打码）。"""
    lines = [
        f"            {name}: {mask_header_value(name, value)}"
        for name, value in headers.items()
    ]
    return "\n".join(lines) if lines else "            <无>"


# ---------------------------------------------------------------- 插件主体

class GitHubPatAddon:
    def __init__(self) -> None:
        self.config: dict[str, Any] = dict(DEFAULT_CONFIG)
        self.pat = ""
        self.scheme = "Bearer"
        self.hosts: set[str] = set()
        self.upstream = ""
        self.debug = False
        self.log_path: Path | None = None
        self.stats = {"injected": 0, "kept": 0, "skipped": 0, "warned": 0}
        self._pat_warned = False

    # ------------------------------------------------------------ 生命周期

    def load(self, loader) -> None:  # noqa: ANN001 - mitmproxy 回调签名
        load_env_file(ENV_PATH)
        self.config = load_config(CONFIG_PATH)

        env_pat = (os.environ.get("GITHUB_PAT") or "").strip()
        self.pat = env_pat or str(self.config.get("pat") or "").strip()
        self.scheme = str(self.config.get("auth_scheme") or "Bearer").strip() or "Bearer"
        self.hosts = {
            str(host).strip().lower()
            for host in (self.config.get("target_hosts") or [])
            if str(host).strip()
        }
        self.upstream = (os.environ.get("GITHUB_UPSTREAM_PROXY") or "").strip() or str(
            self.config.get("upstream_proxy") or ""
        ).strip()

        env_debug = (os.environ.get("GITHUB_PROXY_DEBUG") or "").strip().lower()
        if env_debug:
            self.debug = env_debug in ("1", "true", "yes", "on")
        else:
            self.debug = bool(self.config.get("debug", False))

        log_name = (os.environ.get("GITHUB_PROXY_LOG_FILE") or "").strip() or str(
            self.config.get("log_file") or ""
        ).strip()
        self.log_path = None
        if log_name:
            path = Path(log_name)
            self.log_path = path if path.is_absolute() else CONFIG_PATH.parent / path
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                self.log_path = None
        if self.log_path is not None and not self.log_path.exists():
            # 预置 BOM，便于 Windows 记事本 / PowerShell 5.1 正确识别 UTF-8 中文日志
            try:
                self.log_path.write_text("\ufeff", encoding="utf-8")
            except OSError:
                pass

        if not self.pat:
            self._pat_warned = True

    def running(self) -> None:
        target = ", ".join(sorted(self.hosts)) or "<未配置>"
        self._log(
            "INFO",
            f"GitHub PAT 注入代理已启动 | 目标域名：{target} | "
            f"认证方式：{self.scheme} | "
            f"PAT：{mask_token(self.pat) if self.pat else '未配置'} | "
            f"上游代理：{self._upstream_status()} | "
            f"调试模式：{'开（打印全部流量）' if self.debug else '关'}",
        )
        if not self.pat:
            self._log(
                "WARN",
                "尚未配置 PAT（环境变量 GITHUB_PAT 或 config.yaml 的 pat 字段），"
                "匿名请求将原样放行、不会被注入。",
            )
        if self.pat and not self._looks_like_pat(self.pat):
            self._log(
                "WARN",
                f"PAT 前缀不像常见 GitHub Token（ghp_/github_pat_ 等）：{mask_token(self.pat)}，"
                "若为细粒度或企业 Token 可忽略此提示。",
            )

    def done(self) -> None:
        self._log(
            "INFO",
            f"代理退出 | 注入 {self.stats['injected']} 次、"
            f"保留原有认证 {self.stats['kept']} 次、"
            f"跳过 {self.stats['skipped']} 次、告警 {self.stats['warned']} 次",
        )

    # ------------------------------------------------------------ 请求处理

    def request(self, flow: http.HTTPFlow) -> None:
        host = (flow.request.pretty_host or "").lower()
        matched = host in self.hosts
        action = self._handle_target(flow, host) if matched else "未命中目标域名（仅观察，不改写）"

        # 放在处理之后输出，保证 debug 里看到的是最终发出的请求头
        if self.debug:
            self._log_debug_request(flow, matched, action)

    def _handle_target(self, flow: http.HTTPFlow, host: str) -> str:
        """对命中目标的请求执行注入决策，返回动作描述。"""
        method = flow.request.method.upper()
        path = f"{method} {host}{flow.request.path}"

        # CORS 预检请求不应携带认证信息，否则会破坏浏览器侧的正常流程
        if method == "OPTIONS" and not self.config.get("inject_on_options", False):
            self.stats["skipped"] += 1
            self._log("SKIP", f"{path} 预检请求不注入")
            return "CORS 预检请求，不注入"

        if has_valid_auth(flow.request):
            self.stats["kept"] += 1
            self._log("KEEP", f"{path} 已携带合法认证，保持原样")
            return "已携带合法认证，保持原样（未覆盖）"

        if not self.pat:
            self.stats["warned"] += 1
            self._log("WARN", f"{path} 为匿名请求，但未配置 PAT，未注入")
            return "匿名请求，但未配置 PAT，未注入"

        flow.request.headers["Authorization"] = f"{self.scheme} {self.pat}"
        flow.metadata["gh_pat_injected"] = True

        if self.config.get("ensure_user_agent", True) and not flow.request.headers.get("User-Agent"):
            flow.request.headers["User-Agent"] = str(
                self.config.get("user_agent") or "github-pat-proxy/1.0"
            )

        self.stats["injected"] += 1
        self._log("INJECT", f"{path} 匿名请求，已注入 PAT（{mask_token(self.pat)}）")
        return f"匿名请求，已注入 PAT（{mask_token(self.pat)}）"

    def response(self, flow: http.HTTPFlow) -> None:
        if self.debug:
            self._log_debug_response(flow)

        if not flow.metadata.get("gh_pat_injected") or flow.response is None:
            return

        status = flow.response.status_code
        if status in (401, 403):
            self.stats["warned"] += 1
            self._log(
                "WARN",
                f"{flow.request.method} {flow.request.pretty_host}{flow.request.path} "
                f"返回 {status}，请确认 PAT 是否有效、是否过期或权限不足",
            )
        else:
            self._log(
                "OK",
                f"{flow.request.method} {flow.request.pretty_host}{flow.request.path} -> {status}",
            )

    def error(self, flow: http.HTTPFlow) -> None:
        # 上游连接失败等情况只记录，不影响代理继续运行
        self._log(
            "ERROR",
            f"{flow.request.method} {flow.request.pretty_host}{flow.request.path} "
            f"连接异常：{flow.error}",
        )

    def tcp_start(self, flow) -> None:  # noqa: ANN001 - mitmproxy TCPFlow
        """未解密的隧道流量（如被 ignore_hosts 放行的域名）也纳入 debug 输出。"""
        if not self.debug:
            return
        peer = flow.client_conn.peername
        client = f"{peer[0]}:{peer[1]}" if peer else "?"
        self._log(
            "DEBUG",
            f">>> [TCP 隧道] {client} -> {flow.server_conn.address}（未解密，不参与注入）",
        )

    # ------------------------------------------------------------ 内部方法

    def _debug_body_limit(self) -> int:
        try:
            return int(self.config.get("debug_body_limit", 2048))
        except (TypeError, ValueError):
            return 2048

    def _log_debug_request(self, flow: http.HTTPFlow, matched: bool, action: str) -> None:
        req = flow.request
        peer = flow.client_conn.peername
        client = f"{peer[0]}:{peer[1]}" if peer else "?"
        sni = getattr(flow.client_conn, "sni", None) or "-"
        lines = [
            f">>> {req.method} {req.scheme}://{req.pretty_host}{req.path}",
            f"          客户端：{client} | 进程：{describe_client(flow)}",
            f"          SNI：{sni} | 命中目标域名：{'是' if matched else '否'}",
            f"          处理动作：{action}",
            "          最终请求头：",
            format_headers(req.headers),
            f"          请求体：{preview_body(req.raw_content, self._debug_body_limit())}",
        ]
        self._log("DEBUG", "\n".join(lines))

    def _log_debug_response(self, flow: http.HTTPFlow) -> None:
        resp = flow.response
        if resp is None:
            self._log(
                "DEBUG",
                f"<<< <无响应> | {flow.request.method} "
                f"{flow.request.pretty_host}{flow.request.path}",
            )
            return
        try:
            # .content 会自动按 Content-Encoding 解压，便于阅读 gzip 的 JSON
            body = resp.content
        except Exception:  # noqa: BLE001 - 解压失败时回退到原始字节
            body = resp.raw_content
        lines = [
            f"<<< {resp.status_code} {resp.reason} | {flow.request.method} "
            f"{flow.request.pretty_host}{flow.request.path}",
            "          响应头：",
            format_headers(resp.headers),
            f"          响应体：{preview_body(body, self._debug_body_limit())}",
        ]
        self._log("DEBUG", "\n".join(lines))

    @staticmethod
    def _active_upstream() -> str:
        """读取 mitmproxy 实际生效的上游代理（来自 --mode upstream:...）。"""
        try:
            modes = ctx.options.mode or []
        except Exception:  # noqa: BLE001 - 选项不可用时不影响主流程
            return ""
        for item in modes:
            text = str(item)
            if text.startswith("upstream:"):
                return text.split(":", 1)[1].strip()
        return ""

    def _upstream_status(self) -> str:
        active = self._active_upstream()
        if active:
            return active
        if self.upstream:
            return "未生效（启动参数缺少 --mode upstream，请用 start.ps1 启动）"
        return "直连"

    @staticmethod
    def _looks_like_pat(token: str) -> bool:
        prefixes = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")
        return token.startswith(prefixes)

    def _log(self, level: str, message: str) -> None:
        """同时输出到控制台与日志文件。"""
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{level:<6}] {message}"

        if self.config.get("console_log", True):
            if level in ("WARN", "ERROR"):
                ctx.log.warn(message)
            else:
                ctx.log.info(message)

        if self.log_path is None:
            return
        try:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            # 日志写失败不能影响代理主流程
            ctx.log.warn(f"写入日志文件失败：{exc}")


addons = [GitHubPatAddon()]
