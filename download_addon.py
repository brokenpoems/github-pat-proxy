"""
mitmproxy 插件：GitHub Release 附件下载劫持（代理端 aria2 下载 + 本地流式回传）。

架构：
    MaaEnd ──► mitmproxy ──(改写 127.0.0.1:local)──► 本地文件服务 ──读取──► download-cache/
                                                                          ▲
                                                     aria2c ──────────────┘

为什么这样设计：
1. mitmproxy 的 response.stream 迭代器不结束就不会把数据发给客户端，
   因此“边等 aria2 边下发”必须放到独立线程，不能占用代理事件循环
   （否则还会导致 Ctrl+C 无响应）。
2. 本地服务线程里阻塞等待缓存增长，上游断流由 aria2 自己 Range 重试，
   客户端连接始终正常。

能力：
- 代理端缓存 + 秒传（缓存完整时直接下发）；
- 代理自身支持 Range 断点续传（206 + Content-Range）；
- 可选假进度：限速下发（fake_rate_kbps）或到指定百分比断流（stall_at_percent）。

依赖 aria2c（winget install aria2.aria2），找不到时退化为普通透传。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from mitmproxy import ctx, http
from ruamel.yaml import YAML

CONFIG_PATH = Path(__file__).with_name("config.yaml")
SECTION = "download"
CHUNK_SIZE = 64 * 1024
LOCAL_PATH_PREFIX = "/dl/"
MAX_RESTARTS = 20  # aria2 自动重试耗尽后，由代理端重新拉起续传的次数上限
CURL_BIN = "curl.exe" if os.name == "nt" else "curl"

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "url_patterns": [
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
        "codeload.github.com",
        "/releases/download/",
    ],
    "cache_dir": "download-cache",
    "aria2_path": "",
    "aria2_proxy": "",
    "aria2_max_tries": 5,
    "aria2_retry_wait": 3,
    "fake_rate_kbps": 0,
    "stall_at_percent": 0,
    "progress_log_step": 10,
}

RANGE_RE = re.compile(r"bytes=(\d*)-(\d*)")
ARIA2_FALLBACKS = (
    Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Links" / "aria2c.exe",
    Path(os.environ.get("ProgramData", "")) / "chocolatey" / "bin" / "aria2c.exe",
    Path(os.environ.get("USERPROFILE", "")) / "scoop" / "shims" / "aria2c.exe",
)


# ---------------------------------------------------------------- 工具函数

def load_config(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    config = dict(DEFAULTS)
    raw: dict[str, Any] = {}
    if path.exists():
        try:
            loaded = YAML(typ="safe").load(path.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                raw = loaded
        except Exception as exc:  # noqa: BLE001
            ctx.log.error(f"读取配置失败（{path}）：{exc}")
    section = raw.get(SECTION)
    if isinstance(section, dict):
        config.update({k: v for k, v in section.items() if v is not None})
    return config, raw


def parse_range(value: str | None) -> tuple[int | None, int | None]:
    if not value:
        return None, None
    match = RANGE_RE.search(value)
    if not match:
        return None, None
    start_text, end_text = match.groups()
    if start_text == "" and end_text == "":
        return None, None
    if start_text == "":
        return -int(end_text), None
    return int(start_text), (int(end_text) if end_text else None)


def cache_name(url: str) -> str:
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    filename = ""
    if query.get("filename"):
        filename = query["filename"][0]
    elif "filename=" in parsed.query:
        filename = parsed.query.split("filename=", 1)[1].split("&", 1)[0]
    if not filename:
        filename = parsed.path.rstrip("/").split("/")[-1] or "download.bin"
    digest = hashlib.sha1(f"{parsed.netloc}{parsed.path}".encode()).hexdigest()[:10]
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
    return f"{safe}.{digest}"


def human_bytes(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)}B" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}GB"


def find_aria2(configured: str) -> str | None:
    if configured and Path(configured).exists():
        return configured
    found = shutil.which("aria2c")
    if found:
        return found
    for candidate in ARIA2_FALLBACKS:
        if candidate.exists():
            return str(candidate)
    return None


# ---------------------------------------------------------------- aria2 任务

class Aria2Task:
    def __init__(self, key: str, path: Path, url: str) -> None:
        self.key = key
        self.path = path
        self.control = Path(str(path) + ".aria2")
        self.url = url
        self.proc: subprocess.Popen | None = None
        self.total = 0
        self.content_type = "application/octet-stream"
        self.proxy = ""
        self.error = ""
        self.restarts = 0

    def is_complete(self) -> bool:
        # 注意：不能依赖 is_finished()——缓存已完整时本会话可能从未启动过 aria2（proc 为 None）
        if not self.path.exists() or self.control.exists():
            return False
        return bool(self.total) and self.size() >= self.total

    def is_finished(self) -> bool:
        return self.proc is not None and self.proc.poll() is not None

    def size(self) -> int:
        try:
            return self.path.stat().st_size if self.path.exists() else 0
        except OSError:
            return 0

    def start(self, settings: dict[str, Any], cache_dir: Path, proxy: str) -> None:
        if self.proc is not None and not self.is_finished():
            return
        exe = settings.get("_aria2_exe")
        if not exe:
            self.error = "未找到 aria2c"
            return
        args = [
            str(exe),
            "--quiet=true",
            "--log-level=warn",
            "-l",
            str(cache_dir / (self.key + ".aria2.log")),
            "--continue=true",
            "--auto-file-renaming=false",
            "--allow-overwrite=true",
            "--file-allocation=none",
            "--summary-interval=0",
            "--console-log-level=warn",
            "-x1",
            "-s1",
            "--stream-piece-selector=inorder",
            "-k1M",
            f"--max-tries={int(settings.get('aria2_max_tries') or 5)}",
            f"--retry-wait={int(settings.get('aria2_retry_wait') or 3)}",
            "--timeout=30",
            "--connect-timeout=15",
            "-d",
            str(cache_dir),
            "-o",
            self.key,
        ]
        if proxy:
            args.append(f"--all-proxy={proxy}")
            args.append("--no-proxy=127.0.0.1,localhost,::1")
        args.append(self.url)
        flags = 0
        if os.name == "nt":
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self.proc = subprocess.Popen(
                args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags
            )
        except OSError as exc:
            self.error = f"启动 aria2c 失败：{exc}"


# ---------------------------------------------------------------- 插件主体

class DownloadHijackAddon:
    def __init__(self) -> None:
        self.config: dict[str, Any] = dict(DEFAULTS)
        self.enabled = False
        self.patterns: list[str] = []
        self.cache_dir = Path(".")
        self.rate_bps = 0.0
        self.stall_pct = 0.0
        self.progress_step = 10
        self.upstream = ""
        self.aria2_proxy = ""
        self.aria2_exe: str | None = None
        self.log_path: Path | None = None
        self.tasks: dict[str, Aria2Task] = {}
        self.stats = {"hit": 0, "started": 0, "range": 0, "stall": 0, "fallback": 0}
        self._stopping = False
        self._lock = threading.Lock()
        self._prev_sigint = None
        self.local_port = 0
        self._server: ThreadingHTTPServer | None = None

    # ------------------------------------------------------------ 生命周期

    def load(self, loader) -> None:  # noqa: ANN001
        self.config, raw = load_config(CONFIG_PATH)
        self.enabled = bool(self.config.get("enabled", True))
        self.patterns = [
            str(i).strip().lower() for i in (self.config.get("url_patterns") or []) if str(i).strip()
        ]
        self.cache_dir = CONFIG_PATH.with_name(str(self.config.get("cache_dir") or "download-cache"))
        self.upstream = (os.environ.get("GITHUB_UPSTREAM_PROXY") or "").strip() or str(
            raw.get("upstream_proxy") or ""
        ).strip()
        # aria2 可以独立走代理：默认直连（实测直连远快于本机上游代理）
        aria2_proxy = str(self.config.get("aria2_proxy") or "").strip()
        if aria2_proxy.lower() == "follow":
            self.aria2_proxy = self.upstream
        else:
            self.aria2_proxy = aria2_proxy
        try:
            self.rate_bps = max(0.0, float(self.config.get("fake_rate_kbps") or 0)) * 1024
        except (TypeError, ValueError):
            self.rate_bps = 0.0
        try:
            self.stall_pct = min(100.0, max(0.0, float(self.config.get("stall_at_percent") or 0)))
        except (TypeError, ValueError):
            self.stall_pct = 0.0
        try:
            self.progress_step = max(1, int(self.config.get("progress_log_step") or 10))
        except (TypeError, ValueError):
            self.progress_step = 10

        self.aria2_exe = find_aria2(str(self.config.get("aria2_path") or ""))
        self.config["_aria2_exe"] = self.aria2_exe

        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            ctx.log.warn(f"无法创建缓存目录 {self.cache_dir}：{exc}")
            self.enabled = False

        log_name = (os.environ.get("GITHUB_PROXY_LOG_FILE") or "").strip() or str(
            raw.get("log_file") or "proxy.log"
        )
        path = Path(log_name)
        self.log_path = path if path.is_absolute() else CONFIG_PATH.parent / path
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        if not self.log_path.exists():
            try:
                self.log_path.write_text("\ufeff", encoding="utf-8")
            except OSError:
                pass

    def running(self) -> None:
        if not self.enabled:
            self._log("INFO", "下载劫持：未启用")
            return
        started = self._start_local_server()
        speed = f"{self.rate_bps / 1024:.0f}KB/s" if self.rate_bps else "不限速"
        stall = f"{self.stall_pct:.0f}%" if self.stall_pct else "不中断"
        engine = self.aria2_exe or "未找到 aria2c（将退化为透传）"
        self._log(
            "INFO",
            f"下载劫持已启用 | 引擎：{engine} | 缓存：{self.cache_dir.name} | "
            f"下发速率：{speed} | 断流点：{stall} | 代理上游：{self.upstream or '直连'} | "
            f"aria2 出口：{self.aria2_proxy or '直连'} | "
            f"本地服务：{'127.0.0.1:' + str(self.local_port) if started else '未启动（透传）'}",
        )
        if not started:
            self.enabled = False
        self._install_sigint()

    def _start_local_server(self) -> bool:
        addon = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                # mitmproxy 以代理形式转发时，请求行是绝对 URI，需要取出 path 部分
                raw = self.path
                parsed = urlparse(raw)
                path = parsed.path if parsed.scheme else raw
                key = path[len(LOCAL_PATH_PREFIX):] if path.startswith(LOCAL_PATH_PREFIX) else ""
                addon._serve_local(self, key)

            def log_message(self, fmt, *args):  # noqa: A003
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

        try:
            server = Server(("127.0.0.1", 0), Handler)
        except OSError as exc:
            ctx.log.warn(f"无法启动本地文件服务：{exc}")
            return False
        self._server = server
        self.local_port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return True

    def _install_sigint(self) -> None:
        try:
            self._prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, self._on_sigint)
        except (ValueError, OSError):
            self._prev_sigint = None

    def _on_sigint(self, signum, frame) -> None:  # noqa: ANN001
        self._stopping = True
        for task in list(self.tasks.values()):
            proc = task.proc
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        previous = self._prev_sigint
        if callable(previous):
            previous(signum, frame)
        elif previous == signal.SIG_DFL:
            signal.default_int_handler(signum, frame)

    def shutdown(self, event=None) -> None:  # noqa: ANN001
        self._stopping = True
        self._terminate_tasks()

    def done(self) -> None:
        self._stopping = True
        self._terminate_tasks()
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:  # noqa: BLE001
                pass
        if self.enabled:
            self._log(
                "INFO",
                f"下载劫持退出 | 命中 {self.stats['hit']}、新建任务 {self.stats['started']}、"
                f"Range {self.stats['range']}、断流 {self.stats['stall']}、退化 {self.stats['fallback']}",
            )

    def _terminate_tasks(self) -> None:
        for task in list(self.tasks.values()):
            proc = task.proc
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        deadline = time.time() + 2
        for task in list(self.tasks.values()):
            proc = task.proc
            if proc is None:
                continue
            while proc.poll() is None and time.time() < deadline:
                time.sleep(0.05)

    # ------------------------------------------------------------ 请求劫持

    async def request(self, flow: http.HTTPFlow) -> None:
        if not self.enabled or self._stopping or flow.request.method.upper() != "GET":
            return
        url = flow.request.pretty_url
        if not self._matches(flow.request.pretty_host, url):
            return
        if not self.aria2_exe or not self.local_port:
            self.stats["fallback"] += 1
            return

        key = cache_name(url)
        task = self.tasks.get(key)
        if task is None:
            task = Aria2Task(key, self.cache_dir / key, url)
            total, ctype, proxy = self._load_meta(key)
            if not total:
                # 串行探测（直连约 1 秒），拿到大小并选定下载出口
                total, ctype, proxy = await asyncio.to_thread(self._probe, url)
                if not total:
                    self.stats["fallback"] += 1
                    self._log("WARN", f"{key} 探测失败（直连与代理都不可用），本次透传")
                    return
                self._save_meta(key, total, ctype, proxy)
            if self.aria2_proxy and not proxy:
                # 旧缓存记录的是「直连」出口，但当前配置要求走代理，按配置纠正
                proxy = self.aria2_proxy
            task.total = total
            task.content_type = ctype
            task.proxy = proxy
            self.tasks[key] = task

        with self._lock:
            if not task.is_complete() and (task.proc is None or task.is_finished()):
                task.start(self.config, self.cache_dir, task.proxy)
                if task.proc is not None:
                    self.stats["started"] += 1
                    self._log(
                        "ARIA2",
                        f"{key} 启动代理端下载（出口：{task.proxy or '直连'}，"
                        f"{human_bytes(task.total)}，顺序写入+自动续传）",
                    )
                else:
                    self.stats["fallback"] += 1
                    self._log("WARN", f"{key} 无法启动 aria2（{task.error}），本次透传")
                    return
            elif task.is_complete():
                self.stats["hit"] += 1
                self._log("CACHE", f"{key} 本地缓存已完整（{human_bytes(task.size())}），直接下发")

        start, end = parse_range(flow.request.headers.get("Range"))
        if start is not None:
            self.stats["range"] += 1

        # 把请求转到本地文件服务（独立线程等待 aria2，不阻塞代理事件循环）
        flow.request.url = f"http://127.0.0.1:{self.local_port}{LOCAL_PATH_PREFIX}{key}"
        # 尝试让本地回环直连；eager 策略下连接已建立时会抛 RuntimeError，
        # 此时保持原状（经上游代理），实际出口见 responseheaders 的日志
        try:
            flow.server_conn.via = None
        except RuntimeError:
            pass

    # ------------------------------------------------------------ 本地服务

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """本地文件服务的响应必须流式转发，否则 mitmproxy 会缓冲整个文件。"""
        if not flow.request.path.startswith(LOCAL_PATH_PREFIX):
            return
        if flow.response is not None:
            flow.response.stream = True
        self._log(
            "INFO",
            f"本地回环连接出口：via={flow.server_conn.via!r}，"
            f"peer={flow.server_conn.peername or flow.server_conn.address!r}",
        )

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.error and LOCAL_PATH_PREFIX in flow.request.path:
            self._log(
                "ERROR",
                f"本地回环下发异常（{flow.error.__class__.__name__}）：{flow.error.msg}",
            )

    def _serve_local(self, handler: BaseHTTPRequestHandler, key: str) -> None:
        task = self.tasks.get(key)
        if task is None:
            self._log(
                "WARN",
                f"本地服务未匹配 key={key!r}（现有：{list(self.tasks)!r}，path={handler.path!r}）",
            )
            self._respond(handler, 404, b"unknown key")
            return

        deadline = time.time() + 60
        while time.time() < deadline:
            if self._stopping:
                self._respond(handler, 503, b"shutting down")
                return
            if task.path.exists() and task.size() > 0:
                break
            if task.is_finished() and task.size() == 0:
                # aria2 失败退出：代理端续传重试，客户端连接保持不中断
                if self._respawn(task):
                    deadline = time.time() + 60
                    continue
                self._respond(handler, 502, b"download failed")
                return
            time.sleep(0.05)

        total = task.total
        start, end = parse_range(handler.headers.get("Range"))
        if start is not None and start < 0:
            start = max(0, total - abs(start))
        start = 0 if start is None else start
        end = total - 1 if end is None else min(end, total - 1)
        if start >= total:
            handler.send_response(416)
            handler.send_header("Content-Range", f"bytes */{total}")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return

        length = end - start + 1
        partial = "Range" in handler.headers
        handler.send_response(206 if partial else 200)
        handler.send_header("Content-Type", task.content_type)
        handler.send_header("Accept-Ranges", "bytes")
        handler.send_header("Content-Length", str(length))
        if partial:
            handler.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        handler.end_headers()

        self._stream_cache(handler, task, start, length, total)

    def _stream_cache(
        self,
        handler: BaseHTTPRequestHandler,
        task: Aria2Task,
        start: int,
        length: int,
        total: int,
    ) -> None:
        sent = 0
        next_report = self.progress_step
        waited = 0.0
        try:
            with task.path.open("rb") as fh:
                while sent < length:
                    if self._stopping:
                        return
                    fh.seek(start + sent)
                    data = fh.read(min(CHUNK_SIZE, length - sent))
                    if data:
                        waited = 0.0
                        if self._should_stall(start + sent, total):
                            return
                        if self.rate_bps > 0:
                            time.sleep(len(data) / self.rate_bps)
                        handler.wfile.write(data)
                        handler.wfile.flush()
                        sent += len(data)
                        while total and (start + sent) * 100.0 / total >= next_report:
                            self._log(
                                "PROGRESS",
                                f"{task.key} 缓存下发 {next_report}%"
                                f"（{human_bytes(start + sent)}/{human_bytes(total)}）",
                            )
                            next_report += self.progress_step
                        continue
                    if task.is_finished():
                        # 代理端下载中断：保持客户端连接，重新拉起 aria2 续传
                        if self._respawn(task):
                            waited = 0.0
                            continue
                        self._log(
                            "WARN",
                            f"{task.key} 代理端下载结束但仍缺数据"
                            f"（{human_bytes(task.size())}/{human_bytes(total)}）",
                        )
                        return
                    if waited == 0.0:
                        self._log(
                            "WAIT",
                            f"{task.key} 等待代理端数据（已下发 {human_bytes(sent)}，"
                            f"已缓存 {human_bytes(task.size())}/{human_bytes(total)}）",
                        )
                    time.sleep(0.05)
                    waited += 0.05
                    if waited >= 300:
                        self._log("WARN", f"{task.key} 等待超过 300 秒，客户端连接中止")
                        return
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            self._log(
                "INFO",
                f"{task.key} 客户端断开（{type(exc).__name__}: {exc}），下载在代理端继续",
            )
            return
        self._log("DONE", f"{task.key} 已下发 {human_bytes(sent)}")

    def _respawn(self, task: Aria2Task) -> bool:
        """aria2 失败退出后由代理端重新拉起续传，客户端连接保持不中断。

        返回 True 表示可以继续等待数据（已重新拉起，或任务其实已完成）；
        返回 False 表示重试次数耗尽或无法启动，需要断开客户端。
        """
        if self._stopping:
            return False
        with self._lock:
            if not task.is_finished() or task.is_complete():
                return True
            if task.restarts >= MAX_RESTARTS:
                self._log(
                    "WARN",
                    f"{task.key} 已续传重试 {task.restarts} 次仍未完成，放弃",
                )
                return False
            task.restarts += 1
            self._log(
                "ARIA2",
                f"{task.key} 代理端下载中断（已缓存 {human_bytes(task.size())}/"
                f"{human_bytes(task.total)}），第 {task.restarts} 次续传重试",
            )
            task.start(self.config, self.cache_dir, task.proxy)
            if task.proc is None:
                self._log("WARN", f"{task.key} 重新拉起 aria2 失败（{task.error}）")
                return False
        time.sleep(1)  # 给新连接一点建立时间，避免失败瞬间空转
        return True

    @staticmethod
    def _respond(handler: BaseHTTPRequestHandler, code: int, body: bytes) -> None:
        try:
            handler.send_response(code)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        except OSError:
            pass

    # ------------------------------------------------------------ 工具

    def _load_meta(self, key: str) -> tuple[int, str, str]:
        path = self.cache_dir / (key + ".meta")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return (
                int(data.get("total") or 0),
                str(data.get("type") or "application/octet-stream"),
                str(data.get("proxy") or ""),
            )
        except (OSError, ValueError):
            return 0, "", ""

    def _save_meta(self, key: str, total: int, ctype: str, proxy: str) -> None:
        path = self.cache_dir / (key + ".meta")
        try:
            path.write_text(
                json.dumps({"total": total, "type": ctype, "proxy": proxy}, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError:
            pass

    def _probe(self, url: str) -> tuple[int, str, str]:
        """探测文件大小并选定下载出口，与 aria2_proxy 配置保持一致。

        - aria2_proxy 为空（直连）：先直连（3s 超时），失败再回退上游代理；
        - aria2_proxy 已配置（follow/写死代理）：直接用该代理探测，
          避免「探测走直连成功、aria2 却走代理」的出口不一致。
        """
        if self.aria2_proxy:
            attempts: list[tuple[str | None, int]] = [(self.aria2_proxy, 30)]
            if self.upstream and self.upstream != self.aria2_proxy:
                attempts.append((self.upstream, 30))
        else:
            attempts = [(None, 3)]
            if self.upstream:
                attempts.append((self.upstream, 30))
        for proxy, timeout in attempts:
            total, ctype = self._probe_once(url, proxy, timeout)
            if total:
                return total, ctype, (proxy or "")
        return 0, "", ""

    def _probe_once(self, url: str, proxy: str | None, timeout: int) -> tuple[int, str]:
        command = [
            CURL_BIN,
            "-s",
            "-I",
            "-L",
            "-m",
            str(timeout),
            "-H",
            "User-Agent: github-pat-proxy/1.0",
        ]
        if os.name == "nt":
            # Windows schannel 必须：CA 无 CRL，否则报 0x80092012
            command.append("--ssl-no-revoke")
        if proxy:
            command += ["-x", proxy]
        command.append(url)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        started = time.perf_counter()
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=timeout + 5, creationflags=flags
            )
        except (OSError, subprocess.SubprocessError) as exc:
            elapsed = time.perf_counter() - started
            self._log(
                "WARN",
                f"探测请求异常（proxy={proxy or '直连'}，耗时 {elapsed:.2f}s）：{exc}",
            )
            return 0, ""
        elapsed = time.perf_counter() - started

        total = 0
        ctype = ""
        for line in result.stdout.splitlines():
            lower = line.lower()
            if lower.startswith("content-range:") and "/" in line:
                try:
                    total = int(line.rsplit("/", 1)[1].strip())
                except ValueError:
                    pass
            elif lower.startswith("content-length:"):
                value = line.split(":", 1)[1].strip()
                if value.isdigit() and not total:
                    total = int(value)
            elif lower.startswith("content-type:") and not ctype:
                ctype = line.split(":", 1)[1].strip()
        if not total:
            self._log(
                "WARN",
                f"探测未拿到大小（proxy={proxy or '直连'}，耗时 {elapsed:.2f}s，exit={result.returncode}）："
                f"{result.stderr.strip()[:120]}",
            )
        else:
            self._log(
                "PROBE",
                f"探测完成（proxy={proxy or '直连'}，耗时 {elapsed:.2f}s，exit={result.returncode}，"
                f"大小 {human_bytes(total)}）",
            )
        return total, ctype or "application/octet-stream"

    def _matches(self, host: str, url: str) -> bool:
        host = (host or "").lower()
        url = url.lower()
        return any(p in host or p in url for p in self.patterns)

    def _should_stall(self, sent: int, total: int) -> bool:
        if not self.stall_pct or not total:
            return False
        if sent >= total * self.stall_pct / 100.0:
            self.stats["stall"] += 1
            self._log(
                "STALL",
                f"已下发 {human_bytes(sent)}/{human_bytes(total)}"
                f"（{sent * 100 / total:.1f}%），主动断流，等待客户端续传",
            )
            return True
        return False

    def _log(self, level: str, message: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{level:<8}] {message}"
        if level in ("WARN", "ERROR"):
            ctx.log.warn(f"[下载] {message}")
        else:
            ctx.log.info(f"[下载] {message}")
        if self.log_path is None:
            return
        try:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            ctx.log.warn(f"写入日志失败：{exc}")


addons = [DownloadHijackAddon()]
