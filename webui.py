r"""
github-pat-proxy WebUI：在浏览器里启动 / 停止代理，并实时查看日志。

用法：
    .\webui.bat                 # 双击或命令行启动，默认 http://127.0.0.1:8910
    python webui.py --web-port 8910 --proxy-port 8900
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
IS_WINDOWS = os.name == "nt"
VENV_DIR = ROOT / ".venv"
VENV_PY = VENV_DIR / ("Scripts" if IS_WINDOWS else "bin") / ("python.exe" if IS_WINDOWS else "python")
VENV_MITMDUMP = VENV_DIR / ("Scripts" if IS_WINDOWS else "bin") / ("mitmdump.exe" if IS_WINDOWS else "mitmdump")
CERT_DIR = ROOT / "certs"
CONSOLE_LOG = ROOT / "webui-mitm.out.log"

DEFAULT_CONFIG = {"upstream_proxy": "", "log_file": "proxy.log", "debug": False}

PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>github-pat-proxy 控制台</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; background: #0f1115; color: #e6e9ef;
    font: 14px/1.6 "Segoe UI", system-ui, -apple-system, sans-serif;
    display: flex; justify-content: center; padding: 32px 16px;
  }
  .wrap { width: 100%; max-width: 900px; }
  h1 { font-size: 20px; margin: 0 0 4px; font-weight: 600; }
  .sub { color: #8b93a7; font-size: 13px; margin-bottom: 24px; }
  .card {
    background: #171a21; border: 1px solid #252a35; border-radius: 12px;
    padding: 20px; margin-bottom: 16px;
  }
  .row { display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: #e5484d; flex: none; }
  .dot.on { background: #30a46c; box-shadow: 0 0 8px #30a46c88; }
  .state { font-weight: 600; }
  .meta { color: #8b93a7; font-size: 13px; }
  .spacer { flex: 1; }
  button {
    border: 0; border-radius: 8px; padding: 9px 18px; font-size: 14px;
    cursor: pointer; transition: opacity .15s, transform .05s;
  }
  button:active { transform: scale(.98); }
  button:disabled { opacity: .45; cursor: not-allowed; }
  .start { background: #30a46c; color: #fff; }
  .stop { background: #e5484d; color: #fff; }
  .log {
    background: #0b0d11; border: 1px solid #252a35; border-radius: 12px;
    height: 420px; overflow: auto; padding: 14px 16px;
    font: 12px/1.65 Consolas, "Cascadia Mono", monospace; white-space: pre-wrap;
    word-break: break-all; color: #b9c0cf;
  }
  .log .err { color: #ff8f8f; }
  .log .warn { color: #ffcf70; }
  .toolbar { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }
  .toolbar label {
    color: #8b93a7; font-size: 13px; display: flex; gap: 8px;
    align-items: center; user-select: none;
  }
  input[type="checkbox"] {
    accent-color: #30a46c; width: 15px; height: 15px; cursor: pointer; margin: 0;
  }
  select {
    appearance: none; -webkit-appearance: none;
    padding: 7px 30px 7px 12px; border-radius: 8px; font-size: 13px;
    color: #e6e9ef; border: 1px solid #2c3341; cursor: pointer;
    background: #1b202a
      url("data:image/svg+xml;charset=utf-8,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='6' viewBox='0 0 10 6'%3E%3Cpath d='M1 1l4 4 4-4' fill='none' stroke='%238b93a7' stroke-width='1.6' stroke-linecap='round'/%3E%3C/svg%3E")
      no-repeat right 11px center;
    transition: border-color .15s, background-color .15s, box-shadow .15s;
  }
  select:hover { border-color: #3c4557; background-color: #202733; }
  select:focus {
    outline: none; border-color: #30a46c;
    box-shadow: 0 0 0 3px rgba(48, 164, 108, .15);
  }
  select option { background: #1b202a; color: #e6e9ef; }
  #msg { color: #ffcf70; font-size: 13px; min-height: 20px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>github-pat-proxy 控制台</h1>
  <div class="sub">启动 / 停止本地 mitmproxy 代理，并查看实时日志</div>

  <div class="card">
    <div class="row">
      <span class="dot" id="dot"></span>
      <span class="state" id="state">检查中…</span>
      <span class="meta" id="meta"></span>
      <span class="spacer"></span>
      <button class="start" id="btnStart">启动代理</button>
      <button class="stop" id="btnStop">停止代理</button>
    </div>
    <div id="msg"></div>
  </div>

  <div class="toolbar">
    <label><input type="checkbox" id="autoScroll" checked> 自动滚动</label>
    <span class="spacer"></span>
    <label>日志行数
      <select id="lines">
        <option>100</option>
        <option selected>200</option>
        <option>500</option>
        <option>1000</option>
      </select>
    </label>
  </div>
  <div class="log" id="log">加载中…</div>
</div>
<script>
const $ = (id) => document.getElementById(id);
let timer = null;

function esc(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function renderLog(text) {
  const log = $("log");
  const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
  log.innerHTML = text.split("\\n").map((line) => {
    let cls = "";
    if (line.includes("[ERROR") || line.includes("[WARN")) cls = "warn";
    return cls ? `<span class="${cls}">${esc(line)}</span>` : esc(line);
  }).join("\\n");
  if ($("autoScroll").checked || atBottom) log.scrollTop = log.scrollHeight;
}

async function refresh() {
  try {
    const st = await (await fetch("/api/status")).json();
    $("dot").className = "dot" + (st.running ? " on" : "");
    $("state").textContent = st.running ? "运行中" : "已停止";
    $("meta").textContent = st.detail || "";
    $("btnStart").disabled = st.running || !st.can_start;
    $("btnStop").disabled = !st.running;
    if (st.warning) $("msg").textContent = st.warning;
    else if (!st.running) $("msg").textContent = "";
    const lines = $("lines").value;
    const lg = await (await fetch("/api/log?lines=" + lines)).text();
    renderLog(lg);
  } catch (e) {
    $("state").textContent = "WebUI 后端已断开";
    $("dot").className = "dot";
  }
}

async function action(path) {
  $("btnStart").disabled = true;
  $("btnStop").disabled = true;
  $("msg").textContent = "处理中…";
  try {
    const res = await fetch(path, { method: "POST" });
    const data = await res.json();
    $("msg").textContent = data.message || "";
  } catch (e) {
    $("msg").textContent = "请求失败：" + e;
  }
  setTimeout(refresh, 600);
}

$("btnStart").onclick = () => action("/api/start");
$("btnStop").onclick = () => action("/api/stop");
$("lines").onchange = refresh;
setInterval(refresh, 2000);
refresh();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- 配置与环境

def load_dotenv(path: Path) -> None:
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


def load_config(path: Path) -> dict:
    config = dict(DEFAULT_CONFIG)
    if not path.exists():
        return config
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - 没有 yaml 时尝试 ruamel，再不行用默认值
        try:
            from ruamel.yaml import YAML  # type: ignore
            data = YAML(typ="safe").load(path.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            return config
    if isinstance(data, dict):
        config.update({k: v for k, v in data.items() if v is not None})
    return config


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


def _psutil():
    try:
        import psutil  # type: ignore
        return psutil
    except ImportError:
        return None


def _tasklist_pids(image: str) -> list[int]:
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"],
            capture_output=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return []
    raw = result.stdout or b""
    if not raw:
        return []
    try:
        out = raw.decode("gbk", errors="replace")
    except LookupError:
        out = raw.decode("utf-8", errors="replace")
    pids = []
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() == image.lower():
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def find_processes(names: set[str]) -> list[int]:
    """按进程名查找 PID：优先 psutil，Windows 回退 tasklist。"""
    ps = _psutil()
    if ps is not None:
        pids: list[int] = []
        for proc in ps.process_iter(["name"]):
            try:
                name = (proc.info.get("name") or "").lower()
            except ps.Error:  # type: ignore[attr-defined]
                continue
            if name in names:
                pids.append(proc.pid)
        return pids
    if IS_WINDOWS:
        found: list[int] = []
        for image in names:
            if not image.endswith(".exe"):
                image += ".exe"
            found += _tasklist_pids(image)
        return found
    return []


def terminate_processes(pids: list[int], wait: float = 2.0) -> None:
    """先温和 terminate，超时再强杀。"""
    ps = _psutil()
    if ps is not None:
        targets = []
        for pid in pids:
            try:
                targets.append(ps.Process(pid))
            except ps.NoSuchProcess:  # type: ignore[attr-defined]
                continue
        for proc in targets:
            try:
                proc.terminate()
            except ps.Error:  # type: ignore[attr-defined]
                pass
        _, alive = ps.wait_procs(targets, timeout=wait)
        for proc in alive:
            try:
                proc.kill()
            except ps.Error:  # type: ignore[attr-defined]
                pass
        return
    if IS_WINDOWS:
        for pid in pids:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
    else:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            for pid in pids:
                try:
                    os.kill(pid, sig)
                except OSError:
                    pass
            time.sleep(0.5)


# ---------------------------------------------------------------- 控制器

class ProxyController:
    def __init__(
        self, proxy_port: int, proxy_host: str = "127.0.0.1", local_direct: bool = False
    ) -> None:
        self.proxy_port = proxy_port
        self.proxy_host = proxy_host
        self.local_direct = local_direct
        self.config = load_config(ROOT / "config.yaml")
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()
        self.last_error = ""
        load_dotenv(ROOT / ".env")

    @property
    def log_path(self) -> Path:
        name = (os.environ.get("GITHUB_PROXY_LOG_FILE") or "").strip()
        if not name:
            name = str(self.config.get("log_file") or "proxy.log").strip() or "proxy.log"
        path = Path(name)
        return path if path.is_absolute() else ROOT / path

    @property
    def check_host(self) -> str:
        return "127.0.0.1" if self.proxy_host in ("0.0.0.0", "::") else self.proxy_host

    def mitmdump_command(self) -> list[str]:
        """定位 mitmdump：本地 venv → PATH → 当前解释器的 mitmproxy 模块。"""
        if VENV_MITMDUMP.exists():
            return [str(VENV_MITMDUMP)]
        found = shutil.which("mitmdump")
        if found:
            return [found]
        try:
            import importlib.util
            if importlib.util.find_spec("mitmproxy") is not None:
                return [sys.executable, "-m", "mitmproxy.tools.main"]
        except (ImportError, ValueError):
            pass
        return []

    def can_start(self) -> bool:
        return bool(self.mitmdump_command())

    def mitmdump_pids(self) -> list[int]:
        return find_processes({"mitmdump.exe", "mitmdump"})

    @property
    def upstream(self) -> str:
        return (os.environ.get("GITHUB_UPSTREAM_PROXY") or "").strip() or str(
            self.config.get("upstream_proxy") or ""
        ).strip()

    def status(self) -> dict:
        pids = self.mitmdump_pids()
        running = port_open(self.proxy_port, self.check_host) or bool(pids)
        detail = f"端口 {self.proxy_port}"
        if pids:
            detail += f" · PID {', '.join(map(str, pids))}"
        detail += f" · 上游：{self.upstream or '直连'}"
        warning = ""
        if not self.can_start():
            warning = "未检测到 mitmproxy 运行环境（本地请先运行 start.ps1，Docker 请检查镜像）"
        elif not self._pat_configured():
            warning = "未检测到 PAT：请在 .env 中填写 GITHUB_PAT，否则只透传不注入"
        return {
            "running": running,
            "can_start": self.can_start(),
            "detail": detail,
            "warning": warning or self.last_error,
        }

    @staticmethod
    def _pat_configured() -> bool:
        return bool((os.environ.get("GITHUB_PAT") or "").strip())

    def start(self) -> str:
        with self.lock:
            self.last_error = ""
            command = self.mitmdump_command()
            if not command:
                return "启动失败：未检测到 mitmproxy 运行环境"
            if port_open(self.proxy_port, self.check_host) or self.mitmdump_pids():
                return "代理已在运行"
            CERT_DIR.mkdir(parents=True, exist_ok=True)
            # 证书缺失时预生成自定义主体（O=github-pat-proxy, CN=mitmproxy-github-pat-proxy）
            ensure_ca = ROOT / "ensure_ca.py"
            if ensure_ca.exists():
                python = str(VENV_PY) if VENV_PY.exists() else sys.executable
                try:
                    subprocess.run(
                        [python, str(ensure_ca)],
                        cwd=str(ROOT),
                        capture_output=True,
                        timeout=30,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    self.last_error = f"生成 CA 证书失败：{exc}"
                    return self.last_error

            args = command + [
                "-s", str(ROOT / "github_pat_addon.py"),
                "-s", str(ROOT / "download_addon.py"),
                "--listen-host", self.proxy_host,
                "--listen-port", str(self.proxy_port),
                "--set", f"confdir={CERT_DIR}",
                "--set", "flow_detail=1",
            ]
            if self.local_direct:
                # 连接改为惰性建立，插件的 via=None 才生效，本地回环才能直连
                args += ["--set", "connection_strategy=lazy"]
            upstream = self.upstream
            if upstream:
                if "://" not in upstream:
                    upstream = "http://" + upstream
                args += ["--mode", f"upstream:{upstream}"]
            else:
                args += ["--mode", "regular"]

            env = os.environ.copy()
            if self.config.get("debug"):
                env["GITHUB_PROXY_DEBUG"] = "1"

            try:
                out = CONSOLE_LOG.open("ab")
                self.proc = subprocess.Popen(
                    args, cwd=str(ROOT), env=env, stdout=out, stderr=out,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError as exc:
                self.last_error = f"启动失败：{exc}"
                return self.last_error

            deadline = time.time() + 8
            while time.time() < deadline:
                if port_open(self.proxy_port, self.check_host):
                    return f"已启动，监听 {self.proxy_host}:{self.proxy_port}"
                if self.proc.poll() is not None:
                    self.last_error = "启动失败：进程已退出，请查看 webui-mitm.out.log"
                    return self.last_error
                time.sleep(0.3)
            return "已启动，但端口尚未就绪，请稍后刷新"

    def stop(self) -> str:
        with self.lock:
            self.last_error = ""
            if self.proc is not None and self.proc.poll() is None:
                try:
                    self.proc.terminate()
                except OSError:
                    pass
            pids = set(self.mitmdump_pids()) | set(find_processes({"aria2c.exe", "aria2c"}))
            if pids:
                terminate_processes(sorted(pids))
            deadline = time.time() + 5
            while time.time() < deadline:
                if not port_open(self.proxy_port, self.check_host):
                    return "已停止"
                time.sleep(0.2)
            self.last_error = "停止失败：端口仍被占用"
            return self.last_error


CONTROLLER: ProxyController | None = None


# ---------------------------------------------------------------- HTTP 服务

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: dict) -> None:
        self._send(200, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        assert CONTROLLER is not None
        if parsed.path == "/":
            self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif parsed.path == "/api/status":
            self._json(CONTROLLER.status())
        elif parsed.path == "/api/log":
            try:
                count = int((parse_qs(parsed.query).get("lines") or ["200"])[0])
            except ValueError:
                count = 200
            self._send(200, tail(CONTROLLER.log_path, count).encode("utf-8"), "text/plain; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        assert CONTROLLER is not None
        if self.path == "/api/start":
            self._json({"message": CONTROLLER.start()})
        elif self.path == "/api/stop":
            self._json({"message": CONTROLLER.stop()})
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):  # noqa: A003
        pass


def tail(path: Path, count: int) -> str:
    if not path.exists():
        return "<暂无日志>"
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            block = min(size, max(count, 1) * 512)
            fh.seek(size - block)
            data = fh.read().decode("utf-8", errors="replace")
    except OSError as exc:
        return f"<读取日志失败：{exc}>"
    lines = data.splitlines()
    return "\n".join(lines[-max(count, 1):])


def main() -> None:
    global CONTROLLER
    web_host = "127.0.0.1"
    web_port = 8910
    proxy_host = "127.0.0.1"
    proxy_port = 8900
    auto_start = True
    stop_on_exit = False
    local_direct = False
    argv = sys.argv[1:]
    for i, item in enumerate(argv):
        value = argv[i + 1] if i + 1 < len(argv) else ""
        if item == "--web-host" and value:
            web_host = value
        elif item == "--web-port" and value:
            web_port = int(value)
        elif item == "--proxy-host" and value:
            proxy_host = value
        elif item == "--proxy-port" and value:
            proxy_port = int(value)
        elif item == "--no-auto-start":
            auto_start = False
        elif item == "--stop-proxy-on-exit":
            stop_on_exit = True
        elif item == "--local-direct":
            local_direct = True

    CONTROLLER = ProxyController(proxy_port, proxy_host, local_direct)
    server = ThreadingHTTPServer((web_host, web_port), Handler)
    server.timeout = 0.5

    print(f"[*] WebUI: http://{web_host}:{web_port}  （代理 {proxy_host}:{proxy_port}）")
    if auto_start:
        print(f"[*] 同步启动代理：{CONTROLLER.start()}")
    print(f"[*] 退出时{'会' if stop_on_exit else '不会'}停止代理；Ctrl+C 退出")

    stop_event = threading.Event()

    def _on_signal(signum, frame):  # noqa: ANN001
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    try:
        while not stop_event.is_set():
            server.handle_request()
    finally:
        server.server_close()
        if stop_on_exit:
            print(f"[*] 停止代理：{CONTROLLER.stop()}")


if __name__ == "__main__":
    main()
