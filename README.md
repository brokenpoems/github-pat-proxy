# GitHub PAT 注入代理（mitmproxy）

基于 [mitmproxy](https://mitmproxy.org/) 的本地 HTTP/HTTPS 代理，用于给发往 `api.github.com` 的**匿名请求**自动补上 GitHub PAT（Personal Access Token），从而让未配置凭据的工具/脚本也能正常调用 GitHub API 并享受已认证的速率配额。

## 功能

| 需求 | 实现 |
| --- | --- |
| 启动并拦截请求 | 以 regular / upstream 模式监听本地端口，HTTPS 通过 mitmproxy CA 解密 |
| 支持下一层代理 | 通过 `-Upstream` 或 `upstream_proxy` 把流量再转交给 Clash 等上游代理 |
| 精准识别目标域名 | 仅命中 `config.yaml` 中 `target_hosts` 列出的域名（精确匹配 `api.github.com`），其它域名一律透传 |
| 检测匿名访问 | 无 `Authorization` 头、头为空、或值为占位符（如 `Bearer`、`token xxx`、`<token>`）时判定为匿名 |
| 注入 PAT | 匿名请求写入 `Authorization: Bearer <PAT>`，缺少 `User-Agent` 时补齐 |
| 保留合法认证 | 已存在有效凭据的请求原样放行，绝不覆盖 |
| 稳定性 | 未配置 PAT / 配置错误 / 日志写入失败时仅告警，不阻断转发；`OPTIONS` 预检请求默认不注入 |
| 调试模式 | `-DebugMode` / `debug: true` 打印全部流量明细，敏感头与 Token 自动打码 |
| 下载劫持 | 缓存 release 附件、代理自身支持 Range 续传、可配置限速/断流模拟假进度 |

## 目录结构

```
github-pat-proxy/
├── github_pat_addon.py   # mitmproxy 插件（PAT 注入核心逻辑）
├── download_addon.py     # mitmproxy 插件（附件下载缓存 / Range / 假进度）
├── config.yaml           # 配置：目标域名、上游、日志、下载等
├── .env.example          # 环境变量模板（复制为 .env 填写 PAT）
├── .gitignore            # 忽略 .env、证书、缓存、虚拟环境等本地文件
├── requirements.txt      # 依赖清单
├── install.ps1           # 一键安装脚本（检查 Python、创建 venv、安装依赖、生成 CA、检查 aria2）
├── start.ps1             # 启动脚本（自动创建 venv 并安装依赖）
├── start.bat             # 双击启动入口（调用 start.ps1）
├── webui.py              # WebUI 后端：网页启停代理 + 实时日志
├── webui.bat             # 双击启动 WebUI（http://127.0.0.1:8910）
├── stop.ps1              # 强制停止代理与 aria2 子进程
├── ensure_ca.py          # 证书缺失时按固定主体生成 CA
├── Dockerfile            # 容器镜像（WebUI + 代理一体）
├── docker-compose.yml    # 一键部署编排
├── .dockerignore         # 构建上下文排除项
├── .venv/                # 虚拟环境（首次启动自动生成）
├── certs/                # mitmproxy CA 证书目录（首次启动自动生成）
├── logs/                 # 容器模式日志目录
└── proxy.log             # 本地运行日志（运行时生成）
```

## 快速安装

新环境可先执行一键安装脚本：

```powershell
.\install.ps1
```

脚本会依次完成（可重复执行，已满足的步骤自动跳过）：

1. 检查 Python 3.12+（优先 `python`，其次 `py -3.12` / `py -3`）；
2. 创建 `.venv` 并安装 `requirements.txt` 依赖，然后自检 `mitmproxy`、`psutil`；
   - `-Reinstall`：仅在已有 `.venv` 中重装依赖
   - `-RecreateVenv`：删除并重建 `.venv`
3. 创建 `certs/` 并调用 `ensure_ca.py` 生成固定主体的 CA 证书；
4. 检查 `.env`（缺失时从 `.env.example` 复制并提示填写 `GITHUB_PAT`）；
5. 检查 `aria2c` 与 `curl.exe`，`aria2c` 缺失时尝试通过 `winget` 自动安装（`-SkipAria2` 可跳过）。

安装完成后按下方「一、配置 PAT」填写 Token，再按「二、启动代理」运行。

## 一、配置 PAT

1. 复制模板并填写：

   ```powershell
   Copy-Item .env.example .env
   # 编辑 .env：GITHUB_PAT=ghp_xxxxxxxx...
   ```

2. 也可在启动前直接设置环境变量（优先级最高）：

   ```powershell
   $env:GITHUB_PAT = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
   ```

生成 Token：<https://github.com/settings/tokens>（classic 选 `repo` 等必要 scope；fine-grained 按仓库授权）。只读场景建议用最小权限 Token。

> `.env` 已被 `.gitignore` 忽略，不会进入版本库；`config.yaml` 的 `pat` 字段默认为空，仅作为兜底。

## 二、启动代理

```powershell
cd github-pat-proxy
.\start.ps1                 # 默认 127.0.0.1:8900
.\start.ps1 -Port 8081      # 自定义端口（8080 常被 Clash 等本地代理占用）
.\start.ps1 -ListenAddress 0.0.0.0   # 允许局域网访问（注意安全）
```

也可直接双击 `start.bat`。首次运行会自动创建 `.venv` 并安装 mitmproxy（约数十 MB）。若 PowerShell 拦截脚本，使用：

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

启动成功后会打印：

```
[*] 代理地址 : http://127.0.0.1:8900
[*] CA 证书  : ...\certs\mitmproxy-ca-cert.cer
```

### WebUI 控制台（推荐）

不占用终端即可启动 / 停止代理并查看实时日志：

```powershell
.\webui.bat              # 打开 http://127.0.0.1:8910
.\webui.bat --web-port 8920 --proxy-port 8900
```

页面提供：

- 运行状态（端口、PID、上游代理）与一键「启动 / 停止」
- `proxy.log` 实时滚动（2 秒刷新，可调行数）
- 缺少运行环境或未配置 PAT 时给出提示

启动 WebUI 时会**同步拉起代理**（默认行为）；`--no-auto-start` 可关闭。WebUI 默认只监听 `127.0.0.1`，退出时默认保留代理，加 `--stop-proxy-on-exit` 则一并停止（Docker 使用该模式）。

```powershell
.\webui.bat --no-auto-start          # 只开控制台，不自动启动代理
.\webui.bat --stop-proxy-on-exit     # 关闭 WebUI 时同时停止代理
```

### 停止代理

- 正常停止：在运行代理的窗口按 `Ctrl+C`。插件挂接了 SIGINT 处理，会立刻标记停止并结束 aria2；`start.ps1` 在退出时会强杀 `mitmdump` / `aria2c` 兜底。
- **窗口仍然不返回时**，另开一个终端执行：

  ```powershell
  .\stop.ps1
  ```

  会结束 `mitmdump`、本项目的 `python` 宿主以及所有 `aria2c` 进程，并检查 8900/8899 端口是否释放。

### 调试模式（显示全部流量）

需要排查是哪个请求、哪一步出问题时，用调试模式打印全部流量明细：

```powershell
.\start.ps1 -DebugMode
```

等价于 `config.yaml` 里设 `debug: true`，或临时 `$env:GITHUB_PROXY_DEBUG = "1"`。开启后每条流量都会输出请求行、客户端地址、SNI、是否命中目标域名、处理动作、最终请求头（注入后）、请求体摘要，以及响应状态码、响应头、响应体摘要；未解密隧道流量也会以 `[TCP 隧道]` 记录。`Authorization` / `Cookie` / `Set-Cookie` 等敏感头与 body 里的 Token 会自动打码，可安全贴出日志。

```text
2026-12-14 14:32:53 [DEBUG ] >>> GET https://api.github.com/octocat
          客户端：127.0.0.1:54117 | 进程：curl.exe (PID 48576)
          SNI：api.github.com | 命中目标域名：是
          处理动作：匿名请求，已注入 PAT（github_***3lFj）
          最终请求头：
            User-Agent: curl/8.16.0
            Accept: */*
            Authorization: Bearer github_***3lFj
          请求体：<空>
2026-12-14 14:32:54 [DEBUG ] <<< 200 OK | GET api.github.com/octocat
          响应头：
            Content-Type: application/octocat-stream
            X-RateLimit-Limit: 5000
          响应体： ⏎ MMM.  .MMM …
```

`进程：xxx.exe (PID n)` 由客户端源端口反查得到（依赖 `psutil`，见 `requirements.txt`），用来确认流量到底是哪个应用发出来的；若显示「未知」，通常是发起连接的进程已退出或权限不足（用管理员终端启动代理可提升识别率）。

请求/响应体超过 `debug_body_limit` 会截断；gzip/protobuf 等二进制内容只显示大小与前 32 字节 hex，避免日志膨胀。

## 三、配置下一层（上游）代理

当本机需要借助 Clash / V2RayN / 系统代理才能访问 GitHub 时，让 mitmproxy 处理完请求后再把流量交给下一层代理，形成「客户端 → mitmproxy → 上游代理 → 目标」链路。

三种配置方式，优先级从高到低：

```powershell
# 1) 命令行参数（临时生效）
.\start.ps1 -Upstream http://127.0.0.1:7890

# 2) 环境变量
$env:GITHUB_UPSTREAM_PROXY = "http://127.0.0.1:7890"
.\start.ps1
```

```yaml
# 3) config.yaml（长期生效）
upstream_proxy: "http://127.0.0.1:7890"
```

格式说明：

| 写法 | 说明 |
| --- | --- |
| `http://127.0.0.1:7890` | HTTP 代理（Clash 默认混合端口、V2RayN HTTP 端口） |
| `http://user:pass@10.0.0.2:3128` | 带 Basic 认证的上游代理 |
| `https://127.0.0.1:7891` | 上游本身是 HTTPS 代理时使用 |
| 留空 | 直连目标站点 |
| `127.0.0.1:7890` | 省略 scheme 时自动补 `http://` |

启动时会打印 `[*] 上游代理 : http://127.0.0.1:7890`，`proxy.log` 首行也会记录生效的上游地址；若上游地址指向本机监听端口，会触发自环检查并直接报错。

> 上游代理不负责解密：TLS 仍由 mitmproxy 与本机客户端之间完成，因此客户端依旧需要信任 `certs/` 下的 CA；上游是 Clash 这类隧道代理时它只看到一次 CONNECT。

## 四、Release 附件下载劫持（aria2 代理端下载 / 假进度 / 断点续传）

`download_addon.py` 接管 GitHub release 附件下载（默认匹配 `release-assets.githubusercontent.com`、`objects.githubusercontent.com`、`codeload.github.com`、`/releases/download/`）。

**架构**：客户端请求被改写到内置的本地文件服务，本地服务从 `download-cache/` 读取；缓存由 `aria2c` 在代理端下载/续传。

```
MaaEnd ──► mitmproxy:8900 ──(改写请求)──► 本地文件服务(127.0.0.1:随机端口)
                                              │ 读取并等待
                                              ▼
                                        download-cache/ ◄── aria2c（顺序写入、自动 Range 续传）
```

由此得到：

1. **上游抖动/断流不影响客户端**：客户端连接不中断，aria2 在代理侧自行重试续传，数据补齐后继续下发；
2. **代理支持断点续传**：客户端带 `Range` 时按缓存切片返回 `206` + `Content-Range`；
3. **假进度**：限速下发（`fake_rate_kbps`）或到指定百分比断流（`stall_at_percent`）；
4. **秒传**：同一文件再次下载直接命中本地缓存。

依赖 aria2（未安装时代理自动退化为普通透传）：

```powershell
winget install --id aria2.aria2 -e
```

配置（`config.yaml` 的 `download` 段）：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 是否接管附件下载 |
| `url_patterns` | release 域名 | 主机名或 URL 片段，任一命中即接管 |
| `cache_dir` | `download-cache` | 缓存目录（相对本目录） |
| `aria2_path` | `""` | aria2c 路径，留空自动在 PATH / winget 目录查找 |
| `aria2_max_tries` / `aria2_retry_wait` | `5` / `3` | 上游断流后的重试次数与间隔（秒） |
| `fake_rate_kbps` | `0` | 下发速率（KB/s），`0` = 不限速，`1024` = 1MB/s |
| `stall_at_percent` | `0` | 发到该百分比主动断开，`0` = 不中断 |
| `progress_log_step` | `10` | 进度日志步长（%） |

制造「下载到 70% 断流」并支持续传：

```yaml
download:
  fake_rate_kbps: 1024
  stall_at_percent: 70
```

实测（5MB 文件，上游前 3 次请求都在 30% 处强制断连）：

```
[ARIA2   ] xxx.bin 启动代理端下载（5.0MB，顺序写入+自动续传）
[WAIT    ] xxx.bin 等待代理端数据（已下发 1.0MB，已缓存 1.0MB/5.0MB）
[DONE    ] xxx.bin 已下发 5.0MB
```

结果：客户端 `HTTP=200`、md5 与源一致；上游侧 aria2 依次发出 `bytes=1572864-5242879`、`bytes=2673868-5242879` 完成续传；二次下载 0.05s 命中缓存；`Range: bytes=1000000-1999999` 返回 `206` 且分片 md5 正确。

> 本地服务依赖 `flow.server_conn.via = None` 绕过 upstream 模式直连本机；若将来 mitmproxy 改变该 API，需要同步调整。
>
> 客户端只能按「已收到字节 / Content-Length」算进度，所以「假进度」= 代理控制喂数据节奏；缓存命中时客户端拿到的仍是完整原始字节。
>
> `download-cache/` 会随下载增长（一个 316MB 包就是 316MB），可随时手动清理。

## 五、信任 mitmproxy CA 证书（HTTPS 必需）

首次启动会在 `certs/` 下生成证书。客户端不信任该 CA 会报 `SSL certificate problem` / `self signed certificate`。

证书由 `ensure_ca.py` 在缺失时预生成（`start.ps1` 与 WebUI 启动前都会调用），因此删掉 `certs/` 后重新生成的主体依旧固定，不会退回 mitmproxy 默认的 `O=mitmproxy`。

本项目的 CA Subject 固定为 `O=github-pat-proxy, CN=mitmproxy-github-pat-proxy`，与其它项目（如 Music-Cookie 的 `CN=mitmproxy-music-cookie`）的 mitmproxy CA 名称不同，可同时存在于系统根存储而不会互相覆盖或误删。

- **Windows 全局信任（管理员 PowerShell，推荐）**

  ```powershell
  certutil -addstore -f Root ".\certs\mitmproxy-ca-cert.cer"
  ```

- **仅当前用户（无需管理员）**

  ```powershell
  Import-Certificate -FilePath ".\certs\mitmproxy-ca-cert.cer" -CertStoreLocation Cert:\CurrentUser\Root
  ```

  实测：仅装 CurrentUser 时系统 curl（Schannel）仍可能报 `0x80096004 无法验证证书的签名`；装到 LocalMachine\Root 后恢复正常。建议直接用上面的 `certutil -addstore -f Root`。

- **curl（Windows 自带，Schannel）**：`--proxy http://127.0.0.1:8900 --ssl-no-revoke`
  两个坑：
  1. Schannel **忽略 `--cacert`**，只认 Windows 证书存储，所以必须先导入 CA；
  2. CA 没有 CRL/OCSP，Schannel 会报 `CRYPT_E_NO_REVOCATION_CHECK (0x80092012)`，加 `--ssl-no-revoke` 即可（或临时用 `-k` 放弃校验）。
- **git**：`git -c http.proxy=http://127.0.0.1:8900 -c http.sslCAInfo=certs/mitmproxy-ca-cert.pem ...`
- **Python requests**：`proxies={"https": "http://127.0.0.1:8900"}`，并设置 `REQUESTS_CA_BUNDLE` 指向 `certs/mitmproxy-ca-cert.pem`
- **Node.js**：`HTTPS_PROXY=http://127.0.0.1:8900`、`NODE_EXTRA_CA_CERTS=certs/mitmproxy-ca-cert.pem`

移除证书：`certutil -delstore Root "mitmproxy-github-pat-proxy"`（当前用户存储用 `certutil -delstore -user Root "mitmproxy-github-pat-proxy"`）。

## 六、使用示例

```powershell
# 匿名请求 -> 被注入 PAT
curl.exe -x http://127.0.0.1:8900 --ssl-no-revoke https://api.github.com/rate_limit

# 已带合法认证 -> 原样保留，不被覆盖
curl.exe -x http://127.0.0.1:8900 --ssl-no-revoke `
  -H "Authorization: token gho_other_token" https://api.github.com/user
```

日志输出示例（`proxy.log` / 控制台）：

```
2026-12-14 12:00:00 [INJECT] GET api.github.com/rate_limit 匿名请求，已注入 PAT（ghp_***abcd）
2026-12-14 12:00:00 [OK    ] GET api.github.com/rate_limit -> 200
2026-12-14 12:00:01 [KEEP  ] GET api.github.com/user 已携带合法认证，保持原样
2026-12-14 12:00:02 [SKIP  ] OPTIONS api.github.com/user 预检请求不注入
```

## 七、配置项说明（`config.yaml`）

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `pat` | —— | 已移除；PAT 从 `.env` 或环境变量 `GITHUB_PAT` 读取 |
| `auth_scheme` | `Bearer` | 注入时使用的方案，`Bearer` 或 `token` |
| `target_hosts` | `[api.github.com]` | 需要注入的域名列表，精确匹配 |
| `upstream_proxy` | `""` | 下一层（上游）代理，如 `http://127.0.0.1:7890`；留空为直连 |
| `inject_on_options` | `false` | 是否为 CORS 预检 `OPTIONS` 请求注入，默认关闭以免破坏浏览器流程 |
| `ensure_user_agent` | `true` | 请求缺少 `User-Agent` 时补齐（GitHub API 强制要求） |
| `user_agent` | `github-pat-proxy/1.0` | 补齐时使用的 UA |
| `log_file` | `proxy.log` | 日志文件名（相对本目录），留空则不写文件 |
| `console_log` | `true` | 是否同时输出到控制台 |
| `debug` | `false` | 调试模式，打印所有流量明细（含未命中目标域名的请求） |
| `debug_body_limit` | `2048` | 调试模式下请求/响应体最多打印的字节数 |

## 八、验证与排错

1. **确认注入生效**：浏览器打开 `https://api.github.com/rate_limit`（走代理时），匿名请求返回的 `limit` 为 60；注入 PAT 后应为 5000。
2. **确认认证未被覆盖**：带自有 Token 的请求，日志显示 `KEEP`，返回身份与自有 Token 一致。
3. **401 / 403**：日志会给出 `WARN` 提示，通常是 PAT 失效、过期或缺少 scope。
4. **`SSL: CERTIFICATE_VERIFY_FAILED`**：客户端未信任 `certs/mitmproxy-ca-cert.cer`，见第四节。
5. **curl 报 `0x80096004 无法验证证书的签名`**：证书只装在 CurrentUser 或尚未生效，改用管理员 `certutil -addstore -f Root`。
6. **curl 报 `0x80092012 CRYPT_E_NO_REVOCATION_CHECK`**：CA 无 CRL/OCSP，加 `--ssl-no-revoke`，或换用不校验证书的客户端。
7. **端口占用**：换用 `-Port 8081` 启动。
8. **上游代理连不上**：确认 Clash / V2RayN 已开启并允许「局域网连接」/混合端口；日志中的 `连接异常` 会写明目标地址。若上游本身也是 mitmproxy（自签证书），直接用 `mitmdump` 手动启动并追加 `--set ssl_insecure=true`。
9. **启动报「会形成代理自环」**：上游地址与监听端口相同，改端口或改上游。
10. **Ctrl+C 停不下来 / 端口一直被占用**：下载等待期间事件循环可能来不及处理中断，用 `.\stop.ps1` 强制清理；若仍占用，检查是否有其他程序监听该端口。
11. **不想影响 GitHub 网页/仓库推送**：本代理只改 `Authorization` 头，且仅对 `target_hosts` 生效；无需时停掉代理即可。

## 九、注意

- 本工具仅供本地开发调试使用，PAT 会在本机代理进程中明文存在，请勿在共享/公网环境部署。
- 关闭终端或 `Ctrl+C` 即停止代理；退出时会打印本次注入统计。

## 十、Docker 部署（可选）

容器内同时运行 WebUI 与代理：容器启动即同步拉起代理，`docker stop` 会一并停止代理。

```bash
cp .env.example .env      # 填写 GITHUB_PAT
docker compose up -d --build
```

- WebUI：<http://127.0.0.1:8910>，代理：`127.0.0.1:8900`
- 端口与绑定可调：`WEBUI_PORT` / `WEBUI_BIND` / `PROXY_PORT` / `PROXY_BIND`（默认只绑回环）
- 挂载：`./config.yaml`（只读）、`./certs`、`./download-cache`、`./logs`
- 代理日志：`./logs/proxy.log`；容器日志：`docker compose logs -f`
- 镜像内已安装 `aria2` 与 `curl`，下载劫持可用；容器启动参数带 `--local-direct`（内部回环直连），否则本地缓存这一跳会被转发到上游代理而失败
- 客户端信任容器生成的 CA：`certutil -addstore -f Root .\certs\mitmproxy-ca-cert.cer`

> 容器内的 `127.0.0.1` 指向容器自身。`config.yaml` 的 `upstream_proxy` 需要改成宿主机地址
> `http://host.docker.internal:11455`（Docker Desktop 可直接用；Linux 需在 compose 中加
> `extra_hosts: ["host.docker.internal:host-gateway"]`），或留空改为直连。

不依赖 Compose 时也可直接用标准 Docker 命令：

```bash
docker build -t github-pat-proxy .
docker run -d --name github-pat-proxy -p 127.0.0.1:8910:8910 -p 127.0.0.1:8900:8900 \
  -v "$PWD/config.yaml:/app/config.yaml:ro" -v "$PWD/certs:/app/certs" \
  -v "$PWD/download-cache:/app/download-cache" -v "$PWD/logs:/app/logs" \
  --env-file .env github-pat-proxy
```
