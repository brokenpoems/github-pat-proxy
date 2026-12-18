#Requires -Version 5.1
<#
.SYNOPSIS
    启动 GitHub PAT 注入代理（mitmproxy）。

.DESCRIPTION
    首次运行时自动创建 .venv 虚拟环境并安装 mitmproxy 依赖。
    代理会把 api.github.com 上未携带有效认证的请求自动补上 GitHub PAT，
    已携带合法 Authorization 的请求原样放行。

.PARAMETER ListenAddress
    代理监听地址，默认 127.0.0.1（仅本机可用）。需要在局域网内使用时改为 0.0.0.0。

.PARAMETER Port
    代理监听端口，默认 8900（8080 常被本地代理软件占用）。

.PARAMETER Upstream
    上游（下一层）代理地址，例如 http://127.0.0.1:7890。
    不传时依次读取环境变量 GITHUB_UPSTREAM_PROXY、config.yaml 的 upstream_proxy；
    全部为空则直连目标站点。

.PARAMETER DebugMode
    调试模式：打印所有经过代理的流量明细（含未命中目标域名的请求），
    敏感头与 Token 自动打码。等价于 config.yaml 中 debug: true。

.EXAMPLE
    .\start.ps1
    .\start.ps1 -Port 8081
    .\start.ps1 -Upstream http://127.0.0.1:7890
    .\start.ps1 -DebugMode
    .\start.ps1 -ListenAddress 0.0.0.0 -Port 8900
#>
[CmdletBinding()]
param(
    [string]$ListenAddress = "127.0.0.1",
    [int]$Port = 8900,
    [string]$Upstream = "",
    [switch]$DebugMode
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$venvPython = Join-Path $root ".venv\Scripts\python.exe"
$mitmdump = Join-Path $root ".venv\Scripts\mitmdump.exe"
$configPath = Join-Path $root "config.yaml"

function Get-ConfigValue([string]$key) {
    if (-not (Test-Path $venvPython)) { return "" }
    if (-not (Test-Path $configPath)) { return "" }
    # 通过环境变量传参，避免 PowerShell 5.1 在给 python -c 传参时破坏引号
    $env:GHPP_CONFIG_PATH = $configPath
    $env:GHPP_CONFIG_KEY = $key
    $py = @'
import os
from pathlib import Path
from ruamel.yaml import YAML
try:
    cfg = YAML(typ='safe').load(Path(os.environ['GHPP_CONFIG_PATH']).read_text(encoding='utf-8')) or {}
except Exception:
    cfg = {}
value = cfg.get(os.environ['GHPP_CONFIG_KEY']) or ''
print(str(value).strip())
'@
    return (& $venvPython -c $py | Out-String).Trim()
}

if (-not (Test-Path $venvPython)) {
    Write-Host "[*] 未检测到 .venv，正在创建虚拟环境..." -ForegroundColor Cyan
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) {
        throw "创建虚拟环境失败，请确认已安装 Python 3.12+ 并已加入 PATH"
    }
    & $venvPython -m pip install --upgrade pip
    & $venvPython -m pip install -r (Join-Path $root "requirements.txt")
    if ($LASTEXITCODE -ne 0) {
        throw "安装 mitmproxy 失败，请检查网络或 pip 源"
    }
}

$certDir = Join-Path $root "certs"
if (-not (Test-Path $certDir)) {
    New-Item -ItemType Directory -Path $certDir | Out-Null
}

# 证书缺失时预生成自定义主体（O=github-pat-proxy, CN=mitmproxy-github-pat-proxy），
# 避免 mitmproxy 自动生成默认主体的 CA
& $venvPython (Join-Path $root "ensure_ca.py") | Out-Null

# 解析上游代理：命令行 > 环境变量 > config.yaml
$upstreamValue = $Upstream.Trim()
if ([string]::IsNullOrWhiteSpace($upstreamValue)) { $upstreamValue = ($env:GITHUB_UPSTREAM_PROXY + "").Trim() }
if ([string]::IsNullOrWhiteSpace($upstreamValue)) { $upstreamValue = Get-ConfigValue "upstream_proxy" }

if (-not [string]::IsNullOrWhiteSpace($upstreamValue)) {
    if ($upstreamValue -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $upstreamValue = "http://$upstreamValue" }
    # 防止代理链路指向自身造成死循环
    $probe = $upstreamValue -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', '' -replace '^.*@', '' -replace '/.*$', ''
    $probeHost, $probePort = ($probe -split ':', 2)
    $localHosts = @("127.0.0.1", "localhost", "::1", "0.0.0.0", $ListenAddress)
    if (($localHosts -contains $probeHost) -and ($probePort -eq "$Port")) {
        throw "上游代理 $upstreamValue 与本地监听端口 $Port 相同，会形成代理自环，请修改上游地址或监听端口"
    }
    $env:GITHUB_UPSTREAM_PROXY = $upstreamValue
}

# 调试模式：命令行开关 > 环境变量 > config.yaml
$trueWords = @("1", "true", "yes", "on")
$falseWords = @("0", "false", "no", "off")
if ($DebugMode.IsPresent) {
    $debugEnabled = $true
    $env:GITHUB_PROXY_DEBUG = "1"
} else {
    $envDebug = ($env:GITHUB_PROXY_DEBUG + "").Trim().ToLower()
    if ($envDebug -in $trueWords) {
        $debugEnabled = $true
    } elseif ($envDebug -in $falseWords) {
        $debugEnabled = $false
    } else {
        $debugEnabled = ((Get-ConfigValue "debug").ToLower() -in $trueWords)
    }
}

$mitmArgs = @(
    "-s", (Join-Path $root "github_pat_addon.py"),
    "-s", (Join-Path $root "download_addon.py"),
    "--listen-host", $ListenAddress,
    "--listen-port", "$Port",
    "--set", "confdir=$certDir",
    "--set", "flow_detail=1"
)
if ([string]::IsNullOrWhiteSpace($upstreamValue)) {
    $mitmArgs += @("--mode", "regular")
} else {
    $mitmArgs += @("--mode", "upstream:$upstreamValue")
}

Write-Host "[*] 代理地址 : http://${ListenAddress}:${Port}" -ForegroundColor Cyan
if ([string]::IsNullOrWhiteSpace($upstreamValue)) {
    Write-Host "[*] 上游代理 : 直连（未配置下一层代理）" -ForegroundColor Cyan
} else {
    Write-Host "[*] 上游代理 : $upstreamValue" -ForegroundColor Cyan
}
if ($debugEnabled) {
    Write-Host "[*] 调试模式 : 开（打印全部流量明细，敏感信息已打码）" -ForegroundColor Yellow
} else {
    Write-Host "[*] 调试模式 : 关（.\start.ps1 -DebugMode 可开启全量流量输出）" -ForegroundColor Cyan
}
Write-Host "[*] CA 证书  : $certDir\mitmproxy-ca-cert.cer（首次启动后生成，客户端需信任该证书）" -ForegroundColor Cyan
Write-Host "[*] 日志文件 : $root\proxy.log" -ForegroundColor Cyan
Write-Host "[*] 停止代理 : Ctrl+C（若卡住，另开终端运行 .\stop.ps1）" -ForegroundColor Cyan
Write-Host ""

try {
    & $mitmdump @mitmArgs
} finally {
    # Ctrl+C 或异常退出后强制收尾：避免 mitmdump / aria2 残留占用端口
    Write-Host "[*] 正在清理代理进程..." -ForegroundColor Yellow
    Get-Process mitmdump -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Get-Process aria2c -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Write-Host "[*] 已停止" -ForegroundColor Green
}
