#Requires -Version 5.1
<#
.SYNOPSIS
    一键安装 GitHub PAT 注入代理的运行环境。

.DESCRIPTION
    检查 Python，创建 .venv 并安装 requirements.txt 依赖，生成 mitmproxy CA 证书，
    检查 .env 配置，并在缺失时尝试通过 winget 安装 aria2。
    所有步骤均可重复执行，已满足的步骤会自动跳过。

.PARAMETER RecreateVenv
    删除已有 .venv 后重新创建并安装依赖。

.PARAMETER Reinstall
    仅在已有 .venv 中重新安装 requirements.txt 依赖。

.PARAMETER SkipAria2
    跳过 aria2 检查与自动安装（下载劫持将退化为透传）。

.EXAMPLE
    .\install.ps1
    .\install.ps1 -RecreateVenv
#>
[CmdletBinding()]
param(
    [switch]$RecreateVenv,
    [switch]$Reinstall,
    [switch]$SkipAria2
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$minMajor = 3
$minMinor = 12

function Write-Step([string]$msg) {
    Write-Host "[*] $msg" -ForegroundColor Cyan
}

function Write-Ok([string]$msg) {
    Write-Host "[+] $msg" -ForegroundColor Green
}

function Write-Warn([string]$msg) {
    Write-Host "[!] $msg" -ForegroundColor Yellow
}

function Get-PythonVersion([string]$exe, [string[]]$prefix) {
    try {
        $out = (& $exe @prefix --version 2>&1 | Out-String).Trim()
    } catch {
        return $null
    }
    if ($out -match 'Python\s+(\d+)\.(\d+)(?:\.(\d+))?') {
        $ver = [version]("{0}.{1}.{2}" -f $Matches[1], $Matches[2], $(if ($Matches[3]) { $Matches[3] } else { 0 }))
        return [pscustomobject]@{ Version = $ver; Text = $out }
    }
    return $null
}

# ---------------------------------------------------------------- 1. Python
Write-Step "检查 Python（需要 $minMajor.$minMinor+）..."
$candidates = @(
    @{ Exe = "python"; Prefix = @() },
    @{ Exe = "py";     Prefix = @("-3.12") },
    @{ Exe = "py";     Prefix = @("-3") }
)
$pythonExe = $null
$pythonPrefix = @()
foreach ($c in $candidates) {
    if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
    $info = Get-PythonVersion $c.Exe $c.Prefix
    if ($null -eq $info) { continue }
    if ($info.Version.Major -gt $minMajor -or ($info.Version.Major -eq $minMajor -and $info.Version.Minor -ge $minMinor)) {
        $pythonExe = $c.Exe
        $pythonPrefix = $c.Prefix
        Write-Ok "使用 $($c.Exe) $($c.Prefix -join ' ') : $($info.Text)"
        break
    }
    Write-Warn "$($c.Exe) $($c.Prefix -join ' ') 版本为 $($info.Text)，低于要求"
}
if ($null -eq $pythonExe) {
    throw "未找到 Python $minMajor.$minMinor+，请先安装：https://www.python.org/downloads/"
}

# ---------------------------------------------------------------- 2. 虚拟环境与依赖
$venvDir = Join-Path $root ".venv"
$venvPython = Join-Path $venvDir "Scripts\python.exe"
$mitmdump = Join-Path $venvDir "Scripts\mitmdump.exe"

if ($RecreateVenv -and (Test-Path $venvDir)) {
    Write-Step "删除已有 .venv ..."
    Remove-Item $venvDir -Recurse -Force
}

$needInstall = $false
if (-not (Test-Path $venvPython)) {
    Write-Step "创建虚拟环境 .venv ..."
    & $pythonExe @pythonPrefix -m venv $venvDir
    if ($LASTEXITCODE -ne 0) { throw "创建虚拟环境失败" }
    $needInstall = $true
    Write-Ok "虚拟环境已创建"
} elseif (-not (Test-Path $mitmdump)) {
    Write-Warn ".venv 已存在但缺少 mitmdump，将补装依赖"
    $needInstall = $true
} else {
    Write-Ok ".venv 已存在"
}

if ($Reinstall) { $needInstall = $true }

if ($needInstall) {
    Write-Step "安装 Python 依赖（requirements.txt）..."
    # 不在这里升级 pip：Windows 下 pip 自升级会锁文件失败并残留 ~ip 目录
    & $venvPython -m pip install -r (Join-Path $root "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "安装依赖失败，请检查网络或 pip 源（可设置 PIP_INDEX_URL 后重试）" }
    Write-Ok "依赖安装完成"
} else {
    Write-Ok "依赖已就绪（如需重装使用 -Reinstall）"
}

# 依赖自检
& $venvPython -c "import mitmproxy, psutil"
if ($LASTEXITCODE -ne 0) { throw "依赖自检失败：mitmproxy / psutil 未正确安装" }
Write-Ok "依赖自检通过（mitmproxy、psutil）"

# ---------------------------------------------------------------- 3. CA 证书
$certDir = Join-Path $root "certs"
if (-not (Test-Path $certDir)) {
    New-Item -ItemType Directory -Path $certDir | Out-Null
}
Write-Step "检查 / 生成 mitmproxy CA 证书..."
& $venvPython (Join-Path $root "ensure_ca.py")
if ($LASTEXITCODE -ne 0) { throw "生成 CA 证书失败" }
$caCer = Join-Path $certDir "mitmproxy-ca-cert.cer"
if (Test-Path $caCer) {
    Write-Ok "CA 证书：$caCer"
} else {
    Write-Warn "未找到 $caCer，将在首次启动时生成"
}

# ---------------------------------------------------------------- 4. .env 配置
$envFile = Join-Path $root ".env"
$envExample = Join-Path $root ".env.example"
if (-not (Test-Path $envFile)) {
    if (Test-Path $envExample) {
        Copy-Item $envExample $envFile
        Write-Warn "已从 .env.example 复制生成 .env，请填写 GITHUB_PAT 后再启动"
    } else {
        Write-Warn "未找到 .env，请手动创建并填写 GITHUB_PAT"
    }
} else {
    $patLine = Select-String -Path $envFile -Pattern '^\s*GITHUB_PAT\s*=' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $patLine) {
        Write-Warn ".env 中未找到 GITHUB_PAT，请补全"
    } elseif ($patLine.Line -match 'xxx|your_|<token>') {
        Write-Warn ".env 中的 GITHUB_PAT 仍是占位值，请替换为真实 Token"
    } else {
        Write-Ok ".env 已配置 GITHUB_PAT"
    }
}

# ---------------------------------------------------------------- 5. aria2 / curl
if (-not $SkipAria2) {
    Write-Step "检查 aria2（下载劫持引擎）..."
    $aria2 = Get-Command aria2c -ErrorAction SilentlyContinue
    if ($aria2) {
        Write-Ok "已找到 aria2c：$($aria2.Source)"
    } else {
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if ($winget) {
            Write-Step "未找到 aria2c，尝试通过 winget 安装..."
            & winget install --id aria2.aria2 -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
            if ($LASTEXITCODE -eq 0) {
                Write-Ok "aria2 安装完成（若当前终端仍找不到，重新打开终端即可）"
            } else {
                Write-Warn "aria2 安装失败（退出码 $LASTEXITCODE），不影响基本代理功能，下载劫持将退化为透传"
            }
        } else {
            Write-Warn "未找到 aria2c 且无 winget，可手动安装后重跑：winget install --id aria2.aria2 -e"
        }
    }
} else {
    Write-Warn "已跳过 aria2 检查"
}

$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if ($curl) {
    Write-Ok "已找到 curl.exe：$($curl.Source)"
} else {
    Write-Warn "未找到 curl.exe，下载前的探测会失败（Windows 10+ 默认自带 System32\\curl.exe）"
}

# ---------------------------------------------------------------- 6. 完成
Write-Host ""
Write-Ok "安装完成"
Write-Host "    启动代理 : .\start.ps1（或双击 start.bat）" -ForegroundColor Gray
Write-Host "    启动 WebUI: .\webui.bat（http://127.0.0.1:8910）" -ForegroundColor Gray
Write-Host "    信任 CA   : certutil -addstore -f Root `"$caCer`"（管理员）" -ForegroundColor Gray
