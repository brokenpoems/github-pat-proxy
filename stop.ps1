#Requires -Version 5.1
<#
.SYNOPSIS
    停止 GitHub PAT 注入代理，并清理其 aria2 下载子进程。

.DESCRIPTION
    当控制台里 Ctrl+C 无响应（例如正在等待代理端下载数据）时，
    在另一个终端运行本脚本即可强制结束代理与其子进程。

.EXAMPLE
    .\stop.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$killed = @()

# 1) aria2 下载子进程
foreach ($p in Get-Process aria2c) {
    $killed += "aria2c($($p.Id))"
    Stop-Process -Id $p.Id -Force
}

# 2) mitmdump 启动器与真正的 python 宿主
foreach ($p in Get-Process mitmdump) {
    $killed += "mitmdump($($p.Id))"
    Stop-Process -Id $p.Id -Force
}
foreach ($proc in Get-CimInstance Win32_Process -Filter "Name='python.exe'") {
    if ($proc.CommandLine -and $proc.CommandLine -like "*github-pat-proxy*") {
        $killed += "python($($proc.ProcessId))"
        Stop-Process -Id $proc.ProcessId -Force
    }
}

# 3) 确认监听端口是否已释放
Start-Sleep -Milliseconds 500
$listening = @()
foreach ($port in 8900, 8899) {
    $conn = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($conn) { $listening += $port }
}

if ($killed.Count -gt 0) {
    Write-Host ("[+] 已停止：" + ($killed -join ", ")) -ForegroundColor Green
} else {
    Write-Host "[*] 没有正在运行的代理进程" -ForegroundColor Yellow
}
if ($listening.Count -gt 0) {
    Write-Host ("[!] 端口仍被占用：" + ($listening -join ", ") + "，可能被其他程序使用") -ForegroundColor Red
} else {
    Write-Host "[*] 代理端口已释放" -ForegroundColor Green
}
