<#
.SYNOPSIS
    Launch enspMCP as an elevated (Administrator) local HTTP/SSE MCP server on Windows.

.DESCRIPTION
    Triggers a standard Windows UAC elevation prompt once, then runs `ensp-mcp`
    bound strictly to localhost (127.0.0.1) so your AI/MCP client can remain
    non-elevated (preserving drag-and-drop and auto-updates) while still having
    full permission to open eNSP topologies and start/stop devices.

.EXAMPLE
    .\scripts\start-admin.ps1
    .\scripts\start-admin.ps1 -Port 8765 -Transport streamable-http
    .\scripts\start-admin.ps1 -Port 8765 -Transport sse
#>

[CmdletBinding()]
param(
    [ValidateSet("streamable-http", "sse")]
    [string]$Transport = "streamable-http",

    [string]$HostAddress = "127.0.0.1",

    [ValidateRange(1, 65535)]
    [int]$Port = 8765,

    [string]$UvExe = "",

    [string]$StateDir = "",

    [string]$EnspHome = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path

function Resolve-UvExecutable {
    param([string]$Hint)
    if ($Hint -and (Test-Path -LiteralPath $Hint)) {
        return $Hint
    }
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $candidates = @(
        (Join-Path $env:USERPROFILE ".local\bin\uv.exe"),
        (Join-Path $env:USERPROFILE ".cargo\bin\uv.exe"),
        (Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\uv.exe")
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            return $c
        }
    }
    return ""
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$ResolvedUv = Resolve-UvExecutable -Hint $UvExe
if (-not $ResolvedUv) {
    Write-Error "Cannot locate 'uv.exe'. Install uv (https://docs.astral.sh/uv/) or pass -UvExe <path>."
    exit 1
}

if (-not $StateDir) {
    if ($env:ENSP_MCP_STATE_DIR) {
        $StateDir = $env:ENSP_MCP_STATE_DIR
    } else {
        $StateDir = Join-Path $env:USERPROFILE ".ensp_mcp"
    }
}
$StateDir = $StateDir.TrimEnd('\')

if (-not $EnspHome -and $env:ENSP_HOME) {
    $EnspHome = $env:ENSP_HOME
}
if ($EnspHome) {
    $EnspHome = $EnspHome.TrimEnd('\')
}

if (-not (Test-IsAdministrator)) {
    Write-Host "[ensp-mcp] Requesting Windows Administrator elevation (UAC)..." -ForegroundColor Cyan
    $shellExe = if (Get-Command pwsh -ErrorAction SilentlyContinue) { "pwsh.exe" } else { "powershell.exe" }
    $argList = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-NoExit",
        "-File", "`"$PSCommandPath`"",
        "-Transport", $Transport,
        "-HostAddress", $HostAddress,
        "-Port", $Port,
        "-UvExe", "`"$ResolvedUv`"",
        "-StateDir", "`"$StateDir`""
    )
    if ($EnspHome) {
        $argList += @("-EnspHome", "`"$EnspHome`"")
    }
    try {
        Start-Process -FilePath $shellExe -Verb RunAs -ArgumentList $argList
    } catch {
        Write-Error "UAC elevation was cancelled or failed: $_"
        exit 1
    }
    exit 0
}

$endpointPath = if ($Transport -eq "sse") { "/sse" } else { "/mcp" }
$hostForUrl = if ($HostAddress -match ":" -and -not $HostAddress.StartsWith("[")) { "[$HostAddress]" } else { $HostAddress }
$endpointUrl = "http://${hostForUrl}:${Port}${endpointPath}"

$Host.UI.RawUI.WindowTitle = "enspMCP Admin Server ($endpointUrl)"
$env:ENSP_MCP_STATE_DIR = $StateDir
if ($EnspHome) {
    $env:ENSP_HOME = $EnspHome
}

Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Huawei eNSP MCP Server (Administrator Mode)" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  URL       : $endpointUrl"
Write-Host "  Transport : $Transport"
Write-Host "  Repo      : $RepoRoot"
Write-Host "  State Dir : $StateDir"
Write-Host "  Press Ctrl+C to stop the server."
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""

Set-Location -LiteralPath $RepoRoot
& $ResolvedUv run ensp-mcp --transport $Transport --host $HostAddress --port $Port
