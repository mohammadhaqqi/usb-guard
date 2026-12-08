# USB Guard - Copyright (c) 2026 mohammadhaqqi - MIT License
# Builds USBGuard.exe with the C# compiler included in .NET Framework 4.x (no downloads needed).
param([switch]$TestBuild)
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$root = Split-Path $src -Parent
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$csc = Join-Path $fw 'csc.exe'
$icon = Join-Path $src 'USBGuard.ico'
if (-not (Test-Path $icon)) { & (Join-Path $src 'make-icon.ps1') -Out $icon }

$manifest = Join-Path $src 'app.manifest'
$out = Join-Path $root 'USBGuard.exe'
if ($TestBuild) {
    # Same program without the "run as administrator" request, used only for automated testing.
    $manifest = Join-Path $env:TEMP 'usbguard-test.manifest'
    (Get-Content (Join-Path $src 'app.manifest') -Raw).Replace('requireAdministrator', 'asInvoker') | Set-Content $manifest -Encoding UTF8
    $out = Join-Path $env:TEMP 'USBGuard-test.exe'
}

& $csc /nologo /codepage:65001 /target:winexe /optimize+ /platform:anycpu "/out:$out" "/win32icon:$icon" "/win32manifest:$manifest" `
    /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Management.dll `
    (Join-Path $src 'USBGuard.cs')
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
Write-Output "Built $out"
