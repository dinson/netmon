# Starts the netmon capture agent in an elevated (Administrator) PowerShell window.
# Windows will show its UAC prompt: nothing runs elevated without your approval.
#
#   powershell -ExecutionPolicy Bypass -File scripts\start-capture-agent.ps1 [-Exe .\netmon.exe] [-Data <dir>]
#
# The agent only opens raw sockets and forwards the packets to the (unprivileged) netmon over a
# local socket protected by a token that only your Windows account can read.
param(
  [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'netmon.exe'),
  [string]$Data = ''
)
$Exe = (Resolve-Path $Exe).Path
$argList = @('capture-agent')
if ($Data) { $argList += @('--data', (Resolve-Path $Data).Path) }
$cmd = "& '$Exe' $($argList -join ' '); Read-Host 'Capture agent stopped. Press Enter to close'"
Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-Command', $cmd)
