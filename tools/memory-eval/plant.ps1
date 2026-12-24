# Test tooling for .github/workflows/memory.yml: starts processes for
# pounce's rules to pick, and ends them again.
#   plant.ps1 -Out <folder>            starts them, writes <folder>\planted.json
#   plant.ps1 -Out <folder> -Remove    ends what planted.json names
param([Parameter(Mandatory)][string]$Out, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$json = Join-Path $Out 'planted.json'
$dir = Join-Path $env:LOCALAPPDATA 'fcat-planted'

if ($Remove) {
    $p = Get-Content $json -Raw | ConvertFrom-Json
    foreach ($id in $p.marker_pid, $p.gone_pid, $p.connected_pid, $p.pages_pid) {
        Stop-Process -Id $id -Force -ErrorAction Continue
    }
    Start-Sleep 1
    Remove-Item $dir -Recurse -Force
    return
}

New-Item -ItemType Directory -Force $Out, $dir | Out-Null

function Wait-File($path) {
    for ($i = 0; $i -lt 120 -and -not (Test-Path $path); $i++) { Start-Sleep -Milliseconds 500 }
    # ToString: Windows PowerShell 5.1 writes what Get-Content gives into JSON
    # as an object, not as a string
    (Get-Content $path -Raw).ToString()
}

# an unsigned program in a user's folder, holding the marker
$marker = Join-Path $dir 'fcat-marker.exe'
& "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo "/out:$marker" "$PSScriptRoot\marker.cs"
if ($LASTEXITCODE) { throw 'csc failed' }
$text = Join-Path $Out 'marker.txt'
$m = Start-Process $marker -ArgumentList "`"$text`"" -PassThru -WindowStyle Hidden
$text = Wait-File $text
$at = [long](Wait-File (Join-Path $Out 'marker.txt.at'))

# a program that is gone while it runs: Windows refuses to delete the last
# name of a running program. Windows Server 2025 lets one of two go, Windows
# 10 does not: gone_deleted says so, and check.py decides what that means
$gone = Join-Path $dir 'fcat-gone.exe'
Copy-Item $marker (Join-Path $dir 'other-name.bin')
New-Item -ItemType HardLink -Path $gone -Target (Join-Path $dir 'other-name.bin') | Out-Null
$goneText = Join-Path $Out 'gone.txt'
$g = Start-Process $gone -ArgumentList "`"$goneText`"" -PassThru -WindowStyle Hidden
$goneText = Wait-File $goneText
Remove-Item $gone -Force -ErrorAction Continue

# Windows PowerShell, connected to a public address
$ready = Join-Path $Out 'connected.txt'
$code = "`$c = [Net.Sockets.TcpClient]::new('github.com', 443); Set-Content '$ready' `$c.Client.RemoteEndPoint; Start-Sleep 7200"
$c = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -PassThru -WindowStyle Hidden `
    -ArgumentList '-NoProfile', '-Command', $code
$address = (Wait-File $ready).Trim()

# 2 GB of numbered pages. Not in a folder of the user's, or pounce would pick
# the process for a dump
$pages = Join-Path $Out 'fcat-pages.exe'
& "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 "/out:$pages" "$PSScriptRoot\pages.cs"
if ($LASTEXITCODE) { throw 'csc failed' }
$numbered = Join-Path $Out 'pages.txt'
$n = Start-Process $pages -ArgumentList "`"$numbered`"", 2048 -PassThru -WindowStyle Hidden
$seed, $first, $size = (Wait-File $numbered).Split(' ')

[ordered]@{
    marker_pid = $m.Id; marker = $text; marker_at = $at; gone_pid = $g.Id; gone = $goneText
    gone_deleted = -not (Test-Path $gone)
    connected_pid = $c.Id; address = $address
    pages_pid = $n.Id; pages_seed = [long]$seed; pages_at = [long]$first; pages_size = [long]$size
} | ConvertTo-Json | Set-Content -Encoding UTF8 $json
Get-Content $json
