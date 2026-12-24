# Test tooling for .github/workflows/memory.yml: fails unless every trace of
# WinPmem's driver is gone, asked of Windows' own tools.
#   driver-gone.ps1 -Before <file>            notes the drivers there are
#   driver-gone.ps1 -Before <file> -Compare   and fails on any new one
# Windows has a pmem.sys and a PNPMEM of its own, so names alone do not tell.
param([Parameter(Mandatory)][string]$Before, [switch]$Compare)
$ErrorActionPreference = 'Stop'

$now = @(
    Get-CimInstance Win32_SystemDriver | ForEach-Object { "WMI: $($_.Name) $($_.PathName)" }
    driverquery /fo csv | ConvertFrom-Csv | ForEach-Object { "driverquery: $($_.'Module Name')" }
    Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services | ForEach-Object { "registry: $($_.PSChildName)" }
    Get-ChildItem $env:SystemRoot, "$env:SystemRoot\Temp", $env:TEMP -Filter '*.sys' -Force | ForEach-Object { "file: $($_.FullName)" }
)
if ($now.Count -lt 300) { throw "only $($now.Count) drivers and services listed" }
if (-not $Compare) {
    $now | Set-Content -Encoding UTF8 $Before
    return
}

$known = Get-Content $Before
$new = @($now | Where-Object { $_ -notin $known })
"new since before: $($new.Count)"
$new
# a service of Windows may come and go in the meantime; a driver of this
# name, wherever it is listed, may not
$left = @($new | Where-Object { $_ -match 'pmem|^file:|^WMI:|^driverquery:' })
try {
    [IO.File]::Open('\\.\pmem', 'Open', 'ReadWrite', 'ReadWrite').Dispose()
    $left += '\\.\pmem opens'
} catch {
    # "could not find file": anything else means there is a device
    $e = $_.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    if ($e -isnot [IO.FileNotFoundException]) { $left += "\\.\pmem: $($e.GetType().Name): $($e.Message)" }
}
if ($left) { throw "the driver left something behind: $($left -join '; ')" }
'no service, driver, device or file of WinPmem is left'
