# Test tooling for .github/workflows/memory.yml: fails unless every trace of
# WinPmem's driver is gone, asked of Windows' own tools.
$ErrorActionPreference = 'Stop'
$left = @()
$left += Get-CimInstance Win32_SystemDriver | Where-Object { "$($_.Name) $($_.PathName)" -match 'pmem' } | ForEach-Object Name
$left += driverquery /v /fo csv | ConvertFrom-Csv | Where-Object { "$_" -match 'pmem' } | ForEach-Object { "$_" }
$left += Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services | Where-Object PSChildName -match 'pmem' | ForEach-Object Name
$left += Get-ChildItem "$env:SystemRoot\Temp", $env:TEMP -Filter '*pmem*' -Force | ForEach-Object FullName
try {
    [IO.File]::Open('\\.\pmem', 'Open', 'ReadWrite', 'ReadWrite').Dispose()
    $left += '\\.\pmem opens'
} catch {
    # "could not find file": anything else means there is a device
    $e = $_.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    if ($e -isnot [IO.FileNotFoundException]) { $left += "\\.\pmem: $($e.GetType().Name): $($e.Message)" }
}
if ($left) { $left; throw 'the driver left something behind' }
'no service, driver, device or file of WinPmem is left'
