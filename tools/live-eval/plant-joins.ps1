# Test tooling for .github/workflows/live-data.yml: starts programs whose event log, Prefetch,
# SRUM and Amcache records are known, one of them with a process ID that a program which has
# ended used before.
#   plant-joins.ps1 -Out <folder>            plants, writes <folder>\joins.json
#   plant-joins.ps1 -Out <folder> -Remove    stops the programs and puts every setting back
# Process auditing is on only while the programs start.
param([Parameter(Mandatory)][string]$Out, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$json = Join-Path $Out 'joins.json'
$policy = Join-Path $Out 'audit-policy.csv'
$settings = @(
    @{ key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; name = 'ProcessCreationIncludeCmdLine_Enabled'; value = 1 }
    @{ key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'; name = 'EnablePrefetcher'; value = 3 }
)

if ($Remove) {
    $p = Get-Content $json -Raw | ConvertFrom-Json
    # by process ID and start time: never another program that has the ID by now
    foreach ($x in $p.processes) {
        $q = Get-Process -Id $x.pid -ErrorAction SilentlyContinue
        if ($q -and $q.Path -eq $x.path) { Stop-Process -Id $x.pid -Force }
    }
    auditpol /restore /file:$policy | Out-Host
    foreach ($s in $p.before) {
        if ($null -ne $s.value) { Set-ItemProperty $s.key $s.name $s.value -Type DWord }
        elseif (Test-Path $s.key) { Remove-ItemProperty $s.key $s.name -ErrorAction SilentlyContinue }
        if (-not $s.had_key -and (Test-Path $s.key)) { Remove-Item $s.key }
    }
    if ($p.sysmain -and $p.sysmain -ne 'Running') { Stop-Service SysMain -Force -ErrorAction Continue }
    if ($p.sysmain_start) { Set-Service SysMain -StartupType $p.sysmain_start }
    Start-Sleep 2
    Remove-Item (Join-Path $Out 'bin') -Recurse -Force
    return
}

$bin = (New-Item -ItemType Directory -Force (Join-Path $Out 'bin')).FullName
$before = foreach ($s in $settings) {
    $had = Test-Path $s.key
    $v = if ($had) { (Get-ItemProperty $s.key).($s.name) }
    @{ key = $s.key; name = $s.name; had_key = $had; value = $v }
}
$sysmain = Get-Service SysMain -ErrorAction SilentlyContinue
$state = @{ before = @($before); sysmain = "$($sysmain.Status)"; sysmain_start = "$($sysmain.StartType)"; processes = @() }
auditpol /backup /file:$policy | Out-Host
$state | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 $json

# process creation (Security 4688) and termination, by GUID so that the display language does
# not matter
foreach ($g in '{0CCE922B-69AE-11D9-BED3-505054503030}', '{0CCE922C-69AE-11D9-BED3-505054503030}') {
    auditpol /set /subcategory:$g /success:enable | Out-Host
    if ($LASTEXITCODE) { throw "auditpol: $LASTEXITCODE" }
}
foreach ($s in $settings) {
    if (-not (Test-Path $s.key)) { New-Item $s.key | Out-Null }
    if ((Get-ItemProperty $s.key).($s.name) -ne $s.value) { Set-ItemProperty $s.key $s.name $s.value -Type DWord }
}
# servers have no running SysMain, and without it nothing writes Prefetch files
if ($sysmain -and $sysmain.Status -ne 'Running') {
    try { Set-Service SysMain -StartupType Automatic; Start-Service SysMain; Start-Sleep 5 } catch { Write-Host "SysMain: $_" }
}

Copy-Item "$env:SystemRoot\System32\PING.EXE" "$bin\fcat-long.exe"
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$bin\fcat-other.exe"
Copy-Item "$env:SystemRoot\System32\whoami.exe" "$bin\fcat-short.exe"
function Start-Long($name) {
    $p = Start-Process "$bin\$name" '-n 36000 127.0.0.1' -PassThru -WindowStyle Hidden
    @{ pid = $p.Id; path = "$bin\$name"; name = $name; start_utc = $p.StartTime.ToUniversalTime().ToString('o') }
}
# the same program twice: each process has its own creation event
$state.processes += Start-Long 'fcat-long.exe'
Start-Sleep 12
$state.processes += Start-Long 'fcat-long.exe'
$state.processes[0].role = 'first'; $state.processes[1].role = 'second'

# Windows gives freed process IDs out again: start and end a program until another gets one of
# the IDs it had
$ended = @{}
for ($round = 0; $round -lt 60 -and $state.processes.Count -lt 3; $round++) {
    for ($i = 0; $i -lt 25; $i++) {
        $p = Start-Process "$bin\fcat-short.exe" -PassThru -WindowStyle Hidden
        $ended[$p.Id] = $p.StartTime.ToUniversalTime().ToString('o')
        $p.WaitForExit(); $p.Dispose()
    }
    $q = Start-Long 'fcat-other.exe'
    if ($ended.ContainsKey($q.pid)) {
        $q.role = 'reused'; $q.earlier_path = "$bin\fcat-short.exe"; $q.earlier_start_utc = $ended[$q.pid]
        $state.processes += $q
    } else { Stop-Process -Id $q.pid -Force }
}
# back to the machine's own audit policy at once: on a busy PC the extra events would push
# older ones out of the Security log
Start-Sleep 2
auditpol /restore /file:$policy | Out-Host
if ($LASTEXITCODE) { throw "auditpol /restore: $LASTEXITCODE" }
if ($state.processes.Count -lt 3) { throw 'no process ID was given out again' }
# a Prefetch file is written about ten seconds after a program starts
Start-Sleep 15
$state.ready_utc = [DateTime]::UtcNow.ToString('o')
$state | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 $json
$state.processes | ForEach-Object { "$($_.role): $($_.name) $($_.pid) $($_.start_utc)" }
