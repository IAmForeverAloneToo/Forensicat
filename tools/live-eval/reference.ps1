# Test tooling: the lists pounce takes, as PowerShell's own cmdlets give them,
# in one JSON file. compare.py compares the two.
param([Parameter(Mandatory)][string]$Out, [switch]$Full)
$ErrorActionPreference = 'Stop'
$r = [ordered]@{}
function Utc($d) { if ($d) { $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffff') + 'Z' } }

$r.processes = @(Get-CimInstance Win32_Process | ForEach-Object {
    $o = if ($Full) { try { (Invoke-CimMethod $_ -MethodName GetOwnerSid -ErrorAction Stop).Sid } catch {} }
    [ordered]@{ pid = $_.ProcessId; name = $_.Name; ppid = $_.ParentProcessId; start = Utc $_.CreationDate
        path = $_.ExecutablePath; command_line = $_.CommandLine; session = $_.SessionId; sid = $o } })
$r.tcp = @(Get-NetTCPConnection | ForEach-Object { [ordered]@{
    la = $_.LocalAddress; lp = $_.LocalPort; ra = $_.RemoteAddress; rp = $_.RemotePort; state = "$($_.State)"
    pid = $_.OwningProcess; created = Utc $_.CreationTime } })
$r.udp = @(Get-NetUDPEndpoint | ForEach-Object { [ordered]@{
    la = $_.LocalAddress; lp = $_.LocalPort; pid = $_.OwningProcess; created = Utc $_.CreationTime } })
# a second opinion: Get-NetTCPConnection gives a port that is open on IPv4 and
# IPv6 once, as ::, and Win32_Service has no per-user service, only the copies
$r.netstat = @(netstat.exe -ano -p TCP | ForEach-Object { if ($_ -match '^\s*TCP\s+(\S+):(\d+)\s+\S+:0\s+LISTENING\s+(\d+)\s*$') {
    [ordered]@{ la = $Matches[1]; lp = [int]$Matches[2]; pid = [int]$Matches[3] } } })
$r.service_keys = @(Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services | ForEach-Object { $t = $_.GetValue('Type')
    if ($null -ne $t) { [ordered]@{ name = $_.PSChildName; type = $t; start = $_.GetValue('Start') } } })
$r.pipes = @([IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_.Substring(9) })
$r.services = @(@(Get-CimInstance Win32_Service) + @(Get-CimInstance Win32_SystemDriver) | ForEach-Object { [ordered]@{
    name = $_.Name; display = $_.DisplayName; description = $_.Description; command = $_.PathName; start = $_.StartMode
    state = $_.State; pid = $_.ProcessId; account = $_.StartName; type = $_.ServiceType; delayed = $_.DelayedAutoStart
    driver = ($_.CimClass.CimClassName -eq 'Win32_SystemDriver') } })

$r.modules = @(Get-Process | ForEach-Object { $p = $_
    try { $_.Modules | ForEach-Object { [ordered]@{ pid = $p.Id; path = $_.FileName; base = '0x{0:x}' -f $_.BaseAddress.ToInt64(); size = $_.ModuleMemorySize } } } catch {} })
$r.defender = $null
try { $s = Get-MpComputerStatus; $m = Get-MpPreference
    $r.defender = [ordered]@{ status = [ordered]@{}; preference = [ordered]@{} }
    foreach ($n in 'AMServiceEnabled', 'AMEngineVersion', 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'IsTamperProtected', 'AntivirusSignatureVersion', 'ComputerID') { $r.defender.status[$n] = $s.$n }
    foreach ($n in 'ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'DisableRealtimeMonitoring', 'MAPSReporting', 'SubmitSamplesConsent') { $r.defender.preference[$n] = $m.$n }
} catch { "Defender: $_" | Out-Host }
$roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$r.software = @(foreach ($k in $roots) { if (Test-Path $k) { Get-ChildItem $k | ForEach-Object { [ordered]@{ root = $k; key = $_.PSChildName
    name = $_.GetValue('DisplayName'); version = $_.GetValue('DisplayVersion'); publisher = $_.GetValue('Publisher')
    date = "$($_.GetValue('InstallDate'))"; uninstall = $_.GetValue('UninstallString', $null, 'DoNotExpandEnvironmentNames') } } } })
$r.hotfixes = @(Get-CimInstance Win32_QuickFixEngineering | ForEach-Object { [ordered]@{ id = $_.HotFixID; description = $_.Description; by = $_.InstalledBy } })

if ($Full) {
    $r.wmi = @(foreach ($n in 'root/subscription', 'root/default') { foreach ($c in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') {
        Get-CimInstance -Namespace $n -ClassName $c | ForEach-Object { [ordered]@{ namespace = $n; class = $_.CimSystemProperties.ClassName
            name = $_.Name; query = $_.Query; command = $_.CommandLineTemplate; filter = $_.Filter.Name; consumer = $_.Consumer.Name
            sid = if ($_.CreatorSID) { [Security.Principal.SecurityIdentifier]::new([byte[]]$_.CreatorSID, 0).Value } } } } })
    $paths = @($r.processes.path) + @($r.modules.path) | Where-Object { $_ } | Sort-Object -Unique
    # a 32-bit process names files in system32 that are in SysWOW64
    $gone = @($paths | Where-Object { -not (Test-Path -LiteralPath $_) })
    if ($gone) { "not where PowerShell says: $gone" | Out-Host }
    # an updater can take its program away between two lines of this script
    $r.files = @(foreach ($p in $paths | Where-Object { $_ -notin $gone }) {
        try {
            $i = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            [ordered]@{ path = $p; size = $i.Length; modified = Utc $i.LastWriteTimeUtc
                sha256 = (Get-FileHash -LiteralPath $p -ErrorAction Stop).Hash.ToLower() }
        } catch { if (Test-Path -LiteralPath $p) { throw }; "gone since: $p" | Out-Host } })
}
$r | ConvertTo-Json -Depth 6 -Compress | Set-Content -Encoding utf8 $Out
$r.Keys | ForEach-Object { '{0,-10} {1}' -f $_, @($r[$_]).Count }
