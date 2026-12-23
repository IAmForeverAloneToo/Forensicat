# Test tooling for .github/workflows/live-data.yml: puts made-up things on the
# machine for pounce to find, and takes them away again.
#   plant.ps1 -Out <folder>            plants, writes <folder>\planted.json
#   plant.ps1 -Out <folder> -Remove    removes what planted.json names
param([Parameter(Mandatory)][string]$Out, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$json = Join-Path $Out 'planted.json'
$ns = 'root/subscription'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\fcat-planted'

if ($Remove) {
    $p = Get-Content $json -Raw | ConvertFrom-Json
    foreach ($id in $p.pid, $p.x86_pid) { Stop-Process -Id $id -Force -ErrorAction Continue }
    Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding |
        Where-Object { $_.Filter.Name -eq 'fcat-planted' } | Remove-CimInstance
    foreach ($c in '__EventFilter', 'CommandLineEventConsumer') {
        Get-CimInstance -Namespace $ns -ClassName $c -Filter "Name='fcat-planted'" | Remove-CimInstance
    }
    sc.exe sdset fcat-hidden 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' | Out-Host
    sc.exe delete fcat-hidden | Out-Host
    sc.exe delete fcat-planted | Out-Host
    Remove-Item $key -Force
    return
}

New-Item -ItemType Directory -Force $Out | Out-Null

# a process with a telling command line (a made-up password, a non-ASCII
# letter), TCP and UDP sockets, a connection to itself and a named pipe
$child = Join-Path $Out 'planted child.ps1'
$ready = Join-Path $Out 'child.json'
@'
param($Ready, $Note)
$l4 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l4.Start()
$l6 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Loopback, 0); $l6.Start()
$u4 = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
$c = [Net.Sockets.TcpClient]::new('127.0.0.1', $l4.LocalEndpoint.Port)
$s = $l4.AcceptTcpClient()
$pipe = [IO.Pipes.NamedPipeServerStream]::new('fcat-planted-pipe')
@{ tcp4 = $l4.LocalEndpoint.Port; tcp6 = $l6.LocalEndpoint.Port; udp4 = $u4.Client.LocalEndPoint.Port
   client = $c.Client.LocalEndPoint.Port } | ConvertTo-Json | Set-Content -Encoding UTF8 "$Ready.tmp"
Move-Item "$Ready.tmp" $Ready
Start-Sleep 3600
'@ | Set-Content -Encoding UTF8 $child
$exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$child`" -Ready `"$ready`" -Note `"--password=not-a-real-one caf$([char]0xe9)`""
$proc = Start-Process $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
$x86 = Start-Process "$env:SystemRoot\SysWOW64\PING.EXE" -ArgumentList '-n 3600 127.0.0.1' -PassThru -WindowStyle Hidden
for ($i = 0; $i -lt 120 -and -not (Test-Path $ready); $i++) { Start-Sleep -Milliseconds 500 }
$ports = Get-Content $ready -Raw | ConvertFrom-Json

# a service that is never started, and one whose permissions hide it from
# the service manager's list
$cmd = "`"$env:SystemRoot\System32\svchost.exe`" -k fcat-planted --password=not-a-real-one"
New-Service -Name fcat-planted -BinaryPathName $cmd -DisplayName 'Forensicat planted' -Description 'Planted by CI' -StartupType Manual | Out-Null
sc.exe failure fcat-planted reset= 60 command= 'C:\fcat\failed.exe -x' actions= run/1000 | Out-Host
New-Service -Name fcat-hidden -BinaryPathName "$env:SystemRoot\System32\svchost.exe -k fcat-hidden" -StartupType Manual | Out-Null
sc.exe sdset fcat-hidden 'D:(D;;DCLCWPDTSD;;;IU)(D;;DCLCWPDTSD;;;SU)(D;;DCLCWPDTSD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' | Out-Host

# a WMI subscription whose filter never matches
$q = "SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Year = 1999"
$f = New-CimInstance -Namespace $ns -ClassName __EventFilter -Property @{ Name = 'fcat-planted'; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'; Query = $q }
$consumer = 'C:\fcat\never.exe --token=not-a-real-one'
$c = New-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -Property @{ Name = 'fcat-planted'; CommandLineTemplate = $consumer }
New-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -Property @{ Filter = [ref]$f; Consumer = [ref]$c } | Out-Null

New-Item $key -Force | Out-Null
Set-ItemProperty $key DisplayName "Forensicat planted caf$([char]0xe9)"
Set-ItemProperty $key DisplayVersion '1.2.3'
Set-ItemProperty $key SystemComponent 1 -Type DWord

@{ pid = $proc.Id; x86_pid = $x86.Id; exe = $exe; parent = $PID; arguments = $arguments
   ports = $ports; service_command = $cmd; query = $q; consumer = $consumer
   sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } |
    ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 $json
Get-Content $json
