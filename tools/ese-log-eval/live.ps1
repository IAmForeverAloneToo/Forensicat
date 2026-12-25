# The ESE databases of the running Windows, copied from a snapshot while they
# are in use, each to its own folder: Work\<name>\dirty, and a second copy that
# esentutl /r recovered in Work\<name>\recovered. Needs an elevated prompt.
#
#   powershell -File live.ps1 -Work FOLDER
#
# The snapshot is deleted again. Only for machines nobody works on (CI).
param([Parameter(Mandatory)][string]$Work)
$ErrorActionPreference = 'Stop'

# something to find: a few transfer jobs that wait
1..5 | ForEach-Object {
    $null = Start-BitsTransfer -Asynchronous -Suspended -DisplayName "eval $_" -Source 'https://example.com/' -Destination "$env:TEMP\eval$_"
}
Get-BitsTransfer | Select-Object -First 2 | Remove-BitsTransfer

$sources = @(
    @{ Name = 'srum'; Base = 'SRU'; Path = 'Windows\System32\sru' }
    @{ Name = 'ual'; Base = 'Svc'; Path = 'Windows\System32\LogFiles\Sum' }
    @{ Name = 'bits'; Base = 'edb'; Path = 'ProgramData\Microsoft\Network\Downloader' }
    @{ Name = 'update'; Base = 'edb'; Path = 'Windows\SoftwareDistribution\DataStore'; Logs = 'Logs' }
)
foreach ($p in Get-ChildItem C:\Users -Directory) {
    $sources += @{ Name = "webcache-$($p.Name)"; Base = 'V01'; Path = "Users\$($p.Name)\AppData\Local\Microsoft\Windows\WebCache" }
}

$made = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'C:\'; Context = 'ClientAccessible' }
if ($made.ReturnValue -ne 0) { throw "no snapshot: $($made.ReturnValue)" }
$shadow = Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $made.ShadowID
$link = Join-Path $env:TEMP 'ese-eval-snapshot'
try {
    cmd /c mklink /d $link "$($shadow.DeviceObject)\" | Out-Null
    foreach ($s in $sources) {
        $from = Join-Path $link $s.Path
        if (-not (Test-Path $from)) { "$($s.Name): not on this machine"; continue }
        $to = Join-Path $Work "$($s.Name)\dirty"
        $null = New-Item -ItemType Directory -Force $to
        Get-ChildItem $from -File -Force | Copy-Item -Destination $to
        if ($s.Logs) { Get-ChildItem (Join-Path $from $s.Logs) -File -Force | Copy-Item -Destination $to }
        if (-not (Get-ChildItem $to)) { "$($s.Name): empty"; Remove-Item (Split-Path $to) -Recurse; continue }
        $done = Join-Path $Work "$($s.Name)\recovered"
        Copy-Item $to $done -Recurse
        Push-Location $done
        # /d: the databases are here, not where the logs say
        $said = esentutl /r $s.Base /d
        $code = $LASTEXITCODE
        Pop-Location
        "$($s.Name): $((Get-ChildItem $to).Count) files, esentutl /r ended with $code"
        if ($code -ne 0) { $said }
    }
}
finally {
    if (Test-Path $link) { cmd /c rmdir $link }
    $shadow | Remove-CimInstance
    Get-BitsTransfer | Remove-BitsTransfer
}
exit 0
