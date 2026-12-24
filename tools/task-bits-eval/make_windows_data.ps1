# Create scheduled tasks and BITS jobs on the Windows CI runner, copy the files Windows keeps them in,
# and write down what Windows says about each, for compare_windows.py.
#
# Usage (Windows PowerShell 5.1, as an administrator): make_windows_data.ps1 OUT_DIR
#
#   OUT_DIR\input   what a collector would bring back: Windows\System32\Tasks (every task of this
#                   Windows, not only the new ones), Windows\Tasks (.job files), the BITS folder and
#                   the SYSTEM hive (for the time zone)
#   OUT_DIR\truth   tasks.json (each task's XML as the Task Scheduler service gives it, and its run times), bits.json
#                   (Get-BitsTransfer) and bitsadmin.txt (bitsadmin /list /verbose)
#
# The machine's time zone is set to one that is neither UTC nor shared by Forensicat's other samples,
# so a time read as UTC where Windows means local time, or the reverse, shows as nine hours. Run it
# on a throwaway machine only: it changes the time zone, adds tasks and stops the BITS service.

param([Parameter(Mandatory = $true)][string]$Out)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$in = Join-Path $Out 'input'
$truth = Join-Path $Out 'truth'
New-Item -ItemType Directory -Force -Path $in, $truth | Out-Null

function Invoke-Tool {
    # native tools write to standard error on success too, which 'Stop' would turn into a failure
    $exe, $rest = $args
    $ErrorActionPreference = 'Continue'
    $text = & $exe @rest 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$exe $rest failed with exit status ${LASTEXITCODE}: $text" }
    $text
}

function Write-Json($path, $value) {
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $value -Depth 8), (New-Object Text.UTF8Encoding $false))
}

function Get-Ticks($when) {
    # FILETIME of a local DateTime, null when it is not a time FILETIME can hold
    if ($null -eq $when) { return $null }
    try { $t = $when.ToUniversalTime().ToFileTimeUtc() } catch { return $null }
    if ($t -le 0) { return $null }
    $t
}

Invoke-Tool tzutil.exe /s 'Tokyo Standard Time' | Out-Null
[TimeZoneInfo]::ClearCachedData()
"time zone: $([TimeZoneInfo]::Local.Id), UTC offset $([TimeZoneInfo]::Local.BaseUtcOffset)"

# ---- tasks ----
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 3'
$once = New-ScheduledTaskTrigger -Once -At ([DateTime]'2031-03-04T05:06:07')
$once.EndBoundary = '2031-03-05T00:00:00'
$logon = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskPath '\Forensicat\' -TaskName 'Local time' -Action $action -Trigger $once, $logon `
    -Description 'Two triggers, one with local times' -User 'SYSTEM' -RunLevel Highest | Out-Null

# times with a zone, a disabled task, text outside ASCII, two actions, a registration date with a fraction
$xml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2024-02-29T23:59:58.1234567</Date>
    <Author>Forensicat test</Author>
    <Description>NAMES</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger><StartBoundary>2031-01-02T03:04:05Z</StartBoundary><Enabled>true</Enabled></TimeTrigger>
    <TimeTrigger><StartBoundary>2031-06-07T08:09:10-05:00</StartBoundary><EndBoundary>2031-06-08T00:00:00+02:00</EndBoundary></TimeTrigger>
    <CalendarTrigger><StartBoundary>2030-12-31T23:00:00</StartBoundary><ScheduleByDay><DaysInterval>2</DaysInterval></ScheduleByDay></CalendarTrigger>
  </Triggers>
  <Principals><Principal id="A"><UserId>S-1-5-19</UserId></Principal></Principals>
  <Settings><Enabled>false</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="A">
    <Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c echo "a &amp; b" &gt; nul</Arguments></Exec>
    <Exec><Command>notepad.exe</Command></Exec>
  </Actions>
</Task>
'@
$names = 'Zeit ' + [char]0x00FC + ' ' + [char]0x6642 + [char]0x523B
Register-ScheduledTask -TaskPath '\Forensicat\' -TaskName $names -Xml ($xml.Replace('NAMES', $names)) | Out-Null

# one time per task, so that Windows' next run time is that trigger's start
$n = 0
foreach ($start in '2031-01-02T03:04:05', '2031-01-02T03:04:05Z', '2031-01-02T03:04:05-05:00', '2031-01-02T03:04:05+05:45') {
    $n++
    $one = $xml -replace '(?s)<Triggers>.*</Triggers>', "<Triggers><TimeTrigger><StartBoundary>$start</StartBoundary></TimeTrigger></Triggers>"
    $one = $one.Replace('<Enabled>false</Enabled>', '<Enabled>true</Enabled>').Replace('NAMES', "start $start")
    Register-ScheduledTask -TaskPath '\Forensicat\' -TaskName "Next run $n" -Xml $one | Out-Null
}

# .job files: schtasks /V1 makes a task "visible to pre-Vista platforms"
Invoke-Tool schtasks.exe /create /tn ForensicatV1 /tr 'cmd.exe /c exit 5' /sc once /sd 03/04/2031 /st 05:06 /ru SYSTEM /V1 /f
Invoke-Tool schtasks.exe /create /tn ForensicatV1Weekly /tr 'cmd.exe /c exit 0' /sc weekly /d 'MON,FRI' /sd 03/04/2030 /ed 03/04/2032 /st 13:45 /ru SYSTEM /V1 /f
Invoke-Tool schtasks.exe /run /tn ForensicatV1
Start-ScheduledTask -TaskPath '\Forensicat\' -TaskName 'Local time'
Start-Sleep -Seconds 5
'files in Windows\Tasks:'
Get-ChildItem -Force "$env:SystemRoot\Tasks" | ForEach-Object { '  {0}  {1} bytes' -f $_.Name, $_.Length }

$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
# the Xml property, because Export-ScheduledTask fails for a third of Windows' own tasks
function Get-TaskXml($folder, $name) {
    $scheduler.GetFolder($folder.TrimEnd('\') + $(if ($folder -eq '\') { '\' })).GetTask($name).Xml
}
$tasks = @()
foreach ($t in Get-ScheduledTask) {
    $info = $null
    try { $info = $t | Get-ScheduledTaskInfo } catch { }
    $x = $null; $why = $null
    try { $x = Get-TaskXml $t.TaskPath $t.TaskName } catch { $why = "$_" }
    $sids = [ordered]@{}
    $file = "$env:SystemRoot\System32\Tasks" + $t.TaskPath + $t.TaskName
    $raw = $(if ([IO.File]::Exists($file)) { [IO.File]::ReadAllText($file) })
    foreach ($m in [regex]::Matches("$x$raw", '<(?:UserId|GroupId)>([^<]+)</')) {
        $name = $m.Groups[1].Value
        if ($name -notmatch '^S-1-') {
            try { $sids[$name] = (New-Object Security.Principal.NTAccount $name).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
        }
    }
    $tasks += [ordered]@{
        path = $t.TaskPath + $t.TaskName; folder = $t.TaskPath; name = $t.TaskName; uri = $t.URI; date = $t.Date; author = $t.Author; state = "$($t.State)"
        xml = $x; xml_after = $null; xml_error = $why; sids = $sids
        on_disk = [IO.File]::Exists($file)
        last_run = $(if ($info) { Get-Ticks $info.LastRunTime }); next_run = $(if ($info) { Get-Ticks $info.NextRunTime })
        last_result = $(if ($info) { $info.LastTaskResult })
    }
}
# every task and folder the registry knows; a file that is not among them belongs to no task
$tree = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
Write-Json (Join-Path $truth 'registry.json') @(Get-ChildItem -Recurse $tree | ForEach-Object { ($_.Name -split '\\TaskCache\\Tree', 2)[1] })
"$($tasks.Count) tasks"
$dst = Join-Path $in 'Windows\System32\Tasks'
New-Item -ItemType Directory -Force -Path $dst, (Join-Path $in 'Windows\Tasks'), (Join-Path $in 'Windows\System32\config') | Out-Null
Copy-Item -Recurse -Force "$env:SystemRoot\System32\Tasks\*" $dst
# Windows changes some of its own tasks at any time: what the service holds once the files are copied,
# for the tasks where that is no longer the same
foreach ($t in $tasks) {
    $x = $null
    try { $x = Get-TaskXml $t.folder $t.name } catch { }
    if ($x -and $x -cne $t.xml) { $t.xml_after = $x; "changed while the files were copied: $($t.path)" }
}
Write-Json (Join-Path $truth 'tasks.json') $tasks
Copy-Item -Force "$env:SystemRoot\Tasks\*.job" (Join-Path $in 'Windows\Tasks')
Invoke-Tool reg.exe save HKLM\SYSTEM (Join-Path $in 'Windows\System32\config\SYSTEM') /y | Out-Null

# ---- BITS ----
Import-Module BitsTransfer
$web = 'http://www.msftconnecttest.com/connecttest.txt'
$get = Join-Path $Out 'downloads'
New-Item -ItemType Directory -Force -Path $get | Out-Null
Set-Content -Path (Join-Path $get 'up.txt') -Value 'upload'

# finished, waiting to be completed; two files
$done = Start-BitsTransfer -Asynchronous -DisplayName 'Forensicat finished' -Description 'two files' `
    -Source $web, $web -Destination (Join-Path $get 'one.txt'), (Join-Path $get 'two.txt')
# a file the server does not have
$bad = Start-BitsTransfer -Asynchronous -DisplayName 'Forensicat error' -Source 'http://www.msftconnecttest.com/forensicat-none.txt' `
    -Destination (Join-Path $get 'none.txt')
# never started; high priority, a name outside ASCII
$wait = Start-BitsTransfer -Suspended -Asynchronous -DisplayName $names -Priority High -Source $web -Destination (Join-Path $get 'wait.txt')
$up = Start-BitsTransfer -Suspended -Asynchronous -TransferType Upload -DisplayName 'Forensicat upload' `
    -Source (Join-Path $get 'up.txt') -Destination 'http://www.msftconnecttest.com/up.txt'
# runs a program when it finishes
Invoke-Tool bitsadmin.exe /create ForensicatNotify | Out-Null
Invoke-Tool bitsadmin.exe /addfile ForensicatNotify $web (Join-Path $get 'notify.txt') | Out-Null
Invoke-Tool bitsadmin.exe /setnotifycmdline ForensicatNotify "$env:SystemRoot\System32\cmd.exe" 'cmd.exe /c exit 0' | Out-Null
Invoke-Tool bitsadmin.exe /setnotifyflags ForensicatNotify 1 | Out-Null
Invoke-Tool bitsadmin.exe /resume ForensicatNotify | Out-Null
# gone by the time the database is copied
$gone = Start-BitsTransfer -Suspended -Asynchronous -DisplayName 'Forensicat cancelled' -Source $web -Destination (Join-Path $get 'gone.txt')
$goneId = $gone.JobId.ToString('B').ToUpperInvariant()
Remove-BitsTransfer -BitsJob $gone

$until = (Get-Date).AddSeconds(90)
do {
    Start-Sleep -Seconds 3
    $moving = @(Get-BitsTransfer -AllUsers | Where-Object { $_.JobState -in 'Queued', 'Connecting', 'Transferring' })
} while ($moving.Count -and (Get-Date) -lt $until)

function Get-Jobs {
    $list = @()
    foreach ($j in Get-BitsTransfer -AllUsers) {
        $sid = $null
        try { $sid = (New-Object Security.Principal.NTAccount $j.OwnerAccount).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
        $list += [ordered]@{
            job_id = $j.JobId.ToString('B').ToUpperInvariant(); name = $j.DisplayName; description = $j.Description
            type = "$($j.TransferType)"; state = "$($j.JobState)"; priority = "$($j.Priority)"; owner = $sid
            created = Get-Ticks $j.CreationTime; modified = Get-Ticks $j.ModificationTime; completed = Get-Ticks $j.TransferCompletionTime
            retry_interval = $j.RetryInterval; retry_timeout = $j.RetryTimeout; transient_errors = $j.TransientErrorCount
            error_code = $(if ($null -ne $j.InternalErrorCode) { '0x{0:X8}' -f $j.InternalErrorCode })
            notify_command_line = "$($j.NotifyCmdLine)"
            files = @($j.FileList | ForEach-Object { [ordered]@{ remote = $_.RemoteName; local = $_.LocalName; bytes = "$($_.BytesTransferred)"; total = "$($_.BytesTotal)" } })
        }
    }
    $list
}
# Each step is given its own few seconds and its time is kept, so that a time in the database can be
# put down to one of them.
$steps = [ordered]@{}
function Step($name) { Start-Sleep -Seconds 3; $steps[$name] = [DateTime]::UtcNow.ToFileTimeUtc() }
Step 'first_listing'
# @() because ConvertTo-Json writes an array taken from a function's output as {value, Count}
$before = @(Get-Jobs)
Step 'bitsadmin'
Invoke-Tool bitsadmin.exe /nowrap /list /allusers /verbose | Out-File -Encoding utf8 (Join-Path $truth 'bitsadmin.txt')
Step 'second_listing'
$again = @(Get-Jobs)
Step 'stop'
Stop-Service BITS -Force
(Get-Service BITS).WaitForStatus('Stopped', '00:01:00')
$steps['stopped'] = [DateTime]::UtcNow.ToFileTimeUtc()
$dst = Join-Path $in 'ProgramData\Microsoft\Network\Downloader'
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item -Force "$env:ProgramData\Microsoft\Network\Downloader\*" $dst
Start-Service BITS
$after = @(Get-Jobs)
Write-Json (Join-Path $truth 'bits.json') ([ordered]@{ steps = $steps; before = $before; again = $again; after = $after; cancelled = $goneId })
$before | ForEach-Object { '  {0}  {1}  {2}' -f $_.job_id, $_.state, $_.type }
Get-ChildItem $dst | ForEach-Object { '  {0}  {1} bytes' -f $_.Name, $_.Length }
