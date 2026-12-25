# A disk image gives forensicat the files that pounce takes from the same drives, on Windows
# (test only; as Administrator on a machine that is thrown away afterwards).
#
# usage: windows-picks.ps1 -Bin <folder with pounce.exe and forensicat.exe> -Work <new folder>
#
#  1. diskpart: a VHDX with two NTFS partitions, S: laid out like a system drive and T: like
#     another one, each with a file for every target of the Windows list (target_tree.py)
#  2. pounce reads S: as the system drive of another host, and T: as its second drive
#  3. pounce collects this machine, live, T: being one of its drives and two of its users'
#     profiles lying there (registered for the run, as a profile that was moved would be)
#  4. detach; forensicat reads the VHDX, and pick_check.py compares it with both collections
param(
  [Parameter(Mandatory = $true)][string]$Bin,
  [Parameter(Mandatory = $true)][string]$Work
)
$ErrorActionPreference = 'Stop'
$list = Join-Path $PSScriptRoot '..\..\crates\pounce\targets\windows.yaml'
New-Item -ItemType Directory $Work | Out-Null
$vhdx = Join-Path $Work 'picks.vhdx'
$users = @{ 'S-1-5-21-1-2-3-1001' = 'T:\Users\alice'; 'S-1-5-21-1-2-3-1002' = 'T:\Users\bob' }
$profiles = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'

function Invoke-Diskpart([string[]]$lines) {
  $f = Join-Path $Work 'diskpart.txt'
  Set-Content -Path $f -Value $lines -Encoding ascii
  diskpart /s $f | Write-Host
  if ($LASTEXITCODE -ne 0) { throw "diskpart failed ($LASTEXITCODE)" }
}

# files that only have the right name do not decode, and a live run misses some of a busy host
function Invoke-Tool([string]$name, [string[]]$arguments) {
  & (Join-Path $Bin $name) @arguments | Out-Host
  if ($LASTEXITCODE -notin 0, 3) { throw "$name failed ($LASTEXITCODE)" }
}

Invoke-Diskpart @(
  "create vdisk file=`"$vhdx`" maximum=2048 type=expandable",
  "select vdisk file=`"$vhdx`"", 'attach vdisk', 'convert mbr',
  'create partition primary size=1000', 'format fs=ntfs label=PICKSYS quick', 'assign letter=S',
  'create partition primary', 'format fs=ntfs label=PICKOTH quick', 'assign letter=T'
)
try {
  python -I (Join-Path $PSScriptRoot 'target_tree.py') $list 'S:\'
  if ($LASTEXITCODE -ne 0) { throw 'target_tree.py failed' }
  python -I (Join-Path $PSScriptRoot 'target_tree.py') $list 'T:\' --other
  if ($LASTEXITCODE -ne 0) { throw 'target_tree.py failed' }
  fsutil usn createjournal m=33554432 a=4194304 T: | Out-Host
  if ($LASTEXITCODE -ne 0) { throw 'fsutil usn createjournal failed' }

  Invoke-Tool pounce.exe @('--foreground', '--source', 'S:\', '--os', 'windows', '--source-volume', 'D:=T:\',
    '--out', (Join-Path $Work 'folders'))
  foreach ($sid in $users.Keys) {
    New-Item "$profiles\$sid" | Out-Null
    New-ItemProperty "$profiles\$sid" ProfileImagePath -Value $users[$sid] -PropertyType ExpandString | Out-Null
  }
  Invoke-Tool pounce.exe @('--foreground', '--memory', 'none', '--skip', 'live_data', '--out', (Join-Path $Work 'live'))
}
finally {
  foreach ($sid in $users.Keys) { Remove-Item "$profiles\$sid" -Recurse -ErrorAction SilentlyContinue }
  Invoke-Diskpart @("select vdisk file=`"$vhdx`"", 'detach vdisk')
}

$out = Join-Path $Work 'image'
Invoke-Tool forensicat.exe @('timeline', $vhdx, '--no-vss', '--out', $out)
$failed = $false
foreach ($run in @(@('folders', 'C:=p1', 'D:=p2'), @('live', 'T:=p2', '--live'))) {
  Write-Host "== pounce, $($run[0])"
  $manifest = (Get-ChildItem (Join-Path $Work $run[0]) -Filter 'pounce_*.manifest.json').FullName
  python -I (Join-Path $PSScriptRoot 'pick_check.py') $manifest $out @($run | Select-Object -Skip 1)
  if ($LASTEXITCODE -ne 0) { $failed = $true }
}
if ($failed) { throw 'the image and pounce did not pick the same files' }
