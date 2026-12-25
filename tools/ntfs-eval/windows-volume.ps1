# Make an NTFS volume on a fixed VHD (a raw disk image with a footer) with Windows itself, do
# known things on it, and leave the file detached. Test tooling only, for a throwaway machine:
# it needs administrator rights and drive letter Q.
#   usage: windows-volume.ps1 -Work <new directory>
# Writes truth.vhd, truth.json and offset.txt, the volume's first byte on the disk.
param([Parameter(Mandatory)][string]$Work)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory $Work | Out-Null
$Work = (Resolve-Path $Work).Path
$vhd = Join-Path $Work 'truth.vhd'
function DiskPart([string[]]$Lines) {
    $f = Join-Path $Work 'diskpart.txt'
    Set-Content -Path $f -Value $Lines -Encoding ascii
    diskpart.exe /s $f
    if ($LASTEXITCODE) { throw "diskpart failed: $Lines" }
}
DiskPart @("create vdisk file=""$vhd"" maximum=256 type=fixed", 'attach vdisk', 'create partition primary', 'assign letter=Q')
try {
    Format-Volume -DriveLetter Q -FileSystem NTFS -NewFileSystemLabel truth -Confirm:$false | Format-List
    fsutil.exe usn createjournal m=33554432 a=4194304 Q:
    if ($LASTEXITCODE) { throw 'no change journal' }
    (Get-Partition -DriveLetter Q).Offset | Set-Content -Encoding ascii (Join-Path $Work 'offset.txt')
    python -I (Join-Path $PSScriptRoot 'volume_truth.py') make 'Q:\' (Join-Path $Work 'truth.json')
    if ($LASTEXITCODE) { throw 'volume_truth.py failed' }
    fsutil.exe fsinfo ntfsinfo Q:
}
finally {
    DiskPart @("select vdisk file=""$vhd""", 'detach vdisk')
}
Get-ChildItem $Work | Format-Table Name, Length
