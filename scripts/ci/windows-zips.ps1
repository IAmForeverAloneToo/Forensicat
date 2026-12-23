# The collector writes its ZIP with 7-Zip when it is installed and with .NET's
# ZipArchive otherwise (one CreateEntry per file, `/` separators). Both are
# rebuilt here from the sample tree with the same public tools, plus
# Compress-Archive; each must give the directory run's outputs.
# Called by scripts/ci/windows-checks.sh after the directory run.
$ErrorActionPreference = 'Stop'
$Z = Join-Path $env:RUNNER_TEMP 'zips'
New-Item -ItemType Directory -Force $Z | Out-Null
$src = (Resolve-Path .samples).Path
$7z = (Get-Command 7z -ErrorAction SilentlyContinue).Source
if (-not $7z) { $7z = Join-Path $env:ProgramFiles '7-Zip\7z.exe' }
& $7z i | Select-Object -First 3
& $7z a -tzip -mx=5 (Join-Path $Z 'samples-7z.zip') (Join-Path $src '*') | Out-Null
if ($LASTEXITCODE -ne 0) { throw "7-Zip exit $LASTEXITCODE" }
Compress-Archive -Path (Join-Path $src '*') -DestinationPath (Join-Path $Z 'samples-ca.zip')
Add-Type -AssemblyName System.IO.Compression
$fs = [System.IO.File]::Open((Join-Path $Z 'samples-net.zip'), [System.IO.FileMode]::Create)
$zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
foreach ($f in Get-ChildItem -LiteralPath $src -Recurse -File -Force) {
  $name = $f.FullName.Substring($src.Length + 1) -replace '\\', '/'
  $entry = $zip.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
  $out = $entry.Open(); $in = [System.IO.File]::OpenRead($f.FullName)
  try { $in.CopyTo($out) } finally { $in.Dispose(); $out.Dispose() }
}
$zip.Dispose(); $fs.Dispose()
foreach ($n in 'samples-7z', 'samples-net', 'samples-ca') {
  $o = Join-Path $env:RUNNER_TEMP "out-$n"
  & ./target/release/forensicat.exe timeline (Join-Path $Z "$n.zip") --out $o --evidence-instance samples --bodyfile
  if ($LASTEXITCODE -ne 3) { throw "$n`: forensicat exit $LASTEXITCODE" }
  & python -I tools/compare_runs.py --input-may-differ (Join-Path $env:RUNNER_TEMP 'out-samples-win') $o
  if ($LASTEXITCODE -ne 0) { throw "$n`: outputs differ from the directory run" }
  & python -I tools/verify_output.py $o .samples | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "$n`: independent output check failed" }
  & python -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["input"]["summary"]))' (Join-Path $o 'manifest.json')
}
