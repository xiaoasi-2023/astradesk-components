# Pack lean captcha-solver zip for GitHub Release (no .venv).
# Usage (from this repo root):
#   pwsh -File scripts/pack-captcha-solver.ps1
# Optional:
#   pwsh -File scripts/pack-captcha-solver.ps1 -Source "D:\path\to\captcha-solver" -Version "1.0.1"

param(
  [string]$Source = "",
  [string]$Version = "1.0.0",
  [string]$OsArch = "win-x64"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Source) {
  $candidates = @(
    (Join-Path $RepoRoot "..\kiro_desk\third_party\captcha-solver"),
    (Join-Path $RepoRoot "..\kiro_desk\captcha-solver")
  )
  foreach ($c in $candidates) {
    $resolved = [System.IO.Path]::GetFullPath($c)
    if (Test-Path (Join-Path $resolved "server.py")) {
      $Source = $resolved
      break
    }
  }
}
if (-not $Source -or -not (Test-Path (Join-Path $Source "server.py"))) {
  throw "captcha-solver source not found (need server.py). Pass -Source."
}

$Name = "captcha-solver-$OsArch-$Version"
$Stage = Join-Path $RepoRoot "build\$Name"
$Dist = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null
if (Test-Path $Stage) { Remove-Item $Stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Stage | Out-Null

Write-Host "[pack] source=$Source"
Write-Host "[pack] stage=$Stage"

python -c @"
from pathlib import Path
import shutil
src = Path(r'''$Source''')
dst = Path(r'''$Stage''')
skip_dirs = {'.venv', '__pycache__', '.git'}
def copy_tree(s: Path, d: Path):
    d.mkdir(parents=True, exist_ok=True)
    for p in s.iterdir():
        if p.is_dir():
            if p.name in skip_dirs:
                continue
            copy_tree(p, d / p.name)
        else:
            if p.suffix == '.pyc':
                continue
            shutil.copy2(p, d / p.name)
copy_tree(src, dst)
print('copied')
"@

$Zip = Join-Path $Dist "$Name.zip"
if (Test-Path $Zip) { Remove-Item $Zip -Force }

python -c @"
import hashlib, zipfile
from pathlib import Path
stage = Path(r'''$Stage''')
zip_path = Path(r'''$Zip''')
with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for p in stage.rglob('*'):
        if p.is_dir():
            continue
        if '__pycache__' in p.parts or p.suffix == '.pyc':
            continue
        zf.write(p, arcname=p.relative_to(stage).as_posix())
data = zip_path.read_bytes()
sha = hashlib.sha256(data).hexdigest()
print(f'zip_bytes={len(data)}')
print(f'sha256={sha}')
(zip_path.parent / (zip_path.name + '.sha256')).write_text(f'{sha}  {zip_path.name}\n', encoding='ascii')
(Path(r'''$RepoRoot''') / 'build' / 'last-sha256.txt').write_text(sha + '\n', encoding='ascii')
"@

Write-Host "[pack] done: $Zip"
Write-Host "[pack] update manifest/manifest.json artifact.sha256 and size before release."
