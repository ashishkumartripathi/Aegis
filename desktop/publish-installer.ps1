# Publish the built Windows installer to the marketing site.
#
# Copies the NSIS artifact, computes its real SHA-256 and size, writes SHA256SUMS,
# and patches website/src/data/integrations.ts so the download card shows the
# exact binary it will serve. Idempotent: re-run after any rebuild.
$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$nsisDir = Join-Path $repo "desktop\src-tauri\target\release\bundle\nsis"
$downloads = Join-Path $repo "website\public\downloads"
$target = Join-Path $downloads "CodeGuard-1.0.0-win-x64.exe"

if (-not (Test-Path $nsisDir)) {
    throw "No NSIS bundle found at $nsisDir. Run: cd desktop; npm run tauri build -- --bundles nsis"
}

$installer = Get-ChildItem $nsisDir -Filter "*-setup.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $installer) { throw "No *-setup.exe in $nsisDir" }

New-Item -ItemType Directory -Force -Path $downloads | Out-Null
Copy-Item $installer.FullName $target -Force

$hash = (Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant()
$bytes = (Get-Item $target).Length
$sizeMb = [math]::Round($bytes / 1MB)

Set-Content -Path (Join-Path $downloads "SHA256SUMS") -Encoding ascii -Value @"
# CodeGuard AI $((Get-Item $target).Name)
# Published $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssK")
$hash  CodeGuard-1.0.0-win-x64.exe
"@

$dataFile = Join-Path $repo "website\src\data\integrations.ts"
$data = Get-Content -Raw -Encoding UTF8 $dataFile
$sizeLabel = "$sizeMb MB"

# Windows card only: size + sha256 on the block that owns the x64 filename.
$pattern = '(?s)(id: "windows".*?filename: "CodeGuard-1\.0\.0-win-x64\.exe",.*?features: \[.*?\],)'
$replacement = '$1' + "`n    sha256: `"$hash`","
$updated = [regex]::Replace($data, $pattern, $replacement, 1)

# Replace the stale size on the Windows entry.
$updated = [regex]::Replace($updated, '(?s)(id: "windows".*?size: ")[^"]+(")', "`${1}$sizeLabel`${2}", 1)

# Remove a previously injected sha256 line if one already exists for windows, then re-add once.
$updated = [regex]::Replace($updated, '(?s)(id: "windows".*?)sha256: "[a-f0-9]{64}",\s*', '$1', 1)
$updated = [regex]::Replace($updated, '(?s)(id: "windows".*?features: \[.*?\],)', ('$1' + "`n    sha256: `"$hash`","), 1)

if ($updated -eq $data) { Write-Warning "integrations.ts was not modified - inspect the Windows entry manually." }
else { Set-Content -Path $dataFile -Value $updated -Encoding UTF8 -NoNewline }

Write-Host ""
Write-Host "Installer : $target"
Write-Host "Size      : $sizeMb MB ($bytes bytes)"
Write-Host "SHA-256   : $hash"
Write-Host "Manifest  : $(Join-Path $downloads 'SHA256SUMS')"
