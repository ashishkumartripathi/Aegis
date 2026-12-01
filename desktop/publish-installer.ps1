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
$sizeLabel = "$sizeMb MB"

# Patch the Windows card by line, anchored on its unique filename. A block regex
# was used before and it duplicated the key: the "insert" and the "replace" both
# fired, so the file ended up with two sha256 properties (the stale one winning)
# and TypeScript rejected the object literal.
$raw = Get-Content -Raw -Encoding UTF8 $dataFile
$newline = if ($raw -match "`r`n") { "`r`n" } else { "`n" }
$lines = [System.Collections.Generic.List[string]]::new()
$lines.AddRange([string[]]($raw -split "`r?`n"))
if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq "") { $lines.RemoveAt($lines.Count - 1) }

$anchor = -1
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match 'filename:\s*"CodeGuard-1\.0\.0-win-x64\.exe"') { $anchor = $i; break }
}
if ($anchor -lt 0) { throw "could not find the Windows installer entry in $dataFile" }

$indent = ([regex]::Match($lines[$anchor], '^\s*')).Value
$end = $lines.Count
for ($i = $anchor + 1; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '^\s*\},?\s*$') { $end = $i; break }
}

$shaIndices = @()
for ($i = $anchor + 1; $i -lt $end; $i++) {
    if ($lines[$i] -match '^\s*size:') { $lines[$i] = "${indent}size: `"$sizeLabel`"," }
    if ($lines[$i] -match '^\s*sha256:') { $shaIndices += $i }
}

$newSha = "${indent}sha256: `"$hash`","
if ($shaIndices.Count -eq 0) {
    $lines.Insert($anchor + 1, $newSha)
} else {
    $lines[$shaIndices[0]] = $newSha
    # Drop any duplicates, newest first so the indices stay valid.
    for ($k = $shaIndices.Count - 1; $k -ge 1; $k--) { $lines.RemoveAt($shaIndices[$k]) }
}

$out = ($lines -join $newline) + $newline
if ($out -eq $raw) { Write-Host "integrations.ts already up to date." }
else {
    [System.IO.File]::WriteAllText($dataFile, $out, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "integrations.ts updated (size + sha256)."
}

Write-Host ""
Write-Host "Installer : $target"
Write-Host "Size      : $sizeMb MB ($bytes bytes)"
Write-Host "SHA-256   : $hash"
Write-Host "Manifest  : $(Join-Path $downloads 'SHA256SUMS')"
