# Compare every file in a restored synthetic package to the supplied reference.
# Run from a trusted copy of this script; verify the EXE hash separately.
param(
  [Parameter(Mandatory=$true)][string]$Restored,
  [Parameter(Mandatory=$true)][string]$ReferenceJson
)
$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath $Restored).FullName.TrimEnd('\')
$reference = Get-Content -LiteralPath $ReferenceJson -Raw -Encoding UTF8 | ConvertFrom-Json
$rows = @(Get-ChildItem -LiteralPath $root -Force -File -Recurse)
if ($rows.Count -ne @($reference).Count) { throw "Unexpected file count: $($rows.Count)" }
foreach ($item in @($reference)) {
    if ($item.path -match '(^/|(^|/)\.\.(/|$)|:|\\)') { throw 'Unsafe reference entry' }
    $candidate = Join-Path $root $item.path.Replace('/', '\')
    $observed = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($observed -cne $item.sha256) { throw "SHA-256 mismatch: $($item.path)" }
}
Write-Output "PASS: $($rows.Count) files match expected SHA-256."
