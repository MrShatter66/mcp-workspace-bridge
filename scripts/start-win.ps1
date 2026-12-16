param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$PassThruArgs
)

$ErrorActionPreference = 'Stop'
$ProjectDir = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectDir

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Error "Node.js (>= 20) is required. Please install Node.js LTS from https://nodejs.org/"
  exit 1
}

$NodeMajor = [int](node -p "process.versions.node.split('.')[0]")
if ($NodeMajor -lt 20) {
  Write-Error "Node.js >= 20 is required (found $(node -v))."
  exit 1
}

# Prefer pre-bundled zero-dependency runtime when present
$BundledCandidates = @(
  (Join-Path $ProjectDir 'bin\mcp-workspace-bridge.mjs'),
  (Join-Path $ProjectDir 'releases\mcp-workspace-bridge.mjs'),
  (Join-Path $ProjectDir 'mcp-workspace-bridge.mjs')
)
foreach ($Candidate in $BundledCandidates) {
  if (Test-Path $Candidate) {
    & node $Candidate serve @PassThruArgs
    exit $LASTEXITCODE
  }
}

if (-not (Test-Path (Join-Path $ProjectDir 'node_modules'))) {
  Write-Host "Installing dependencies..."
  & npm.cmd install
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not (Test-Path (Join-Path $ProjectDir 'dist\cli.js'))) {
  Write-Host "Building TypeScript sources..."
  & npm.cmd run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& node (Join-Path $ProjectDir 'dist\cli.js') serve @PassThruArgs
exit $LASTEXITCODE
