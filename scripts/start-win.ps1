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

# Inherit Windows system proxy automatically so outbound OAuth CIMD fetches work behind local proxies
if (-not $env:HTTPS_PROXY) {
  try {
    $inet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet -and $inet.ProxyEnable -eq 1 -and $inet.ProxyServer) {
      $proxyRaw = [string]$inet.ProxyServer
      if ($proxyRaw -notmatch '^https?://') {
        $proxyRaw = "http://$proxyRaw"
      }
      $env:HTTPS_PROXY = $proxyRaw
      if (-not $env:HTTP_PROXY) { $env:HTTP_PROXY = $proxyRaw }
      if (-not $env:NO_PROXY) { $env:NO_PROXY = '127.0.0.1,localhost' }
      $env:NODE_USE_ENV_PROXY = '1'
    }
  } catch {
    # Ignore proxy detection errors
  }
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
