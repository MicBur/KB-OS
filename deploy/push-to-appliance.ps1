param(
    [Parameter(Mandatory = $true)]
    [string]$TargetHost,
    [string]$User = "root",
    [string]$KeyPath = "$env:USERPROFILE\.ssh\id_ed25519",
    [switch]$RebuildFrontend
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

if ($RebuildFrontend) {
    Write-Host "[1/4] Building React frontend..." -ForegroundColor Cyan
    Push-Location (Join-Path $RepoRoot "frontend")
    try {
        cmd /c npm.cmd run build
    } finally {
        Pop-Location
    }
}

Write-Host "[2/4] Packaging KB Shield payload..." -ForegroundColor Cyan
$Archive = Join-Path $env:TEMP "kbshield-sync.tar.gz"
if (Test-Path $Archive) { Remove-Item $Archive -Force }

tar -czf $Archive -C $RepoRoot `
    pyproject.toml requirements.txt backend kernel agents tui simulator frontend/dist

Write-Host "[3/4] Uploading to $User@$TargetHost ..." -ForegroundColor Cyan
scp -i $KeyPath -o StrictHostKeyChecking=accept-new $Archive "$User@${TargetHost}:/tmp/kbshield-sync.tar.gz"

Write-Host "[4/4] Extracting, recompiling eBPF/XDP (if clang present), and restarting services..." -ForegroundColor Cyan
$RemoteCmd = @"
set -e
mkdir -p /opt/kbshield
tar -xzf /tmp/kbshield-sync.tar.gz -C /opt/kbshield
rm -f /tmp/kbshield-sync.tar.gz
if command -v clang >/dev/null 2>&1; then
  make -C /opt/kbshield/kernel/xdp || true
fi
systemctl restart kb-core kb-tarpit kb-agent kb-tui || true
systemctl --no-pager --full status kb-core | head -n 15
"@
ssh -i $KeyPath -o StrictHostKeyChecking=accept-new "$User@$TargetHost" $RemoteCmd
Write-Host "Deployment complete!" -ForegroundColor Green
