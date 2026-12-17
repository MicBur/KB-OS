param(
    [Parameter(Mandatory = $true)]
    [string]$CoreUrl,
    [string]$AgentToken = "",
    [string]$Tags = "windows-workstation",
    [switch]$Enforce
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

$AgentScript = Join-Path $PSScriptRoot "kb_windows_agent.py"
$ArgsList = @($AgentScript, "--core-url", $CoreUrl, "--tags", $Tags)
if ($AgentToken) { $ArgsList += @("--token", $AgentToken) }
if ($Enforce) { $ArgsList += "--enforce" }

Write-Host "Starting KB Shield Windows Agent -> $CoreUrl (Enforce=$Enforce)" -ForegroundColor Cyan
& $PythonExe @ArgsList
