[CmdletBinding()]
param(
    [ValidateSet("install", "verify", "backup", "restore", "status")]
    [string]$Action,
    [string]$Serial,
    [switch]$Yes,
    [string]$OutputDirectory
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$Cache = Join-Path $Root ".cache"
$Core = Join-Path $Root "tools\ps202_toolkit.py"

function Resolve-Python {
    $Candidates = @()
    $Python = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($null -ne $Python) {
        $Candidates += [PSCustomObject]@{ Exe = $Python.Source; Prefix = @() }
    }
    $Py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($null -ne $Py) {
        $Candidates += [PSCustomObject]@{ Exe = $Py.Source; Prefix = @("-3") }
    }
    $Portable = Join-Path $Cache "python\python.exe"
    if (Test-Path -LiteralPath $Portable) {
        $Candidates += [PSCustomObject]@{ Exe = $Portable; Prefix = @() }
    }
    foreach ($Candidate in $Candidates) {
        & $Candidate.Exe @($Candidate.Prefix) -c "import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            return $Candidate
        }
    }
    New-Item -ItemType Directory -Path $Cache -Force | Out-Null
    $Archive = Join-Path $Cache "python-embed.zip"
    $Url = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
    Write-Host "Python was not found. Downloading a portable copy..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Archive
    $Target = Join-Path $Cache "python"
    if (Test-Path -LiteralPath $Target) {
        Remove-Item -LiteralPath $Target -Recurse -Force
    }
    New-Item -ItemType Directory -Path $Target -Force | Out-Null
    Expand-Archive -LiteralPath $Archive -DestinationPath $Target -Force
    $Executable = Join-Path $Target "python.exe"
    if (-not (Test-Path -LiteralPath $Executable)) {
        throw "Portable Python could not be installed."
    }
    return [PSCustomObject]@{ Exe = $Executable; Prefix = @() }
}

if (-not (Test-Path -LiteralPath $Core)) {
    throw "Toolkit core not found: $Core"
}

$PythonCommand = Resolve-Python
$Arguments = @($Core)
if (-not [string]::IsNullOrWhiteSpace($Action)) {
    $Arguments += $Action
}
if (-not [string]::IsNullOrWhiteSpace($Serial)) {
    $Arguments += @("--serial", $Serial)
}
if ($Yes) {
    $Arguments += "--yes"
}
if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $Arguments += @("--output", $OutputDirectory)
}

& $PythonCommand.Exe @($PythonCommand.Prefix) @Arguments
exit $LASTEXITCODE
