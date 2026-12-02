# P0-02: share the Bash implementation and tool pins on every host.
# Requires Git Bash or WSL with the pinned Go toolchain and GNU make available.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
try {
    $gitBashPaths = @(
        'C:\Program Files\Git\bin\bash.exe',
        'C:\Program Files\Git\usr\bin\bash.exe'
    )
    $bashPath = $gitBashPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $bashPath) {
        $bashPath = (Get-Command bash -CommandType Application -ErrorAction Stop).Source
    }
    Push-Location (Join-Path $PSScriptRoot '..')
    try {
        & $bashPath scripts/check.sh
        $checkExitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    exit $checkExitCode
}
catch {
    [Console]::Error.WriteLine("check: Bash could not run. Install Git Bash or WSL and the pinned development prerequisites. {0}", $_.Exception.Message)
    exit 1
}
