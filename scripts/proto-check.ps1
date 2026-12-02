[CmdletBinding()]
param(
    [string]$Against,
    [switch]$InitialBaseline
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ($InitialBaseline -and $PSBoundParameters.ContainsKey('Against')) {
    [Console]::Error.WriteLine('proto-check: choose either -InitialBaseline or -Against, not both.')
    exit 1
}

try {
    $gitBashPaths = @(
        'C:\Program Files\Git\bin\bash.exe',
        'C:\Program Files\Git\usr\bin\bash.exe'
    )
    $bashPath = $gitBashPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $bashPath) {
        $bashPath = (Get-Command bash -CommandType Application -ErrorAction Stop).Source
    }
    $arguments = @('scripts/proto-check.sh')
    if ($PSBoundParameters.ContainsKey('Against')) {
        if ([string]::IsNullOrWhiteSpace($Against)) {
            [Console]::Error.WriteLine('proto-check: -Against requires a Buf input or reference.')
            exit 1
        }
        $arguments += @('--against', $Against)
    }
    if ($InitialBaseline) {
        $arguments += '--initial-baseline'
    }

    Push-Location $repoRoot
    try {
        & $bashPath @arguments
        $scriptExitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    exit $scriptExitCode
}
catch {
    [Console]::Error.WriteLine("proto-check: Bash could not run. Install Git Bash or WSL and the pinned development prerequisites. {0}", $_.Exception.Message)
    exit 1
}
