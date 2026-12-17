[CmdletBinding()]
param(
    [switch]$Desktop,
    [switch]$Headless,
    [switch]$Uninstall,
    [string]$Profile,
    [string]$DataDir
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$payloadNames = @('libunwind.dll', 'wbg.exe', 'wbgd.exe', 'wobbegong.exe')

if (($Desktop -and $Headless) -or ($Uninstall -and ($Desktop -or $Headless))) {
    throw 'Select one of -Desktop, -Headless or -Uninstall.'
}
if (($Profile -or $DataDir) -and !$Headless) {
    throw '-Profile and -DataDir require -Headless.'
}
if ($Profile -and $DataDir) {
    throw 'Select one vault with either -Profile or -DataDir.'
}

function Assert-PlainItem([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular Wobbegong file or directory.'
    }
}

function Get-Sha256Hex([string]$Path) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($Path)
        try {
            $bytes = $sha256.ComputeHash($stream)
            return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha256.Dispose()
    }
}

function Assert-Payload([string]$Directory, [hashtable]$Expected) {
    Assert-PlainItem $Directory $true
    $files = @(Get-ChildItem -LiteralPath $Directory -Force)
    if ($files.Count -ne $payloadNames.Count) {
        throw 'The Wobbegong payload must contain exactly three programs and libunwind.dll.'
    }
    foreach ($name in $payloadNames) {
        $path = Join-Path $Directory $name
        Assert-PlainItem $path $false
        if ((Get-Sha256Hex $path) -ne $Expected[$name]) {
            throw "Checksum failed for $name."
        }
    }
}

function Assert-ProgramStartup([string]$Directory) {
    foreach ($name in @('wobbegong.exe', 'wbgd.exe', 'wbg.exe')) {
        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = Join-Path $Directory $name
        $startInfo.Arguments = '--version'
        $startInfo.WorkingDirectory = $Directory
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.EnvironmentVariables['WBG_DATA_DIR'] = $Directory
        $startInfo.EnvironmentVariables['TOKIO_WORKER_THREADS'] = '1'

        $process = $null
        try {
            $process = [Diagnostics.Process]::Start($startInfo)
            $process.StandardInput.Close()
            if (!$process.WaitForExit(5000)) {
                $process.Kill()
                $process.WaitForExit(1000) | Out-Null
                throw 'Startup check timed out.'
            }
            if ($process.ExitCode -ne 0) {
                throw 'Startup check returned an error.'
            }
        } catch {
            throw "$name could not start on this machine. Choose a compatible Wobbegong build."
        } finally {
            if ($null -ne $process) {
                $process.Dispose()
            }
        }
    }
}

function Remove-InstalledBuilds([string]$InstallRoot) {
    $current = Join-Path $InstallRoot 'current-build.txt'
    if (Test-Path -LiteralPath $current) {
        Assert-PlainItem $current $false
        if ([IO.File]::ReadAllText($current) -cnotmatch '\A[0-9a-f]{64}\z') {
            throw 'The Wobbegong build selection is invalid.'
        }
    }

    $builds = Join-Path $InstallRoot 'builds'
    $directories = @()
    if (Test-Path -LiteralPath $builds) {
        Assert-PlainItem $builds $true
        $directories = @(Get-ChildItem -LiteralPath $builds -Force)
    }
    foreach ($build in $directories) {
        if ($build.Name -cnotmatch '\A(?:[0-9a-f]{64}|\.stage-[0-9a-f]{32})\z') {
            throw 'The build directory contains unrecognized files or folders.'
        }
        Assert-PlainItem $build.FullName $true
        foreach ($file in Get-ChildItem -LiteralPath $build.FullName -Force) {
            if ($payloadNames -cnotcontains $file.Name) {
                throw 'An installed build contains files outside the program payload.'
            }
            Assert-PlainItem $file.FullName $false
        }
    }

    # Clear the selector first so a retry after an interrupted removal cannot
    # pick a partially removed build. Delete only named files and empty folders.
    [IO.File]::Delete($current)
    foreach ($build in $directories) {
        foreach ($name in $payloadNames) {
            [IO.File]::Delete((Join-Path $build.FullName $name))
        }
        [IO.Directory]::Delete($build.FullName)
    }
    if (Test-Path -LiteralPath $builds) {
        [IO.Directory]::Delete($builds)
    }
}

if (!$env:LOCALAPPDATA -or ![IO.Path]::IsPathRooted($env:LOCALAPPDATA)) {
    throw 'LOCALAPPDATA must be an absolute directory path.'
}

$homeDir = Join-Path $env:LOCALAPPDATA 'WobbegongSecurePrivate'
if ($Uninstall) {
    if (!(Test-Path -LiteralPath $homeDir)) {
        return
    }
} else {
    $manifest = Join-Path $PSScriptRoot 'SHA256SUMS'
    Assert-PlainItem $manifest $false
    $expected = @{}
    foreach ($line in Get-Content -LiteralPath $manifest) {
        $entry = [regex]::Match($line, '^([0-9a-fA-F]{64})  bin/([^/]+)$')
        if (!$entry.Success) {
            throw 'Invalid Wobbegong checksum entry.'
        }
        $name = $entry.Groups[2].Value
        if ($payloadNames -cnotcontains $name -or $expected.ContainsKey($name)) {
            throw 'The checksum list contains an unexpected or duplicate file.'
        }
        $expected[$name] = $entry.Groups[1].Value
    }
    if ($expected.Count -ne $payloadNames.Count) {
        throw 'The checksum list must cover all four Wobbegong payload files.'
    }
    $source = Join-Path $PSScriptRoot 'bin'
    Assert-Payload $source $expected
    [IO.Directory]::CreateDirectory($homeDir) | Out-Null
}

Assert-PlainItem $homeDir $true
$lockPath = Join-Path $homeDir '.install.lock'
if (Test-Path -LiteralPath $lockPath) {
    Assert-PlainItem $lockPath $false
}
$installLock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
try {
    if ($Uninstall) {
        Remove-InstalledBuilds $homeDir
        return
    }

    $builds = Join-Path $homeDir 'builds'
    [IO.Directory]::CreateDirectory($builds) | Out-Null
    Assert-PlainItem $builds $true
    $buildId = Get-Sha256Hex $manifest
    $destination = Join-Path $builds $buildId
    if (Test-Path -LiteralPath $destination) {
        Assert-Payload $destination $expected
        Assert-ProgramStartup $destination
    } else {
        $stage = Join-Path $builds ('.stage-' + [guid]::NewGuid().ToString('N'))
        [IO.Directory]::CreateDirectory($stage) | Out-Null
        try {
            foreach ($name in $payloadNames) {
                [IO.File]::Copy((Join-Path $source $name), (Join-Path $stage $name))
            }
            Assert-Payload $stage $expected
            Assert-ProgramStartup $stage
            [IO.Directory]::Move($stage, $destination)
        } finally {
            if ([IO.Directory]::Exists($stage)) {
                foreach ($name in $payloadNames) {
                    [IO.File]::Delete((Join-Path $stage $name))
                }
                [IO.Directory]::Delete($stage)
            }
        }
    }

    $current = Join-Path $homeDir 'current-build.txt'
    $selector = Join-Path $homeDir ('.select-' + [guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::WriteAllText($selector, $buildId)
        if (Test-Path -LiteralPath $current) {
            Assert-PlainItem $current $false
            [IO.File]::Replace($selector, $current, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($selector, $current)
        }
    } finally {
        [IO.File]::Delete($selector)
    }
} finally {
    $installLock.Dispose()
}

if ($Desktop) {
    & (Join-Path $destination 'wobbegong.exe') --offline
    exit $LASTEXITCODE
}
if ($Headless) {
    $launchOptions = @('--offline', '--no-open', '--ui-port', '0')
    if ($Profile) {
        $launchOptions += @('--profile', $Profile)
    }
    if ($DataDir) {
        $launchOptions += @('--data-dir', $DataDir)
    }
    & (Join-Path $destination 'wobbegong.exe') @launchOptions
    exit $LASTEXITCODE
}

$destination
