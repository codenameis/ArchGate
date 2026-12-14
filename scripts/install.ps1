[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "ArchGate\bin"),
    [switch]$FromSource,
    [switch]$WithTools,
    [switch]$FullScan,
    [switch]$NoPathModify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Repo = "codenameis/ArchGate"
$Target = "x86_64-pc-windows-msvc"

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )
    & $FilePath @ArgumentList
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $FilePath $($ArgumentList -join ' ')"
    }
}

function Resolve-ReleaseTag {
    param([string]$RequestedVersion)
    if ($RequestedVersion -and $RequestedVersion -ne "latest") {
        if ($RequestedVersion.StartsWith("v")) {
            return $RequestedVersion
        }
        return "v$RequestedVersion"
    }
    $headers = @{ "User-Agent" = "ArchGate-Installer" }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers -UseBasicParsing
    if (-not $release.tag_name) {
        throw "Failed to resolve latest release tag from GitHub API."
    }
    return [string]$release.tag_name
}

if ($FromSource) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo is required for -FromSource installation. Install Rust from https://rustup.rs first."
    }
    $isLocalCheckout = (Test-Path "Cargo.toml") -and ((Get-Content "Cargo.toml" -Raw) -match '(?m)^name\s*=\s*"archgate"\s*$')
    if ($isLocalCheckout) {
        Write-Host "Installing archgate from local source checkout..."
        Invoke-CheckedCommand -FilePath "cargo" -ArgumentList @("install", "--locked", "--path", ".")
    }
    else {
        Write-Host "Installing archgate from https://github.com/$Repo..."
        Invoke-CheckedCommand -FilePath "cargo" -ArgumentList @("install", "--locked", "--git", "https://github.com/$Repo")
    }
}
else {
    $tag = Resolve-ReleaseTag -RequestedVersion $Version
    $assetName = "archgate-$tag-$Target.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("archgate-install-" + [System.Guid]::NewGuid().ToString("N"))

    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $archivePath = Join-Path $tmpDir $assetName
        $checksumsPath = Join-Path $tmpDir "SHA256SUMS.txt"
        $extractDir = Join-Path $tmpDir "extracted"
        $headers = @{ "User-Agent" = "ArchGate-Installer" }

        Write-Host "Downloading $assetName ($tag)..."
        Invoke-WebRequest -Uri "$baseUrl/$assetName" -OutFile $archivePath -Headers $headers -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $checksumsPath -Headers $headers -UseBasicParsing

        $expectedLine = Get-Content -Path $checksumsPath | Where-Object {
            $_ -match ('^\s*([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($assetName) + '\s*$')
        } | Select-Object -First 1

        if (-not $expectedLine) {
            throw "SHA-256 entry for '$assetName' was not found in SHA256SUMS.txt."
        }
        $null = $expectedLine -match '^\s*([0-9a-fA-F]{64})\s+'
        $expectedHash = $Matches[1].ToLowerInvariant()
        $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()

        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 verification failed for $assetName (expected $expectedHash, got $actualHash)."
        }
        Write-Host "Verified SHA-256 checksum ($actualHash)."

        Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force
        $binFile = Get-ChildItem -Path $extractDir -Filter "archgate.exe" -Recurse | Select-Object -First 1
        if (-not $binFile) {
            throw "archgate.exe not found inside $assetName."
        }

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $destBin = Join-Path $InstallDir "archgate.exe"
        Copy-Item -Path $binFile.FullName -Destination $destBin -Force

        if (-not $NoPathModify) {
            $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
            $entries = @()
            if ($userPath) {
                $entries = $userPath.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries)
            }
            $alreadyInPath = $entries | Where-Object { $_.Trim().TrimEnd('\') -ieq $InstallDir.Trim().TrimEnd('\') }
            if (-not $alreadyInPath) {
                $newUserPath = if ($userPath) { "$($userPath.TrimEnd(';'));$InstallDir" } else { $InstallDir }
                [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
                Write-Host "Added '$InstallDir' to User PATH. Restart your terminal if needed."
            }
        }

        if (($env:Path.Split(';') | Where-Object { $_.Trim().TrimEnd('\') -ieq $InstallDir.Trim().TrimEnd('\') }).Count -eq 0) {
            $env:Path = "$InstallDir;$env:Path"
        }

        Write-Host "Installed: $destBin"
        Invoke-CheckedCommand -FilePath $destBin -ArgumentList @("--version")
    }
    finally {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($WithTools) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo is required for -WithTools."
    }
    Write-Host "Installing optional companion tools (just, ast-grep, cargo-nextest, cargo-mutants, cargo-deny, rust-analyzer)..."
    Invoke-CheckedCommand -FilePath "cargo" -ArgumentList @("install", "--locked", "just", "ast-grep", "cargo-nextest", "cargo-mutants", "cargo-deny")
    if (Get-Command rustup -ErrorAction SilentlyContinue) {
        Invoke-CheckedCommand -FilePath "rustup" -ArgumentList @("component", "add", "rust-analyzer")
    }
}

if ($FullScan) {
    [Environment]::SetEnvironmentVariable("ARCHGATE_FULL_SCAN", "1", "User")
    $env:ARCHGATE_FULL_SCAN = "1"
    $resolvedCmd = Get-Command archgate -ErrorAction SilentlyContinue
    if ($resolvedCmd) {
        [Environment]::SetEnvironmentVariable("ARCHGATE_BIN", $resolvedCmd.Source, "User")
        $env:ARCHGATE_BIN = $resolvedCmd.Source
        Write-Host "Configured User env: ARCHGATE_FULL_SCAN=1, ARCHGATE_BIN=$($resolvedCmd.Source)"
    }
    else {
        Write-Host "Configured User env: ARCHGATE_FULL_SCAN=1"
    }
}
