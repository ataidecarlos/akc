#requires -Version 7.0
<#
Verifies a draft release, signs checksums.txt with minisign, checks the result
against src/release_keys.rs, uploads checksums.txt.minisig and publishes the
release. Run by the maintainer; never prints or copies the secret key.

Local folder test mode:
  pwsh scripts/sign-release.ps1 -Tag v7.0.0-preview.1 -SecretKey key -Folder PATH
  (steps 2, 4 and 5 on PATH; no GitHub or attestation checks)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,
    [Parameter(Mandatory = $true)]
    [string]$SecretKey,
    [string]$Folder,
    [string]$KeysFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'ataidecarlos/akc'
$Assets = @(
    'akc-linux-x86_64',
    'akc-linux-aarch64',
    'akc-windows-x86_64.exe',
    'akc-windows-aarch64.exe',
    'akc-macos-aarch64'
)
$Expected = @($Assets) + @('checksums.txt')

if (-not $KeysFile) {
    $KeysFile = Join-Path (Split-Path $PSScriptRoot -Parent) 'src/release_keys.rs'
}

function Fail([string]$Message) {
    throw [System.Exception]::new($Message)
}

function Require-Tool([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        Fail "$Name was not found. $Hint"
    }
}

function Get-PublicKeys([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Fail "public keys file not found: $Path"
    }
    $text = Get-Content -LiteralPath $Path -Raw
    $keys = @([regex]::Matches($text, '"([A-Za-z0-9+/]{56})"') |
        ForEach-Object { $_.Groups[1].Value } |
        Select-Object -Unique)
    if ($keys.Count -eq 0) {
        Fail "no public keys found in $Path"
    }
    return $keys
}

function Assert-ReleaseFolder([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) {
        Fail "folder not found: $Dir"
    }
    $entries = @(Get-ChildItem -LiteralPath $Dir -Force)
    $names = @($entries | ForEach-Object { $_.Name })
    $missing = @($Expected | Where-Object { $_ -notin $names })
    $extra = @($names | Where-Object { $_ -notin $Expected })
    if ($missing.Count -gt 0) {
        Fail "missing files in ${Dir}: $($missing -join ', ')"
    }
    if ($extra.Count -gt 0) {
        Fail "unexpected files in ${Dir}: $($extra -join ', ')"
    }
    foreach ($entry in $entries) {
        if ($entry.PSIsContainer) {
            Fail "expected a file, found a folder: $($entry.Name)"
        }
    }

    $hashes = @{}
    $lines = Get-Content -LiteralPath (Join-Path $Dir 'checksums.txt')
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            Fail "checksums.txt has an unexpected line: $line"
        }
        $hash = $Matches[1].ToLowerInvariant()
        $name = $Matches[2].Trim()
        if ($hashes.ContainsKey($name)) {
            Fail "checksums.txt lists $name twice"
        }
        if ($name -notin $Assets) {
            Fail "checksums.txt lists an unexpected file: $name"
        }
        $hashes[$name] = $hash
    }
    foreach ($asset in $Assets) {
        if (-not $hashes.ContainsKey($asset)) {
            Fail "checksums.txt does not list $asset"
        }
        $actual = (Get-FileHash -LiteralPath (Join-Path $Dir $asset) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $hashes[$asset]) {
            Fail "$asset does not match its SHA-256 in checksums.txt"
        }
    }
}

$exitCode = 0
$tempDir = $null

try {
    if ($Tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
        Fail "tag must look like vX.Y.Z, got: $Tag"
    }
    if (-not (Test-Path -LiteralPath $SecretKey -PathType Leaf)) {
        Fail "secret key file not found: $SecretKey"
    }

    $localMode = [bool]$Folder
    Require-Tool 'minisign' 'Install it with: winget install jedisct1.minisign'
    if (-not $localMode) {
        Require-Tool 'gh' 'Install GitHub CLI from https://cli.github.com/ or with: winget install GitHub.cli'
    }

    $publicKeys = Get-PublicKeys $KeysFile

    if ($localMode) {
        $releaseDir = (Resolve-Path -LiteralPath $Folder).Path
        $commit = '(local folder; not checked)'
        Assert-ReleaseFolder $releaseDir
    } else {
        $draft = & gh release view $Tag --repo $Repo --json isDraft | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0) { Fail "could not read release $Tag" }
        if (-not $draft.isDraft) {
            Fail "release $Tag is already published; refusing to change it"
        }
        $localTag = & git rev-parse --verify --quiet "${Tag}^{commit}" 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $localTag) {
            Fail "local tag $Tag was not found; run git fetch --tags or check the tag on this computer"
        }
        $commit = ($localTag | Out-String).Trim()
        $remoteCommit = (& gh api "repos/$Repo/commits/$Tag" --jq .sha | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $remoteCommit) { Fail "could not read the commit of $Tag" }
        if ($remoteCommit -ne $commit) {
            Fail "local tag $Tag is at $commit but GitHub has $remoteCommit; refusing"
        }
        & git diff --quiet $commit -- src/release_keys.rs
        if ($LASTEXITCODE -ne 0) {
            Fail "src/release_keys.rs has local changes against $commit; commit or revert them before signing"
        }
        $status = & git status --porcelain -- src/release_keys.rs
        if ($LASTEXITCODE -ne 0) {
            Fail "could not check src/release_keys.rs against $commit"
        }
        if (-not [string]::IsNullOrWhiteSpace(($status | Out-String))) {
            Fail "src/release_keys.rs has local changes against $commit; commit or revert them before signing"
        }
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("akc-sign-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tempDir | Out-Null
        $releaseDir = $tempDir
        & gh release download $Tag --repo $Repo --dir $tempDir
        if ($LASTEXITCODE -ne 0) { Fail "could not download the files of $Tag" }
        $downloadedSignature = Join-Path $tempDir 'checksums.txt.minisig'
        if (Test-Path -LiteralPath $downloadedSignature -PathType Leaf) {
            Remove-Item -LiteralPath $downloadedSignature -Force
        }
        foreach ($asset in $Assets) {
            & gh attestation verify (Join-Path $releaseDir $asset) `
                --repo $Repo `
                --signer-workflow "$Repo/.github/workflows/release.yml" `
                --source-ref "refs/tags/$Tag" `
                --source-digest $commit | Out-Null
            if ($LASTEXITCODE -ne 0) { Fail "attestation check failed for $asset" }
        }
        Assert-ReleaseFolder $releaseDir
    }

    Write-Host "Tag:     $Tag"
    Write-Host "Commit:  $commit"
    Write-Host 'Files and SHA-256:'
    foreach ($name in $Expected) {
        $path = Join-Path $releaseDir $name
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host ("  {0}  {1}" -f $hash, $name)
    }

    $typed = Read-Host "Type the tag ($Tag) to sign these files"
    if ($typed -ne $Tag) {
        Fail 'the typed tag did not match; nothing was signed'
    }

    $checksums = Join-Path $releaseDir 'checksums.txt'
    $signature = Join-Path $releaseDir 'checksums.txt.minisig'
    & minisign -S -s $SecretKey -m $checksums -t "akc $Tag" -x $signature
    if ($LASTEXITCODE -ne 0) { Fail 'minisign failed to sign checksums.txt' }

    $trusted = [regex]::Match(
        (Get-Content -LiteralPath $signature -Raw),
        '(?m)^trusted comment: (.+)$'
    ).Groups[1].Value.TrimEnd("`r")
    if ($trusted -ne "akc $Tag") {
        Remove-Item -LiteralPath $signature -Force -ErrorAction SilentlyContinue
        Fail "the signed comment is not 'akc $Tag'"
    }
    $verified = $false
    foreach ($key in $publicKeys) {
        & minisign -V -q -m $checksums -x $signature -P $key | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $verified = $true
            break
        }
    }
    if (-not $verified) {
        Remove-Item -LiteralPath $signature -Force -ErrorAction SilentlyContinue
        Fail "the signature does not match any key in $KeysFile"
    }

    if ($localMode) {
        Write-Host "Signed checksums.txt with a key in $KeysFile."
    } else {
        & gh release upload $Tag $signature --repo $Repo --clobber
        if ($LASTEXITCODE -ne 0) { Fail "could not upload checksums.txt.minisig to $Tag" }

        $publish = Read-Host "Publish ${Tag}? Type PUBLISH to continue"
        if ($publish -ne 'PUBLISH') {
            Write-Host 'Not published. The draft still holds the signed files.'
        } else {
            if ($Tag.Contains('-')) {
                & gh release edit $Tag --repo $Repo --draft=false --prerelease --latest=false
            } else {
                & gh release edit $Tag --repo $Repo --draft=false --latest
            }
            if ($LASTEXITCODE -ne 0) { Fail "could not publish $Tag" }
            Write-Host "Published $Tag."
        }
    }
} catch {
    [Console]::Error.WriteLine("Error: $($_.Exception.Message)")
    $exitCode = 1
} finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

exit $exitCode
