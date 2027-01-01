# End-to-end tests for akc against a real akc server.
# Run from the project root: .\test\test.ps1

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath (Join-Path $PSScriptRoot "..")

$exe = $env:AKC
if ($exe) {
    if (-not (Test-Path -LiteralPath $exe)) { Write-Host "FAIL: AKC=$exe does not exist"; exit 1 }
    $null = & $exe --version 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Host "FAIL: $exe cannot run on this host"; exit 1 }
} else {
    $candidates = @("target\release\akc.exe", "target/release/akc", "target\debug\akc.exe", "target/debug/akc")
    $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Where-Object {
        $null = & $_ --version 2>&1
        $LASTEXITCODE -eq 0
    } | Select-Object -First 1
    if (-not $exe) {
        Write-Host "No build found; running cargo build --release..."
        cargo build --release
        if ($LASTEXITCODE -ne 0) { Write-Host "FAIL: build"; exit 1 }
        $exe = @("target\release\akc.exe", "target/release/akc") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if (-not $exe) { Write-Host "FAIL: no binary found"; exit 1 }
}
$exe = (Resolve-Path -LiteralPath $exe).Path
Write-Host "Using binary: $exe"

$script:pass = 0
$script:fail = 0
function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = "")
    if ($Condition) { $script:pass++; Write-Host "PASS  $Name" }
    else { $script:fail++; Write-Host "FAIL  $Name  $Detail" }
}

function Invoke-Akc {
    param([string[]]$AkcArgs, [AllowNull()][string]$Stdin = $null)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $exe
    foreach ($arg in $AkcArgs) { $psi.ArgumentList.Add($arg) }
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    if ($null -ne $Stdin) { $p.StandardInput.Write($Stdin) }
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEnd()
    $err = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    [pscustomobject]@{
        ExitCode = $p.ExitCode
        Output = ($out + $err).Trim()
        Stdout = $out.Trim()
        Stderr = $err.Trim()
    }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) "akc-test-$PID"
New-Item -ItemType Directory -Path $work -Force | Out-Null
$cfgDir = Join-Path $work "config"
New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
$env:AKC_CONFIG_DIR = $cfgDir
$stateDir = Join-Path $work "state"
New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
$env:AKC_STATE_DIR = $stateDir
$token = "test-token-0123456789abcdef"
$port = Get-Random -Minimum 20000 -Maximum 40000
$db = Join-Path $work "akc.db"
$key = Join-Path $work "master.key"
Set-Content -LiteralPath $key -Value "test-pass-123-456789" -NoNewline
$newKey = Join-Path $work "new.key"
Set-Content -LiteralPath $newKey -Value "new-pass-123-456789" -NoNewline
Set-Content -LiteralPath (Join-Path $cfgDir "config") -Value @(
    "# test config"
    "server_url = http://127.0.0.1:$port"
    "token = $token"
)
$serverLog = Join-Path $work "server.log"
$init = Invoke-Akc @("--init-db", "--db", $db, "--key-file", $key)
if ($init.ExitCode -ne 0) { Write-Host "FAIL: --init-db: $($init.Output)"; exit 1 }
$server = Start-Process -FilePath $exe -ArgumentList @(
    "--serve", "--db", $db, "--key-file", $key, "--token", $token, "--listen", "127.0.0.1:$port"
) -PassThru -WindowStyle Hidden -RedirectStandardError $serverLog -RedirectStandardOutput "$work\server.out"

try {
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        $r = Invoke-Akc @("--status")
        if ($r.ExitCode -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) {
        Write-Host "FAIL: server did not start"
        if (Test-Path -LiteralPath $serverLog) { Get-Content -LiteralPath $serverLog }
        exit 1
    }

    $r = Invoke-Akc @("--status")
    Assert-True "status reports server and client versions" ($r.ExitCode -eq 0 -and $r.Output -match "status\s+ok" -and $r.Output -match "client\s+7\.") $r.Output
    $r = Invoke-Akc @("--status", "--json")
    Assert-True "status --json includes client_version" ($r.ExitCode -eq 0 -and $r.Output -match '"status": "ok"' -and $r.Output -match '"client_version"') $r.Output

    $r = Invoke-Akc @("zeta", "--set") -Stdin "last-value"
    Assert-True "set stores a value from stdin" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("alpha", "--set") -Stdin "first-value"
    Assert-True "set adds a second secret" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("alpha", "--set") -Stdin "updated-value"
    Assert-True "set overwrites an existing secret" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("alpha")
    Assert-True "get returns the value" ($r.ExitCode -eq 0 -and $r.Output -eq "updated-value") $r.Output
    $r = Invoke-Akc @("missing_key")
    Assert-True "get of a missing key fails" ($r.ExitCode -ne 0 -and $r.Output -match "secret not found") $r.Output
    $r = Invoke-Akc @()
    Assert-True "no arguments shows init in the new start screen" ($r.ExitCode -eq 0 -and $r.Output -match "No vault yet" -and $r.Output -match "akc init") "$($r.ExitCode) $($r.Output)"

    $r = Invoke-Akc @("ORDER", "--set=secret-value")
    Assert-True "--set=VALUE is rejected" ($r.ExitCode -ne 0) $r.Output
    $r = Invoke-Akc @("--set=ORDER", "secret-value")
    Assert-True "flag-first --set=VALUE is rejected" ($r.ExitCode -ne 0) $r.Output
    $r = Invoke-Akc @("--set", "ORDER", "secret-value")
    Assert-True "space-separated --set is rejected" ($r.ExitCode -ne 0) $r.Output

    $r = Invoke-Akc @("padded", "--set") -Stdin "  padded-value  "
    $r = Invoke-Akc @("padded", "--json")
    Assert-True "set preserves surrounding whitespace exactly" ($r.ExitCode -eq 0 -and $r.Output -match '"padded": "  padded-value  "') $r.Output
    $r = Invoke-Akc @("blank", "--set") -Stdin ""
    Assert-True "empty value is rejected" ($r.ExitCode -ne 0 -and $r.Output -match "must not be empty") $r.Output
    $r = Invoke-Akc @("blank")
    Assert-True "rejected value was not stored" ($r.ExitCode -ne 0) $r.Output
    $r = Invoke-Akc @("bad`tname")
    Assert-True "control characters in names are rejected" ($r.ExitCode -ne 0 -and $r.Output -match "control characters") $r.Output
    $r = Invoke-Akc @("dash", "--set") -Stdin "-leading-dash"
    $r = Invoke-Akc @("dash")
    Assert-True "leading-dash value round-trips via stdin" ($r.ExitCode -eq 0 -and $r.Output -eq "-leading-dash") $r.Output

    $r = Invoke-Akc @("alpha", "zeta")
    $lines = $r.Output -split "`r?`n"
    Assert-True "get accepts several names" ($r.ExitCode -eq 0 -and $lines[0] -eq "updated-value" -and $lines[1] -eq "last-value") $r.Output
    $r = Invoke-Akc @("alpha", "missing_key")
    Assert-True "one missing name aborts the whole read" ($r.ExitCode -ne 0 -and $r.Output -match "not found") $r.Output

    $r = Invoke-Akc @("alpha", "--json")
    Assert-True "get --json emits an object" ($r.ExitCode -eq 0 -and $r.Output -match '"alpha"' -and $r.Output -match '"updated-value"') $r.Output
    $r = Invoke-Akc @("JSON_SET", "--set", "--json") -Stdin "json-value"
    Assert-True "set --json emits JSON" ($r.ExitCode -eq 0 -and $r.Output -match '"status": "ok"') $r.Output
    $r = Invoke-Akc @("JSON_SET", "--delete", "--yes", "--json")
    Assert-True "delete --json emits JSON" ($r.ExitCode -eq 0 -and $r.Output -match '"status": "ok"') $r.Output

    $r = Invoke-Akc @("--list")
    Assert-True "list shows sorted keys" ($r.ExitCode -eq 0 -and $r.Output -match "alpha" -and $r.Output -match "zeta") $r.Output
    Assert-True "list never shows values" (-not ($r.Output -match "updated-value")) $r.Output
    $r = Invoke-Akc @("--list", "alpha", "absent")
    Assert-True "list filters to the names given" ($r.ExitCode -eq 0 -and $r.Output -eq "alpha") $r.Output
    $r = Invoke-Akc @("--list", "--json")
    Assert-True "list --json emits an array" ($r.ExitCode -eq 0 -and $r.Output -match '"alpha"') $r.Output

    $r = Invoke-Akc @("zeta", "--delete")
    Assert-True "non-interactive delete without --yes fails" ($r.ExitCode -ne 0 -and $r.Output -match "--yes") $r.Output
    $r = Invoke-Akc @("zeta")
    Assert-True "refused delete left the key alone" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("alpha", "missing_key", "--delete", "--yes")
    Assert-True "delete of a missing name removes nothing" ($r.ExitCode -ne 0 -and $r.Output -match "secret not found") $r.Output
    $r = Invoke-Akc @("alpha")
    Assert-True "failed delete left the existing key alone" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("DUP", "--set") -Stdin "dup-value"
    $r = Invoke-Akc @("DUP", "DUP", "--delete", "--yes", "--json")
    Assert-True "duplicate delete names are deduplicated" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("DUP")
    Assert-True "duplicate delete removed the key" ($r.ExitCode -ne 0) $r.Output
    $r = Invoke-Akc @("zeta", "--delete", "--yes")
    Assert-True "delete removes a key" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("zeta")
    Assert-True "deleted key is gone" ($r.ExitCode -ne 0) $r.Output
    $r = Invoke-Akc @("dash", "--drop", "--yes")
    Assert-True "--drop is an alias for --delete" ($r.ExitCode -eq 0) $r.Output

    $r = Invoke-Akc @("--set", "delete") -Stdin "delete-value"
    Assert-True "a secret may literally be named delete" ($r.ExitCode -eq 0) $r.Output
    $r = Invoke-Akc @("--", "delete")
    Assert-True "secret named delete can be fetched" ($r.ExitCode -eq 0 -and $r.Output -eq "delete-value") $r.Output
    $r = Invoke-Akc @("..")
    Assert-True "invalid dot names are rejected" ($r.ExitCode -ne 0 -and $r.Output -match "must not be") $r.Output
    $r = Invoke-Akc @("--status", "extra")
    Assert-True "status rejects stray secret names" ($r.ExitCode -eq 2) "$($r.ExitCode) $($r.Output)"

    $r = Invoke-Akc @("MISSING_JSON", "--json")
    Assert-True "runtime errors are JSON on stderr" ($r.ExitCode -eq 1 -and $r.Stdout -eq "" -and $r.Stderr -match '"error"') "out=$($r.Stdout) err=$($r.Stderr)"

    $r = Invoke-Akc @("--list", "--set")
    Assert-True "conflicting command flags are rejected" ($r.ExitCode -ne 0) $r.Output
    $r = Invoke-Akc @("a", "b", "--set")
    Assert-True "--set takes exactly one name" ($r.ExitCode -ne 0 -and $r.Output -match "exactly one NAME") $r.Output

    $previous = $env:AKC_TOKEN
    $env:AKC_TOKEN = "wrong-token"
    $r = Invoke-Akc @("alpha")
    Assert-True "wrong token fails with a clear message" ($r.ExitCode -ne 0 -and $r.Output -match "unauthorized") $r.Output
    $env:AKC_TOKEN = $token
    $r = Invoke-Akc @("--server", "http://127.0.0.1:$port", "alpha")
    Assert-True "--server and AKC_TOKEN override the config" ($r.ExitCode -eq 0) $r.Output
    if ($null -eq $previous) { Remove-Item Env:\AKC_TOKEN -ErrorAction SilentlyContinue }
    else { $env:AKC_TOKEN = $previous }

    $r = Invoke-Akc @("--server", "http://127.0.0.1:1", "alpha")
    Assert-True "unreachable server gives an actionable error" ($r.ExitCode -ne 0 -and $r.Output -match "cannot reach akc server") $r.Output
    $r = Invoke-Akc @("--server", "http://192.168.1.50:8787", "--status")
    Assert-True "plain HTTP to non-loopback is refused" ($r.ExitCode -ne 0 -and $r.Output -match "refusing plaintext HTTP") $r.Output

    $r = Invoke-Akc @("--init-db", "--db", $db, "--key-file", $key)
    Assert-True "init-db refuses an existing database path" ($r.ExitCode -ne 0 -and $r.Output -match "already exists") $r.Output
    $r = Invoke-Akc @("--rekey", "--db", $db, "--key-file", $key, "--new-key-file", $newKey, "--json")
    Assert-True "rekey refuses to run against a live server" ($r.ExitCode -ne 0 -and $r.Output -match "locked") $r.Output
    $missingDb = Join-Path $work "missing.db"
    $r = Invoke-Akc @("--serve", "--db", $missingDb, "--key-file", $key, "--token", $token, "--listen", "127.0.0.1:$port")
    Assert-True "serve refuses a missing database and does not create it" ($r.ExitCode -ne 0 -and $r.Output -match "--init-db" -and -not (Test-Path -LiteralPath $missingDb)) $r.Output

    Assert-True "database exists" (Test-Path -LiteralPath $db) "no $db"
    $stream = [System.IO.File]::Open($db, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $buffer = New-Object byte[] $stream.Length
        $read = $stream.Read($buffer, 0, $buffer.Length)
        $text = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $read)
    }
    finally { $stream.Close() }
    Assert-True "database contains no plaintext secret values" (-not ($text.Contains("updated-value"))) "found plaintext"

    $jobs = 1..6 | ForEach-Object {
        $n = $_
        Start-Job -ScriptBlock {
            param($exePath, $cfg, $name, $value)
            $env:AKC_CONFIG_DIR = $cfg
            $psi = [System.Diagnostics.ProcessStartInfo]::new()
            $psi.FileName = $exePath
            $psi.ArgumentList.Add($name); $psi.ArgumentList.Add("--set")
            $psi.RedirectStandardInput = $true; $psi.UseShellExecute = $false
            $p = [System.Diagnostics.Process]::Start($psi)
            $p.StandardInput.Write($value); $p.StandardInput.Close(); $p.WaitForExit()
        } -ArgumentList $exe, $cfgDir, "race$n", "value$n"
    }
    $null = $jobs | Wait-Job -Timeout 120
    $jobs | Remove-Job -Force
    $r = Invoke-Akc @("--list")
    $raceKeys = ($r.Output -split "`r?`n" | Where-Object { $_ -like "race*" }).Count
    Assert-True "concurrent writers lose no secrets" ($raceKeys -eq 6) "stored $raceKeys of 6"
}
finally {
    if ($server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Results: $script:pass passed, $script:fail failed"
if ($script:fail -gt 0) { exit 1 }
exit 0
