Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# Switch console to UTF-8 (code page 65001) for accented Vietnamese display.
# NOTE: This script itself is 100% pure 7-bit ASCII so Windows PowerShell 5.1
# will NEVER hit BOM/encoding parser errors even when saved without a UTF-8 BOM.
try {
    cmd /c "chcp 65001 > nul" | Out-Null
    [Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $OutputEncoding           = [System.Text.UTF8Encoding]::new($false)
} catch {
}

# ==============================================================================
# CONFIGURATION & VIETNAMESE UI STRINGS (loaded explicitly as UTF-8)
# ==============================================================================
$script:ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:RootDir     = $script:ScriptDir
$probeDir           = $script:ScriptDir
for ($lvl = 0; $lvl -lt 4; $lvl++) {
    if (Test-Path (Join-Path $probeDir "project_02_source")) {
        $script:RootDir = $probeDir
        break
    }
    $parent = Split-Path -Parent $probeDir
    if ([string]::IsNullOrEmpty($parent) -or $parent -eq $probeDir) { break }
    $probeDir = $parent
}
$script:UiJsonPath  = Join-Path $script:ScriptDir "demo_ui_vi.json"
if (-not (Test-Path $script:UiJsonPath)) {
    Write-Host "[ERROR] Missing demo_ui_vi.json next to demo_runner.ps1" -ForegroundColor Red
    exit 1
}
$script:UI = [System.IO.File]::ReadAllText($script:UiJsonPath, [System.Text.UTF8Encoding]::new($false)) | ConvertFrom-Json

$script:BuildDir    = Join-Path $script:RootDir "build"
$script:ServerExe   = Join-Path $script:BuildDir "note_server.exe"
$script:CliExe      = Join-Path $script:BuildDir "note_cli.exe"
$script:CliTestExe  = Join-Path $script:BuildDir "cli_integration_tests.exe"
$script:DemoDir     = Join-Path $script:RootDir "demo_data"
$script:SessionDir  = Join-Path $script:DemoDir "sessions"
$script:DbPath      = Join-Path $script:DemoDir "server.db"
$script:BlobsDir    = Join-Path $script:DemoDir "blobs"
$script:ServerOut   = Join-Path $script:DemoDir "server_stdout.log"
$script:ServerErr   = Join-Path $script:DemoDir "server_stderr.log"
$script:ReportPdf   = Join-Path $script:RootDir "project_02_report\23120037-23120068-23120074-23120154.pdf"

$script:HostAddr       = "127.0.0.1"
$script:Port           = 8080
$script:ServerUrl      = "http://127.0.0.1:8080"
$script:ServerProc     = $null
$script:DemoJwtSecret  = ""
$script:DemoPepper     = ""

$script:AlicePass   = "AlicePass123!"
$script:BobPass     = "BobPass123!"
$script:EvePass     = "EvePass123!"

$script:UsersReady  = $false
$script:NoteId      = ""
$script:BobFp       = ""
$script:ShareId     = ""
$script:ShareUrl    = ""
$script:SampleFile  = Join-Path $script:DemoDir "ghi_chu_bi_mat.txt"
$script:TempTtlFile = Join-Path $script:DemoDir "ghi_chu_tu_huy.txt"

# ==============================================================================
# DISPLAY & COMMAND RUNNER HELPERS
# ==============================================================================
function Ensure-MsysPath {
    $msysBin = "C:\msys64\ucrt64\bin"
    if ((Test-Path $msysBin) -and ($env:PATH -notlike "*$msysBin*")) {
        $env:PATH = "$msysBin;$env:PATH"
    }
}

function New-RandomHexSecret {
    param([int]$ByteCount = 32)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Mask-SecretPreview {
    param([string]$Secret)
    if ($Secret.Length -le 16) { return "********" }
    return ($Secret.Substring(0, 8) + "..." + $Secret.Substring($Secret.Length - 8))
}

function Write-Banner {
    param([string]$Title)
    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor White
    Write-Host "========================================================================" -ForegroundColor Cyan
}

function Write-Tip {
    param([string]$Text)
    Write-Host ("  " + $script:UI.tip_prefix + " " + $Text) -ForegroundColor Green
}

function Write-StepLabel {
    param([string]$Text)
    Write-Host ""
    Write-Host ">> $Text" -ForegroundColor Yellow
}

function Wait-Continue {
    param([string]$Prompt = "")
    if ([string]::IsNullOrEmpty($Prompt)) {
        $Prompt = $script:UI.press_enter
    }
    Write-Host ""
    Read-Host $Prompt | Out-Null
}

function Get-SessionFile {
    param([string]$User)
    return (Join-Path $script:SessionDir "$User.json")
}

function Format-DisplayCmd {
    param(
        [string]$ExeLabel,
        [string[]]$ArgList
    )
    $parts = foreach ($a in $ArgList) {
        if ($a -match '\s') { "`"$a`"" } else { $a }
    }
    return "$ExeLabel " + ($parts -join " ")
}

function Invoke-NativeCapture {
    param(
        [string]$ExePath,
        [string]$DisplayExe,
        [string[]]$ArgList,
        [switch]$ExpectError
    )
    $cmdText = Format-DisplayCmd -ExeLabel $DisplayExe -ArgList $ArgList
    Write-Host "  $ $cmdText" -ForegroundColor DarkCyan

    $raw = @(& $ExePath @ArgList 2>&1)
    $exitCode = $LASTEXITCODE
    $lines = @()
    foreach ($item in $raw) {
        if ($null -eq $item) { continue }
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            $lines += $item.Exception.Message
        } else {
            $lines += "$item"
        }
    }

    foreach ($line in $lines) {
        if ($line -match '^\[OK\]') {
            Write-Host "    $line" -ForegroundColor Green
        } elseif ($line -match '^\[ERROR\]|^Failed ') {
            if ($ExpectError) {
                Write-Host "    $line" -ForegroundColor Magenta
            } else {
                Write-Host "    $line" -ForegroundColor Red
            }
        } else {
            Write-Host "    $line" -ForegroundColor Gray
        }
    }

    if ($exitCode -eq -1073741515) {
        Write-Host ("    " + $script:UI.err_missing_dll) -ForegroundColor Red
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        Lines    = $lines
        Text     = ($lines -join "`n")
    }
}

function Invoke-Cli {
    param(
        [string]$Profile,
        [string[]]$CommandArgs,
        [switch]$ExpectError
    )
    $fullArgs = @("--server", $script:ServerUrl)
    if (-not [string]::IsNullOrEmpty($Profile)) {
        $fullArgs += @("--session-file", (Get-SessionFile $Profile))
    }
    $fullArgs += $CommandArgs
    return Invoke-NativeCapture -ExePath $script:CliExe -DisplayExe ".\build\note_cli.exe" -ArgList $fullArgs -ExpectError:$ExpectError
}

function Test-PortInUse {
    param([int]$PortToCheck)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect("127.0.0.1", $PortToCheck, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(150, $false)
        if ($connected) {
            $client.EndConnect($iar)
            $client.Close()
            return $true
        }
        $client.Close()
        return $false
    } catch {
        return $false
    }
}

function Is-ServerRunning {
    return ($null -ne $script:ServerProc -and -not $script:ServerProc.HasExited)
}

function Stop-DemoServer {
    if (Is-ServerRunning) {
        try {
            Stop-Process -Id $script:ServerProc.Id -Force -ErrorAction SilentlyContinue
            $script:ServerProc.WaitForExit(3000) | Out-Null
        } catch {
        }
    }
    $script:ServerProc = $null
}

function Prepare-DemoWorkspace {
    New-Item -ItemType Directory -Force $script:DemoDir    | Out-Null
    New-Item -ItemType Directory -Force $script:SessionDir | Out-Null
    New-Item -ItemType Directory -Force $script:BlobsDir   | Out-Null

    if (-not (Test-Path $script:SampleFile)) {
        [System.IO.File]::WriteAllText(
            $script:SampleFile,
            $script:UI.sample_note_content,
            [System.Text.UTF8Encoding]::new($false)
        )
    }
    if (-not (Test-Path $script:TempTtlFile)) {
        [System.IO.File]::WriteAllText(
            $script:TempTtlFile,
            $script:UI.temp_ttl_content,
            [System.Text.UTF8Encoding]::new($false)
        )
    }
}

function Reset-DemoData {
    Stop-DemoServer
    if (Test-Path $script:DemoDir) {
        Remove-Item -Recurse -Force $script:DemoDir -ErrorAction SilentlyContinue
    }
    $script:UsersReady    = $false
    $script:NoteId        = ""
    $script:BobFp         = ""
    $script:ShareId       = ""
    $script:ShareUrl      = ""
    $script:DemoJwtSecret = ""
    $script:DemoPepper    = ""
}

function Test-BinariesStale {
    $binTime = [Math]::Min(
        (Get-Item $script:ServerExe).LastWriteTimeUtc.Ticks,
        (Get-Item $script:CliExe).LastWriteTimeUtc.Ticks
    )
    $watchDirs = @(
        (Join-Path $script:RootDir "project_02_source"),
        (Join-Path $script:RootDir "project_02_test")
    )
    foreach ($dir in $watchDirs) {
        if (-not (Test-Path $dir)) { continue }
        $newer = Get-ChildItem -Path $dir -Recurse -File -Include *.cpp, *.hpp, *.h, CMakeLists.txt -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTimeUtc.Ticks -gt $binTime } |
            Select-Object -First 1
        if ($null -ne $newer) {
            return $true
        }
    }
    return $false
}

function Ensure-Binaries {
    $hasAllBins = (Test-Path $script:ServerExe) -and (Test-Path $script:CliExe) -and (Test-Path $script:CliTestExe)
    $isStale = $false
    if ($hasAllBins) {
        $isStale = Test-BinariesStale
        if (-not $isStale) {
            return $true
        }
    }
    if (-not $hasAllBins) {
        Write-Host $script:UI.warn_no_bins -ForegroundColor Yellow
    } else {
        Write-Host $script:UI.warn_stale_bins -ForegroundColor Yellow
    }
    $ans = Read-Host $script:UI.ask_autobuild
    if ($ans -ne "y" -and $ans -ne "Y") {
        return $hasAllBins
    }
    Push-Location $script:RootDir
    try {
        & cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
        if ($LASTEXITCODE -ne 0) { return $false }
        & cmake --build build -j4
        return ($LASTEXITCODE -eq 0)
    } finally {
        Pop-Location
    }
}

# ==============================================================================
# MAIN DEMO STEPS (1 -> 7)
# ==============================================================================

function Step1-StartServer {
    Write-Banner $script:UI.s1_banner

    if (Is-ServerRunning) {
        Prepare-DemoWorkspace
        Write-Host ("  " + ($script:UI.s1_already_running -f $script:ServerUrl, $script:ServerProc.Id)) -ForegroundColor Green
        Invoke-Cli -Profile "" -CommandArgs @("health") | Out-Null
        return
    }

    if ([string]::IsNullOrEmpty($script:DemoPepper) -and (Test-Path $script:DbPath)) {
        Write-Host ("  " + $script:UI.s1_clean_prev) -ForegroundColor Yellow
        Reset-DemoData
    }
    Prepare-DemoWorkspace

    $selectedPort = 8080
    while ((Test-PortInUse $selectedPort) -and ($selectedPort -lt 8095)) {
        $selectedPort++
    }
    if ($selectedPort -ne 8080) {
        Write-Host ("  " + ($script:UI.s1_port_shifted -f $selectedPort)) -ForegroundColor Yellow
    }
    $script:Port      = $selectedPort
    $script:ServerUrl = "http://$($script:HostAddr):$($script:Port)"

    Write-StepLabel $script:UI.s1_1_label
    $oldJwt = $env:NOTESHARE_JWT_SECRET
    $oldPep = $env:NOTESHARE_PASSWORD_PEPPER
    try {
        Remove-Item Env:NOTESHARE_JWT_SECRET      -ErrorAction SilentlyContinue
        Remove-Item Env:NOTESHARE_PASSWORD_PEPPER -ErrorAction SilentlyContinue

        Invoke-NativeCapture -ExePath $script:ServerExe -DisplayExe ".\build\note_server.exe" `
            -ArgList @("--host", $script:HostAddr, "--port", "$($script:Port)", "--db", $script:DbPath) `
            -ExpectError | Out-Null
        Write-Tip $script:UI.s1_1_tip

        Write-StepLabel $script:UI.s1_2_label
        if ([string]::IsNullOrEmpty($script:DemoJwtSecret)) {
            $script:DemoJwtSecret = New-RandomHexSecret -ByteCount 32
        }
        if ([string]::IsNullOrEmpty($script:DemoPepper)) {
            $script:DemoPepper = New-RandomHexSecret -ByteCount 32
        }
        $env:NOTESHARE_JWT_SECRET      = $script:DemoJwtSecret
        $env:NOTESHARE_PASSWORD_PEPPER = $script:DemoPepper
        Write-Host ("  $ " + ($script:UI.s1_2_jwt_hint -f (Mask-SecretPreview $script:DemoJwtSecret))) -ForegroundColor DarkCyan
        Write-Host ("  $ " + ($script:UI.s1_2_pep_hint -f (Mask-SecretPreview $script:DemoPepper))) -ForegroundColor DarkCyan
        Write-Host "  $ .\build\note_server.exe --host $($script:HostAddr) --port $($script:Port) --db .\demo_data\server.db" -ForegroundColor DarkCyan
        Write-Tip $script:UI.s1_2_tip

        Remove-Item $script:ServerOut, $script:ServerErr -ErrorAction SilentlyContinue
        $script:ServerProc = Start-Process -FilePath $script:ServerExe `
            -ArgumentList @("--host", $script:HostAddr, "--port", "$($script:Port)", "--db", $script:DbPath, "--blobs-dir", $script:BlobsDir) `
            -NoNewWindow -PassThru `
            -RedirectStandardOutput $script:ServerOut `
            -RedirectStandardError $script:ServerErr
    } finally {
        if ($null -ne $oldJwt) {
            $env:NOTESHARE_JWT_SECRET = $oldJwt
        } else {
            Remove-Item Env:NOTESHARE_JWT_SECRET -ErrorAction SilentlyContinue
        }
        if ($null -ne $oldPep) {
            $env:NOTESHARE_PASSWORD_PEPPER = $oldPep
        } else {
            Remove-Item Env:NOTESHARE_PASSWORD_PEPPER -ErrorAction SilentlyContinue
        }
    }

    $ready = $false
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Milliseconds 200
        if ($script:ServerProc.HasExited) { break }
        if (Test-PortInUse $script:Port) {
            $ready = $true
            break
        }
    }

    if (-not $ready) {
        Write-Host ("  " + $script:UI.s1_2_fail) -ForegroundColor Red
        if (Test-Path $script:ServerErr) { Get-Content $script:ServerErr | ForEach-Object { Write-Host "    $_" -ForegroundColor Red } }
        Stop-DemoServer
        return
    }

    Write-Host ("    " + ($script:UI.s1_2_ok -f $script:ServerUrl, $script:ServerProc.Id)) -ForegroundColor Green

    Write-StepLabel $script:UI.s1_3_label
    Invoke-Cli -Profile "" -CommandArgs @("health") | Out-Null
}

function Ensure-ServerReady {
    if (-not (Is-ServerRunning)) {
        Write-Host ("  " + $script:UI.auto_start_server) -ForegroundColor Yellow
        Step1-StartServer
    }
}

function Step2-Auth {
    Ensure-ServerReady
    if (-not (Is-ServerRunning)) { return }

    Write-Banner $script:UI.s2_banner

    Write-StepLabel $script:UI.s2_1_label
    if ($script:UsersReady) {
        Write-Host ("    " + $script:UI.s2_1_already) -ForegroundColor Cyan
    } else {
        $r1 = Invoke-Cli -Profile "alice" -CommandArgs @("register", "--user", "alice", "--password", $script:AlicePass)
        $r2 = Invoke-Cli -Profile "bob"   -CommandArgs @("register", "--user", "bob",   "--password", $script:BobPass)
        $r3 = Invoke-Cli -Profile "eve"   -CommandArgs @("register", "--user", "eve",   "--password", $script:EvePass)
        if ($r1.ExitCode -eq 0 -and $r2.ExitCode -eq 0 -and $r3.ExitCode -eq 0) {
            $script:UsersReady = $true
        }
    }
    Write-Tip $script:UI.s2_1_tip

    Write-StepLabel $script:UI.s2_2_label
    Write-Host ("  " + $script:UI.s2_2_ask_intro) -ForegroundColor White
    $interactive = Read-Host ("  " + $script:UI.s2_2_ask_prompt)
    if ($interactive -eq "y" -or $interactive -eq "Y") {
        Write-Host "  $ .\build\note_cli.exe --server $($script:ServerUrl) --session-file .\demo_data\sessions\alice.json login --user alice" -ForegroundColor DarkCyan
        Write-Host ("  " + $script:UI.s2_2_type_hint) -ForegroundColor Gray
        & $script:CliExe --server $script:ServerUrl --session-file (Get-SessionFile "alice") login --user alice
    } else {
        Invoke-Cli -Profile "alice" -CommandArgs @("login", "--user", "alice", "--password", $script:AlicePass) | Out-Null
    }

    Write-StepLabel $script:UI.s2_3_label
    Invoke-Cli -Profile "bob" -CommandArgs @("login", "--user", "bob", "--password", $script:BobPass) | Out-Null
    Invoke-Cli -Profile "eve" -CommandArgs @("login", "--user", "eve", "--password", $script:EvePass) | Out-Null

    Write-StepLabel $script:UI.s2_4_label
    Invoke-Cli -Profile "alice" -CommandArgs @("whoami") | Out-Null
    Write-Tip $script:UI.s2_4_tip

    $script:UsersReady = $true
}

function Ensure-UsersReady {
    Ensure-ServerReady
    if (-not $script:UsersReady) {
        Write-Host ("  " + $script:UI.auto_setup_users) -ForegroundColor Yellow
        Invoke-Cli -Profile "alice" -CommandArgs @("register", "--user", "alice", "--password", $script:AlicePass) | Out-Null
        Invoke-Cli -Profile "bob"   -CommandArgs @("register", "--user", "bob",   "--password", $script:BobPass)   | Out-Null
        Invoke-Cli -Profile "eve"   -CommandArgs @("register", "--user", "eve",   "--password", $script:EvePass)   | Out-Null
        Invoke-Cli -Profile "alice" -CommandArgs @("login",    "--user", "alice", "--password", $script:AlicePass) | Out-Null
        Invoke-Cli -Profile "bob"   -CommandArgs @("login",    "--user", "bob",   "--password", $script:BobPass)   | Out-Null
        Invoke-Cli -Profile "eve"   -CommandArgs @("login",    "--user", "eve",   "--password", $script:EvePass)   | Out-Null
        $script:UsersReady = $true
    }
}

function Ensure-AliceLoggedIn {
    Ensure-UsersReady
    if (-not (Test-Path (Get-SessionFile "alice"))) {
        Invoke-Cli -Profile "alice" -CommandArgs @("login", "--user", "alice", "--password", $script:AlicePass) | Out-Null
    }
}

function Step3-ClientEncryption {
    Ensure-AliceLoggedIn
    Prepare-DemoWorkspace
    Write-Banner $script:UI.s3_banner

    Write-StepLabel $script:UI.s3_1_label
    Get-Content -Encoding UTF8 $script:SampleFile | ForEach-Object { Write-Host "    $_" -ForegroundColor White }

    Write-StepLabel $script:UI.s3_2_label
    $upRes = Invoke-Cli -Profile "alice" -CommandArgs @("upload", "--file", $script:SampleFile, "--password", $script:AlicePass)
    if ($upRes.Text -match 'note_id=([0-9a-fA-F]+)') {
        $script:NoteId = $Matches[1]
    }
    Invoke-Cli -Profile "alice" -CommandArgs @("list") | Out-Null

    if ([string]::IsNullOrEmpty($script:NoteId)) {
        Write-Host ("  " + $script:UI.s3_2_err_id) -ForegroundColor Red
        return
    }

    Write-StepLabel $script:UI.s3_3_label
    $blobFile = Join-Path $script:BlobsDir "$($script:NoteId).bin"
    Write-Host ("  " + ($script:UI.s3_3_blob_path -f $blobFile)) -ForegroundColor DarkCyan
    Format-Hex $blobFile | Select-Object -First 4 | Out-String | ForEach-Object { Write-Host $_ -ForegroundColor Gray }
    $foundPlain = [bool](Select-String -Path $blobFile -Pattern "Alice" -Quiet)
    Write-Host ("  " + ($script:UI.s3_3_search_res -f $foundPlain)) -ForegroundColor Green
    Write-Tip $script:UI.s3_3_tip

    Write-StepLabel $script:UI.s3_4_label
    $aliceOut = Join-Path $script:DemoDir "alice_decrypted.txt"
    Invoke-Cli -Profile "alice" -CommandArgs @("download", "--note", $script:NoteId, "--out", $aliceOut, "--password", $script:AlicePass) | Out-Null
    $hOrig = (Get-FileHash -Algorithm SHA256 $script:SampleFile).Hash
    $hDec  = (Get-FileHash -Algorithm SHA256 $aliceOut).Hash
    Write-Host ("    " + ($script:UI.s3_4_hash_orig -f $hOrig)) -ForegroundColor Cyan
    Write-Host ("    " + ($script:UI.s3_4_hash_dec  -f $hDec))  -ForegroundColor Cyan
    if ($hOrig -eq $hDec) {
        Write-Host ("    " + $script:UI.s3_4_match_ok) -ForegroundColor Green
    }

    Write-StepLabel $script:UI.s3_5_label
    $wrongOut = Join-Path $script:DemoDir "wrong_pass_out.txt"
    Remove-Item $wrongOut -ErrorAction SilentlyContinue
    Invoke-Cli -Profile "alice" -CommandArgs @("download", "--note", $script:NoteId, "--out", $wrongOut, "--password", "WrongPass999!") -ExpectError | Out-Null
    Write-Host ("    " + ($script:UI.s3_5_file_exists -f (Test-Path $wrongOut))) -ForegroundColor Green

    Write-StepLabel $script:UI.s3_6_label
    $stealOut = Join-Path $script:DemoDir "bob_steal.txt"
    Invoke-Cli -Profile "bob" -CommandArgs @("download", "--note", $script:NoteId, "--out", $stealOut, "--password", $script:BobPass) -ExpectError | Out-Null
}

function Ensure-NoteReady {
    Ensure-AliceLoggedIn
    if ([string]::IsNullOrEmpty($script:NoteId)) {
        Write-Host ("  " + $script:UI.auto_upload_note) -ForegroundColor Yellow
        $upRes = Invoke-Cli -Profile "alice" -CommandArgs @("upload", "--file", $script:SampleFile, "--password", $script:AlicePass)
        if ($upRes.Text -match 'note_id=([0-9a-fA-F]+)') {
            $script:NoteId = $Matches[1]
        }
    }
}

function Step4-E2ESharing {
    Ensure-NoteReady
    if ([string]::IsNullOrEmpty($script:NoteId)) { return }

    Write-Banner $script:UI.s4_banner

    Write-StepLabel $script:UI.s4_1_label
    $fpRes = Invoke-Cli -Profile "bob" -CommandArgs @("fingerprint")
    if ($fpRes.Text -match '([0-9a-f]{8}(?::[0-9a-f]{8}){7})') {
        $script:BobFp = $Matches[1]
    }

    Write-StepLabel $script:UI.s4_2_label
    $fakeFp = "00000000:00000000:00000000:00000000:00000000:00000000:00000000:00000000"
    Invoke-Cli -Profile "alice" -CommandArgs @(
        "share", "--note", $script:NoteId, "--to", "bob",
        "--ttl", "120", "--max-uses", "1",
        "--expect-fingerprint", $fakeFp, "--password", $script:AlicePass
    ) -ExpectError | Out-Null
    Write-Tip $script:UI.s4_2_tip

    Write-StepLabel $script:UI.s4_3_label
    $shareRes = Invoke-Cli -Profile "alice" -CommandArgs @(
        "share", "--note", $script:NoteId, "--to", "bob",
        "--ttl", "120", "--max-uses", "1",
        "--expect-fingerprint", $script:BobFp, "--password", $script:AlicePass
    )
    if ($shareRes.Text -match 'share_id:\s+(\S+)')  { $script:ShareId  = $Matches[1] }
    if ($shareRes.Text -match 'share_url:\s+(\S+)') { $script:ShareUrl = $Matches[1] }
    Write-Tip $script:UI.s4_3_tip

    Write-StepLabel $script:UI.s4_4_label
    Invoke-Cli -Profile "alice" -CommandArgs @("logout") | Out-Null
    Invoke-Cli -Profile "alice" -CommandArgs @("whoami") -ExpectError | Out-Null

    Write-StepLabel $script:UI.s4_5_label
    Invoke-Cli -Profile "bob" -CommandArgs @("received") | Out-Null
    $bobOut = Join-Path $script:DemoDir "bob_decrypted.txt"
    Invoke-Cli -Profile "bob" -CommandArgs @("open", "--url", $script:ShareUrl, "--out", $bobOut, "--password", $script:BobPass) | Out-Null

    $hOrig = (Get-FileHash -Algorithm SHA256 $script:SampleFile).Hash
    $hBob  = (Get-FileHash -Algorithm SHA256 $bobOut).Hash
    Write-Host ("    " + ($script:UI.s4_5_hash_orig -f $hOrig)) -ForegroundColor Cyan
    Write-Host ("    " + ($script:UI.s4_5_hash_bob  -f $hBob))  -ForegroundColor Cyan
    if ($hOrig -eq $hBob) {
        Write-Host ("    " + $script:UI.s4_5_match_ok) -ForegroundColor Green
    }
}

function Step5-AccessControlAndLogs {
    if ([string]::IsNullOrEmpty($script:ShareUrl)) {
        Write-Host ("  " + $script:UI.s5_auto_step4) -ForegroundColor Yellow
        Step4-E2ESharing
    }
    if ([string]::IsNullOrEmpty($script:ShareUrl)) { return }

    Write-Banner $script:UI.s5_banner

    Write-StepLabel $script:UI.s5_1_label
    $eveOut = Join-Path $script:DemoDir "eve_out.txt"
    Invoke-Cli -Profile "eve" -CommandArgs @("open", "--url", $script:ShareUrl, "--out", $eveOut, "--password", $script:EvePass) -ExpectError | Out-Null

    Write-StepLabel $script:UI.s5_2_label
    $bobOut2 = Join-Path $script:DemoDir "bob_out2.txt"
    Invoke-Cli -Profile "bob" -CommandArgs @("open", "--url", $script:ShareUrl, "--out", $bobOut2, "--password", $script:BobPass) -ExpectError | Out-Null
    Write-Tip $script:UI.s5_2_tip

    Write-StepLabel $script:UI.s5_3_label
    Invoke-Cli -Profile "bob" -CommandArgs @("share-logs", "--share", $script:ShareId) -ExpectError | Out-Null

    Write-StepLabel $script:UI.s5_4_label
    Invoke-Cli -Profile "alice" -CommandArgs @("login", "--user", "alice", "--password", $script:AlicePass) | Out-Null
    Invoke-Cli -Profile "alice" -CommandArgs @("share-logs", "--share", $script:ShareId) | Out-Null
    Write-Tip $script:UI.s5_4_tip
}

function Step6-TtlSelfDestructAndCleanup {
    Ensure-NoteReady
    Prepare-DemoWorkspace
    if (-not (Test-Path (Get-SessionFile "alice"))) {
        Invoke-Cli -Profile "alice" -CommandArgs @("login", "--user", "alice", "--password", $script:AlicePass) | Out-Null
    }

    Write-Banner $script:UI.s6_banner

    Write-StepLabel $script:UI.s6_1_label
    $shortRes = Invoke-Cli -Profile "alice" -CommandArgs @(
        "share", "--note", $script:NoteId, "--to", "bob", "--ttl", "4", "--password", $script:AlicePass
    )
    $shortUrl = ""
    if ($shortRes.Text -match 'share_url:\s+(\S+)') { $shortUrl = $Matches[1] }

    Write-Host ("    " + $script:UI.s6_1_countdown) -ForegroundColor Yellow
    for ($s = 5; $s -ge 1; $s--) {
        Write-Host -NoNewline "    ...$s " -ForegroundColor DarkYellow
        Start-Sleep -Seconds 1
    }
    Write-Host ""
    if (-not [string]::IsNullOrEmpty($shortUrl)) {
        $lateOut = Join-Path $script:DemoDir "bob_late.txt"
        Invoke-Cli -Profile "bob" -CommandArgs @("open", "--url", $shortUrl, "--out", $lateOut, "--password", $script:BobPass) -ExpectError | Out-Null
    }

    Write-StepLabel $script:UI.s6_2_label
    $ttlRes = Invoke-Cli -Profile "alice" -CommandArgs @("upload", "--file", $script:TempTtlFile, "--ttl", "3", "--password", $script:AlicePass)
    $ttlNoteId = ""
    if ($ttlRes.Text -match 'note_id=([0-9a-fA-F]+)') { $ttlNoteId = $Matches[1] }
    $ttlBlob = Join-Path $script:BlobsDir "$ttlNoteId.bin"
    Write-Host ("    " + ($script:UI.s6_2_before -f (Test-Path $ttlBlob))) -ForegroundColor Cyan

    Write-Host ("    " + $script:UI.s6_2_wait) -ForegroundColor Yellow
    Start-Sleep -Seconds 4
    Invoke-Cli -Profile "alice" -CommandArgs @("list") | Out-Null
    Write-Host ("    " + ($script:UI.s6_2_after -f (Test-Path $ttlBlob))) -ForegroundColor Green
    Write-Tip $script:UI.s6_2_tip

    Write-StepLabel $script:UI.s6_3_label
    $revRes = Invoke-Cli -Profile "alice" -CommandArgs @(
        "share", "--note", $script:NoteId, "--to", "bob", "--ttl", "300", "--password", $script:AlicePass
    )
    if ($revRes.Text -match 'share_id:\s+(\S+)') {
        $revId = $Matches[1]
        Invoke-Cli -Profile "alice" -CommandArgs @("unshare", "--share", $revId) | Out-Null
        Invoke-Cli -Profile "bob"   -CommandArgs @("open", "--url", $revId, "--out", (Join-Path $script:DemoDir "revoked.txt"), "--password", $script:BobPass) -ExpectError | Out-Null
    }

    Invoke-Cli -Profile "alice" -CommandArgs @("shares")       | Out-Null
    Invoke-Cli -Profile "alice" -CommandArgs @("purge-shares") | Out-Null
    Invoke-Cli -Profile "alice" -CommandArgs @("delete", "--note", $script:NoteId) | Out-Null
    $remainBlobs = @(Get-ChildItem $script:BlobsDir -ErrorAction SilentlyContinue).Count
    Write-Host ("    " + ($script:UI.s6_3_remain -f $remainBlobs)) -ForegroundColor Green

    $script:NoteId   = ""
    $script:ShareId  = ""
    $script:ShareUrl = ""
}

function Step7-RunCTest {
    Write-Banner $script:UI.s7_banner
    if (-not (Get-Command ctest -ErrorAction SilentlyContinue)) {
        Write-Host ("  " + $script:UI.s7_no_ctest) -ForegroundColor Red
        return
    }
    Write-Tip $script:UI.s7_tip
    Write-Host "  $ ctest --test-dir build --output-on-failure -V" -ForegroundColor DarkCyan
    Write-Host ""
    Push-Location $script:RootDir
    try {
        & ctest --test-dir build --output-on-failure -V
    } finally {
        Pop-Location
    }
}

function Step8-ExtraScenarios {
    Ensure-AliceLoggedIn

    while ($true) {
        Write-Banner $script:UI.s8_banner
        Write-Host $script:UI.s8_opt1
        Write-Host $script:UI.s8_opt2
        Write-Host $script:UI.s8_opt3
        Write-Host $script:UI.s8_opt4
        Write-Host ""
        $sub = (Read-Host $script:UI.s8_prompt).Trim()

        switch ($sub) {
            "1" {
                Write-StepLabel $script:UI.s8_1_label
                for ($i = 1; $i -le 6; $i++) {
                    Write-Host ($script:UI.s8_1_try -f $i) -ForegroundColor Yellow
                    Invoke-Cli -Profile "eve" -CommandArgs @("login", "--user", "eve", "--password", "SaiMatKhau${i}!") -ExpectError | Out-Null
                }
                Write-Tip $script:UI.s8_1_tip
                Wait-Continue $script:UI.s8_wait_back
            }
            "2" {
                if (-not (Test-Path $script:ReportPdf)) {
                    Write-Host ("  " + $script:UI.s8_2_nopdf) -ForegroundColor Red
                } else {
                    Write-StepLabel $script:UI.s8_2_label
                    $res = Invoke-Cli -Profile "alice" -CommandArgs @("upload", "--file", $script:ReportPdf, "--password", $script:AlicePass)
                    if ($res.Text -match 'note_id=([0-9a-fA-F]+)') {
                        $pdfId = $Matches[1]
                        $pdfOut = Join-Path $script:DemoDir "report_decrypted.pdf"
                        Invoke-Cli -Profile "alice" -CommandArgs @("download", "--note", $pdfId, "--out", $pdfOut, "--password", $script:AlicePass) | Out-Null
                        $h1 = (Get-FileHash -Algorithm SHA256 $script:ReportPdf).Hash
                        $h2 = (Get-FileHash -Algorithm SHA256 $pdfOut).Hash
                        Write-Host ("    " + ($script:UI.s8_2_h1 -f $h1)) -ForegroundColor Cyan
                        Write-Host ("    " + ($script:UI.s8_2_h2 -f $h2)) -ForegroundColor Cyan
                        if ($h1 -eq $h2) {
                            Write-Host ("    " + $script:UI.s8_2_ok) -ForegroundColor Green
                        }
                    }
                }
                Wait-Continue $script:UI.s8_wait_back
            }
            "3" {
                $sess = Get-SessionFile "alice"
                Write-StepLabel ($script:UI.s8_3_label -f $sess)
                if (Test-Path $sess) {
                    Get-Content $sess | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
                    Write-Tip $script:UI.s8_3_tip
                } else {
                    Write-Host ("  " + $script:UI.s8_3_nosess) -ForegroundColor Yellow
                }
                Wait-Continue $script:UI.s8_wait_back
            }
            "4" {
                return
            }
            default {
                Write-Host ("  " + $script:UI.s8_invalid) -ForegroundColor Red
            }
        }
    }
}

function Run-FullGuidedDemo {
    Reset-DemoData
    Step1-StartServer;               Wait-Continue $script:UI.full_w1
    Step2-Auth;                      Wait-Continue $script:UI.full_w2
    Step3-ClientEncryption;          Wait-Continue $script:UI.full_w3
    Step4-E2ESharing;                Wait-Continue $script:UI.full_w4
    Step5-AccessControlAndLogs;      Wait-Continue $script:UI.full_w5
    Step6-TtlSelfDestructAndCleanup; Wait-Continue $script:UI.full_w6
    Step7-RunCTest
    Write-Host ""
    Write-Host ("  " + $script:UI.full_done) -ForegroundColor Green
}

# ==============================================================================
# MAIN MENU LOOP
# ==============================================================================
Ensure-MsysPath
if (-not (Ensure-Binaries)) {
    Write-Host $script:UI.err_stop_no_bins -ForegroundColor Red
    exit 1
}

try {
    while ($true) {
        $srvStatus = if (Is-ServerRunning) { $script:UI.menu_srv_on -f $script:ServerUrl } else { $script:UI.menu_srv_off }
        $noteShort = if ([string]::IsNullOrEmpty($script:NoteId)) { $script:UI.menu_note_none } else { $script:NoteId.Substring(0, [Math]::Min(12, $script:NoteId.Length)) + "..." }

        Write-Host ""
        Write-Host "========================================================================" -ForegroundColor Cyan
        Write-Host ("     " + $script:UI.menu_title) -ForegroundColor White
        Write-Host "========================================================================" -ForegroundColor Cyan
        Write-Host ($script:UI.menu_status -f $srvStatus, $noteShort) -ForegroundColor DarkGray
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkCyan
        Write-Host $script:UI.menu_A -ForegroundColor Green
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkCyan
        Write-Host $script:UI.menu_1
        Write-Host $script:UI.menu_2
        Write-Host $script:UI.menu_3
        Write-Host $script:UI.menu_4
        Write-Host $script:UI.menu_5
        Write-Host $script:UI.menu_6
        Write-Host $script:UI.menu_7
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkCyan
        Write-Host $script:UI.menu_8 -ForegroundColor Yellow
        Write-Host $script:UI.menu_9
        Write-Host $script:UI.menu_0
        Write-Host "========================================================================" -ForegroundColor Cyan

        $choice = (Read-Host $script:UI.menu_prompt).Trim().ToUpperInvariant()
        switch ($choice) {
            "A" { Run-FullGuidedDemo;              Wait-Continue $script:UI.press_enter_menu }
            "1" { Step1-StartServer;               Wait-Continue $script:UI.press_enter_menu }
            "2" { Step2-Auth;                      Wait-Continue $script:UI.press_enter_menu }
            "3" { Step3-ClientEncryption;          Wait-Continue $script:UI.press_enter_menu }
            "4" { Step4-E2ESharing;                Wait-Continue $script:UI.press_enter_menu }
            "5" { Step5-AccessControlAndLogs;      Wait-Continue $script:UI.press_enter_menu }
            "6" { Step6-TtlSelfDestructAndCleanup; Wait-Continue $script:UI.press_enter_menu }
            "7" { Step7-RunCTest;                  Wait-Continue $script:UI.press_enter_menu }
            "8" { Step8-ExtraScenarios }
            "9" { Reset-DemoData; Write-Host ("  " + $script:UI.menu_reset_ok) -ForegroundColor Green }
            "0" { break }
            default { Write-Host ("  " + $script:UI.menu_invalid) -ForegroundColor Red }
        }
        if ($choice -eq "0") { break }
    }
} finally {
    Stop-DemoServer
    Write-Host ""
    Write-Host $script:UI.menu_exit -ForegroundColor Cyan
}
