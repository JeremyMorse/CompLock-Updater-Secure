# Builds the security tests (tests/SecurityTests.cs with the app's own sources) and runs them. Offline: no game, Steam or site needed.
#   powershell -ExecutionPolicy Bypass -File tests\security.ps1 [-Live]
# -Live also checks that the site's current pack data passes the app's checks, so a release isn't made that refuses the real pack.
param([switch]$Live)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$work = Join-Path $env:TEMP ("complock-sec-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null
try {
    $stamp = Join-Path $work "Build.cs"
    [IO.File]::WriteAllText($stamp, 'namespace CompLock { static class Build { public const string Date = "test"; } }')
    $exe = Join-Path $work "SecurityTests.exe"
    $src = @(Get-ChildItem (Join-Path $root "src") -Filter *.cs | ForEach-Object { $_.FullName })
    & $csc /nologo /target:exe /platform:anycpu /warn:4 "/out:$exe" /main:CompLock.SecurityTests `
        /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll @src (Join-Path $root "tests\SecurityTests.cs") $stamp
    if ($LASTEXITCODE) { throw "the tests didn't build" }
    & $exe
    $failed = $LASTEXITCODE

    if ($Live) {
        "the site's pack data"
        $app = Join-Path $work "CompLock.exe"
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "build.ps1") $app | Out-Null
        if ($LASTEXITCODE) { throw "the app didn't build" }
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $html = (Invoke-WebRequest -Uri "https://deadlockconfig.com/" -UseBasicParsing).Content
        $m = [regex]::Match($html, '<script id="pack-data" type="application/json">(.*?)</script>', 'Singleline')
        if (-not $m.Success) { throw "the site's main page has no pack data" }
        $data = Join-Path $work "pack-data.json"; $out = Join-Path $work "out.json"
        [IO.File]::WriteAllText($data, $m.Groups[1].Value, (New-Object Text.UTF8Encoding $false))
        $env:COMPLOCK_HOME = Join-Path $work "home"
        $p = Start-Process -FilePath $app -ArgumentList @("--gameinfo", "`"$data`"", "@default", "`"$out`"") -Wait -PassThru -WindowStyle Hidden `
            -RedirectStandardError (Join-Path $work "err.txt")
        if ($p.ExitCode -eq 0 -and (Test-Path $out)) { "  ok    the site's current pack data passes every check" }
        else { "  FAIL  the site's current pack data is refused: $(Get-Content (Join-Path $work 'err.txt') -Raw)"; $failed = 1 }
    }
    exit $failed
}
finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
