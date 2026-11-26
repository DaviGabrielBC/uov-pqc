<#
    build.ps1 -- build and run the unit tests (Windows PowerShell 5.1+).

    Every test/test_<name>.c is compiled together with every src/*.c, once per
    UOV instance (4 parameter sets x 3 variants = 12), and then run.
    A test whose first lines contain "// build: once" does not depend on the
    instance and is built and run only once.

    Exit code of a test binary (see test/check.h):
        0 = PASS, 1 = FAIL, 2 = EMPTY (no check ran), anything else = CRASH.

    Usage (from anywhere):
        powershell -ExecutionPolicy Bypass -File scripts/build.ps1                    # all tests, the 3 uov-Is instances
        powershell -ExecutionPolicy Bypass -File scripts/build.ps1 -Instance *        # all 12 instances
        powershell -ExecutionPolicy Bypass -File scripts/build.ps1 -Test params       # only test/test_params.c
        powershell -ExecutionPolicy Bypass -File scripts/build.ps1 -Instance Ip-*     # only the 3 uov-Ip instances
        powershell -ExecutionPolicy Bypass -File scripts/build.ps1 -Release           # -O2 instead of debug + UBSan
        powershell -ExecutionPolicy Bypass -File scripts/build.ps1 -Werror            # warnings fail the build

    Compiler, first one found: clang, gcc, then "python -m ziglang cc"
    (pip install ziglang==0.13.0).  Zig gets a short cache path because deep
    paths overflow Windows' MAX_PATH (260) inside its cache.
#>
param(
    [string]$Test = '*',
    [string]$Instance = 'Is-*',     # only uov-Is is implemented (params.h stops with #error for the others)
    [switch]$Release,
    [switch]$Werror
)

$ErrorActionPreference = 'Stop'
$root  = Split-Path -Parent $PSScriptRoot
$src   = Join-Path $root 'src'
$tests = Join-Path $root 'test'
$build = Join-Path $root $(if ($Release) { 'build\release' } else { 'build\debug' })
New-Item -ItemType Directory -Force -Path $build | Out-Null

# ---- the 12 instances --------------------------------------------------------
# The -D macro that selects each parameter set / variant in src/params.h.
# These are pqov's names; if your params.h uses other names, change them here.
$ParamSets = [ordered]@{
    'Ip'  = '_OV256_119_45'
    'Is'  = '_OV16_160_64'
    'III' = '_OV256_193_72'
    'V'   = '_OV256_259_96'
}
$Variants = [ordered]@{
    'classic' = '_OV_CLASSIC'
    'pkc'     = '_OV_PKC'
    'pkc-skc' = '_OV_PKC_SKC'
}

$instances = @()
foreach ($p in $ParamSets.Keys) {
    foreach ($v in $Variants.Keys) {
        $name = "$p-$v"
        if ($name -like $Instance) {
            $instances += [pscustomobject]@{ Name = $name; Defines = @("-D$($ParamSets[$p])", "-D$($Variants[$v])") }
        }
    }
}
if ($instances.Count -eq 0) {
    $all = foreach ($p in $ParamSets.Keys) { foreach ($v in $Variants.Keys) { "$p-$v" } }
    throw "No instance matches '$Instance'. Instances: $($all -join ', ')"
}

# ---- compiler ----------------------------------------------------------------
function Have($name) { return [bool](Get-Command $name -ErrorAction SilentlyContinue) }

$cc = $null
$kind = $null
if     (Have 'clang') { $cc = @('clang'); $kind = 'clang' }
elseif (Have 'gcc')   { $cc = @('gcc');   $kind = 'gcc' }
else {
    # A machine may have several Pythons; take the first one that has ziglang.
    $candidates = @('python', 'py')
    Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue |
        ForEach-Object { $candidates += $_.FullName }
    foreach ($c in $candidates) {
        if (-not (Have $c)) { continue }
        $savedEAP = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & $c -c "import ziglang" 2>&1 | Out-Null
        $ok = ($LASTEXITCODE -eq 0)
        $ErrorActionPreference = $savedEAP
        if ($ok) { $cc = @($c, '-m', 'ziglang', 'cc'); $kind = 'zig'; break }
    }
    if (-not $cc) {
        throw "No C compiler found. Install LLVM/clang or MinGW gcc, or run 'pip install ziglang==0.13.0'."
    }
    $env:ZIG_GLOBAL_CACHE_DIR = 'C:\zig-cache\g'
    $env:ZIG_LOCAL_CACHE_DIR  = 'C:\zig-cache\l'
    New-Item -ItemType Directory -Force -Path $env:ZIG_GLOBAL_CACHE_DIR, $env:ZIG_LOCAL_CACHE_DIR | Out-Null
}
$ccExe  = $cc[0]
$ccArgs = @(); if ($cc.Count -gt 1) { $ccArgs = $cc[1..($cc.Count - 1)] }

$flags = @('-std=c11', '-Wall', '-Wextra', '-Wpedantic', '-Wconversion', '-Wshadow', '-I', $src, '-I', $tests)
if ($Release) {
    $flags += @('-O2')
} else {
    # Debug: undefined behaviour (overflowing shifts, out-of-range indices that the
    # compiler can see, ...) stops the program with an illegal instruction.
    $flags += @('-O0', '-g', '-fsanitize=undefined')
    if ($kind -eq 'gcc') { $flags += @('-fsanitize-undefined-trap-on-error') }
    else                 { $flags += @('-fsanitize-trap=undefined') }
}
if ($Werror) { $flags += @('-Werror') }

# Libraries, placed after the source files on the command line.
# bcrypt: Windows' crypto API, which holds BCryptGenRandom (used by src/randombytes.c).
$libs = @('-lbcrypt')

# Runs the compiler; returns @{ Code; Output }.  Windows PowerShell turns native
# stderr lines into error records under 2>&1, so the preference is relaxed here.
function Invoke-Compiler($arguments) {
    $savedEAP = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $text = & $ccExe @ccArgs @arguments 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $savedEAP
    return @{ Code = $code; Output = (@($text) -join "`n").Trim() }
}

function Explain-Crash([string]$hex) {
    switch ($hex) {
        '0xC000001D' { return 'illegal instruction: undefined behaviour caught by UBSan (debug build)' }
        '0xC0000005' { return 'access violation: bad pointer or out-of-bounds access' }
        '0xC00000FD' { return 'stack overflow: a large array on the stack? (keys must go on the heap)' }
        '0xC0000094' { return 'integer division by zero' }
        default      { return 'unexpected exit code' }
    }
}

# ---- tests -------------------------------------------------------------------
$testFiles = @(Get-ChildItem -Path $tests -Filter "test_$Test.c" -ErrorAction SilentlyContinue | Sort-Object Name)
if ($testFiles.Count -eq 0) { throw "No test matches test/test_$Test.c" }
$srcFiles = @()
if (Test-Path $src) { $srcFiles = @(Get-ChildItem -Path $src -Filter '*.c' | Sort-Object Name | ForEach-Object { $_.FullName }) }

Write-Host "Compiler : $($cc -join ' ')"
Write-Host "Mode     : $(if ($Release) { 'release (-O2)' } else { 'debug (-O0 -g, UBSan trap)' })"
Write-Host "Sources  : $(if ($srcFiles.Count) { ($srcFiles | ForEach-Object { Split-Path -Leaf $_ }) -join ', ' } else { '(no src/*.c yet)' })"
Write-Host ""

$results = @()
foreach ($tf in $testFiles) {
    $once = [bool](Get-Content $tf.FullName -TotalCount 15 | Select-String -Pattern '^\s*//\s*build:\s*once' -Quiet)
    $runFor = if ($once) { @($instances[0]) } else { $instances }
    $lastShown = $null

    foreach ($inst in $runFor) {
        $label = if ($once) { '(once)' } else { $inst.Name }
        $exe = Join-Path $build "$($tf.BaseName)-$($inst.Name).exe"
        Write-Host "--- $($tf.BaseName)  [$label]"

        $r = Invoke-Compiler ($flags + $inst.Defines + @($tf.FullName) + $srcFiles + $libs + @('-o', $exe))
        # Print compiler messages, but not the same block twice in a row.
        if ($r.Output -and $r.Output -ne $lastShown) { Write-Host $r.Output; $lastShown = $r.Output }

        if ($r.Code -ne 0) {
            $status = 'BUILD ERROR'
        } else {
            $savedEAP = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            & $exe
            $code = $LASTEXITCODE
            $ErrorActionPreference = $savedEAP
            $status = switch ($code) { 0 { 'PASS' } 1 { 'FAIL' } 2 { 'EMPTY' } default { 'CRASH {0}' -f ('0x{0:X8}' -f $code) } }
            if ($status -eq 'PASS' -and $r.Output) { $status = 'PASS (warnings)' }
            if ($status -like 'CRASH*') { Write-Host "  $status $(Explain-Crash $status.Substring(6))" }
        }
        $results += [pscustomobject]@{ Test = $tf.BaseName; Instance = $label; Status = $status }
    }
    Write-Host ""
}

# ---- summary: one line per test and status -----------------------------------
Write-Host "==== summary"
foreach ($g in ($results | Group-Object Test)) {
    foreach ($s in ($g.Group | Group-Object Status)) {
        $who = if ($s.Count -eq $g.Group.Count -and $s.Count -gt 1) {
            "all $($s.Count) instances"
        } else {
            ($s.Group | ForEach-Object { $_.Instance }) -join ', '
        }
        Write-Host ("{0,-22} {1,-16} {2}" -f $g.Name, $s.Name, $who)
    }
}
$bad = @($results | Where-Object { $_.Status -notlike 'PASS*' }).Count
Write-Host ""
if ($bad -eq 0) { Write-Host "OK: $($results.Count) run(s) passed." }
else            { Write-Host "NOT OK: $bad of $($results.Count) run(s) did not pass." }
exit $(if ($bad -eq 0) { 0 } else { 1 })
