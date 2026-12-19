# Holdshort installer for Windows (PowerShell 5+). No admin rights needed.
#   & ([scriptblock]::Create((irm __HOLDSHORT_CLOUD_URL__/install.ps1))) -Connect XXXX-XXXX-XXXX-XXXX
param([string]$Connect = "", [switch]$NoWrap)
$ErrorActionPreference = "Stop"
$Cloud = "__HOLDSHORT_CLOUD_URL__"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 }
catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }

function Fail($m) { Write-Host "Holdshort install failed: $m" -ForegroundColor Red; exit 1 }
Write-Host "Installing Holdshort..." -ForegroundColor Cyan

$py = $null
# HOLDSHORT_PYTHON picks the Python to use; otherwise the first one found that is new enough.
$tries = @()
if ($env:HOLDSHORT_PYTHON) { $tries += @{ Exe = $env:HOLDSHORT_PYTHON; Pre = @() } }
$tries += @{ Exe = "py"; Pre = @("-3") }
$tries += @{ Exe = "python"; Pre = @() }
$tries += @{ Exe = "python3"; Pre = @() }
foreach ($c in $tries) {
  $exe = $c.Exe; $more = $c.Pre
  try {
    & $exe @more -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
    if ($LASTEXITCODE -eq 0) { $py = $c; break }
  } catch {}
}
if (-not $py) { Fail "Python 3.11 or newer is needed. Install it from https://www.python.org/downloads/ (tick 'Add to PATH'), then run this again." }

$home_ = if ($env:HOLDSHORT_HOME) { $env:HOLDSHORT_HOME } else { Join-Path $HOME ".holdshort" }
$app = Join-Path $home_ "app"
New-Item -ItemType Directory -Force -Path $home_ | Out-Null
$exe = $py.Exe; $more = $py.Pre
& $exe @more -m venv $app
if ($LASTEXITCODE -ne 0) { Fail "couldn't create a Python environment" }

$meta = Invoke-RestMethod "$Cloud/api/v1/agent"
$tmp = Join-Path ([IO.Path]::GetTempPath()) $meta.wheel
Invoke-WebRequest "$Cloud/download/$($meta.wheel)" -OutFile $tmp -UseBasicParsing
$stream = [IO.File]::OpenRead($tmp)
try { $got = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($stream) | ForEach-Object { $_.ToString("x2") }) }
finally { $stream.Dispose() }
if ($got -ne $meta.sha256) { Remove-Item $tmp; Fail "the download's checksum didn't match; not installing it" }
& (Join-Path $app "Scripts\python.exe") -m pip install --quiet --upgrade "$tmp[cloud]"
if ($LASTEXITCODE -ne 0) { Fail "pip install failed" }
Remove-Item $tmp

$bin = Join-Path $home_ "bin"
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Set-Content -Path (Join-Path $bin "holdshort.cmd") -Value "@`"$app\Scripts\holdshort.exe`" %*" -Encoding ASCII
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
# HOLDSHORT_SKIP_PATH=1 leaves your PATH alone (run it as <HOLDSHORT_HOME>\bin\holdshort.cmd).
if (-not $env:HOLDSHORT_SKIP_PATH -and -not ($userPath -split ";" | Where-Object { $_ -eq $bin })) {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$bin", "User")
  $env:Path = "$env:Path;$bin"
}

$holdshort = Join-Path $app "Scripts\holdshort.exe"
if (-not $NoWrap) { & $holdshort wrap }
if ($Connect) { & $holdshort connect $Cloud $Connect; if ($LASTEXITCODE -ne 0) { Fail "couldn't connect this device (is the code still valid?)" } }

Write-Host "Holdshort is installed." -ForegroundColor Green
Write-Host "  - Restart your AI apps (Claude, Cursor, VS Code...) so protection takes effect."
Write-Host "  - Check anytime with:  holdshort doctor   (open a new PowerShell window first)"
if ($Connect) { Write-Host "  - Approve actions from your phone at $Cloud/app/approvals" }
