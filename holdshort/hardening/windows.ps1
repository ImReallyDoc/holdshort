# Holdshort hardened install for Windows. Review, then run in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File windows.ps1 [-LockConfigs]
# Admin-owned install + organization policy in ProgramData; the gateway runs as the limited
# local account 'holdshort-svc'. Standard users can read the install and the policy but can't
# change them, and can't read the gateway's secrets at all.
param([switch]$LockConfigs)
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run as Administrator" }
$base = Join-Path $env:ProgramData "Holdshort"
$svc = "holdshort-svc"
# Well-known groups by SID, so this works on Windows in any language.
$Admins = "*S-1-5-32-544"; $System = "*S-1-5-18"; $Users = "*S-1-5-32-545"
function Set-Access($path, $grants) {
  & icacls $path /inheritance:r /grant:r @grants | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "couldn't set permissions on $path" }
}

Write-Host "1/5 limited service account '$svc'"
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$pw = [Convert]::ToBase64String($bytes) + "aA1!"
$secure = ConvertTo-SecureString $pw -AsPlainText -Force
if (-not (Get-LocalUser -Name $svc -ErrorAction SilentlyContinue)) {
  New-LocalUser -Name $svc -Password $secure -PasswordNeverExpires -AccountNeverExpires -UserMayNotChangePassword -Description "Holdshort gateway" | Out-Null
} else { Set-LocalUser -Name $svc -Password $secure }
# A new account isn't allowed to run scheduled tasks until it has the "Log on as a batch job" right.
# Windows doesn't add it for us, so add it to this computer's policy (keeping whoever already has it).
$sid = (Get-LocalUser -Name $svc).SID.Value
$inf = Join-Path $env:TEMP "holdshort-rights.inf"; $sdb = Join-Path $env:TEMP "holdshort-rights.sdb"
& secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
if ($LASTEXITCODE -ne 0) { throw "couldn't read this computer's user-rights policy (secedit)" }
$current = "$((Get-Content $inf | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }) -replace '^SeBatchLogonRight\s*=\s*', '')".Trim()
if ($current -notmatch [regex]::Escape($sid)) {
  $value = if ($current) { "$current,*$sid" } else { "*$sid" }
  Set-Content $inf -Encoding Unicode -Value @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]', "SeBatchLogonRight = $value")
  & secedit /configure /db $sdb /cfg $inf /areas USER_RIGHTS | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "couldn't give '$svc' the right to run as a background task (secedit)" }
}
Remove-Item $inf, $sdb, "$env:TEMP\holdshort-rights.jfm" -ErrorAction SilentlyContinue

Write-Host "2/5 admin-owned install in $base"
New-Item -ItemType Directory -Force -Path $base, "$base\gateway", "$base\state" | Out-Null
$venvPy = "$base\app\Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
  # HOLDSHORT_PYTHON picks the Python to use; otherwise the first one found that is new enough.
  $py = $null
  $tries = @()
  if ($env:HOLDSHORT_PYTHON) { $tries += @{ Exe = $env:HOLDSHORT_PYTHON; Pre = @() } }
  $tries += @{ Exe = "py"; Pre = @("-3") }
  $tries += @{ Exe = "python"; Pre = @() }
  $tries += @{ Exe = "python3"; Pre = @() }
  foreach ($c in $tries) {
    $exe = $c.Exe; $more = $c.Pre
    try { & $exe @more -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"; if ($LASTEXITCODE -eq 0) { $py = $c; break } } catch {}
  }
  if (-not $py) { throw "Python 3.11 or newer is required (or set HOLDSHORT_PYTHON to the path of python.exe)" }
  $exe = $py.Exe; $more = $py.Pre
  $where = & $exe @more -c "import sys; print(sys.base_prefix)"
  if ($where -like "$env:SystemDrive\Users\*") {
    throw "That Python ($where) is installed for one user only, so the service account can't run it. Install Python for all users, or set HOLDSHORT_PYTHON to one that is."
  }
  & $exe @more -m venv "$base\app"
  if ($LASTEXITCODE -ne 0) { throw "couldn't create the Python environment" }
}
# HOLDSHORT_WHEEL installs from a wheel file instead of PyPI (add [cloud] to keep the cloud extras).
$src = if ($env:HOLDSHORT_WHEEL) { $env:HOLDSHORT_WHEEL } else { "holdshort[cloud]" }
& $venvPy -m pip install --quiet --upgrade $src
if ($LASTEXITCODE -ne 0) { throw "Couldn't install Holdshort. To install from a wheel file instead of PyPI, set HOLDSHORT_WHEEL to its path." }

Write-Host "3/5 organization policy (users can only make it stricter)"
if (-not (Test-Path "$base\policy.toml")) {
  Set-Content "$base\policy.toml" "[defaults]`nhigh = `"ask`"`ndangerous_args = `"ask`"`n[protect]`nenabled = true" -Encoding ASCII
}
# Admins and SYSTEM can change things; everyone else can only read and run.
Set-Access $base @("${Admins}:(OI)(CI)F", "${System}:(OI)(CI)F", "${Users}:(OI)(CI)RX", "${svc}:(OI)(CI)RX")

Write-Host "4/5 gateway config (secrets) readable only by '$svc'"
if (-not (Test-Path "$base\gateway\gateway.toml")) {
  & $venvPy -c "import sys, pathlib; from holdshort.gateway import EXAMPLE; pathlib.Path(sys.argv[1]).write_text(EXAMPLE, encoding='utf-8')" "$base\gateway\gateway.toml"
  if ($LASTEXITCODE -ne 0) { throw "couldn't write the gateway config" }
}
Set-Access "$base\gateway" @("${Admins}:(OI)(CI)F", "${System}:(OI)(CI)F", "${svc}:(OI)(CI)RX")
Set-Access "$base\state" @("${Admins}:(OI)(CI)F", "${System}:(OI)(CI)F", "${svc}:(OI)(CI)M")

Write-Host "5/5 background task (runs as '$svc', starts with Windows)"
$launcher = "$base\gateway.cmd"
Set-Content $launcher "@echo off`r`nset HOLDSHORT_HOME=$base\state`r`nset HOLDSHORT_GATEWAY_CONFIG=$base\gateway\gateway.toml`r`n`"$base\app\Scripts\holdshort.exe`" gateway serve" -Encoding ASCII
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c `"$launcher`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Stop-ScheduledTask -TaskName "Holdshort Gateway" -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName "Holdshort Gateway" -Action $action -Trigger $trigger -Settings $settings -User "$env:COMPUTERNAME\$svc" -Password $pw -Force | Out-Null
Start-ScheduledTask -TaskName "Holdshort Gateway"
& "$base\app\Scripts\holdshort.exe" gateway check --config "$base\gateway\gateway.toml" --wait 45
if ($LASTEXITCODE -ne 0) {
  $info = Get-ScheduledTaskInfo -TaskName "Holdshort Gateway"
  $state = (Get-ScheduledTask -TaskName "Holdshort Gateway").State
  throw "The gateway didn't start (task state $state, last result $($info.LastTaskResult)). Open Task Scheduler and look at the 'Holdshort Gateway' task's history."
}

if ($LockConfigs) {
  Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Claude\claude_desktop_config.json", "$env:SystemDrive\Users\*\.cursor\mcp.json" -ErrorAction SilentlyContinue |
    ForEach-Object { & icacls $_.FullName /deny "${Users}:(W,D)" | Out-Null; Write-Host "   locked $($_.FullName)" }
} else { Write-Host "App configs left unlocked (pass -LockConfigs so no user program can unwrap Holdshort)" }
Write-Host "Done. Edit $base\gateway\gateway.toml, then create agent tokens in an elevated PowerShell:"
Write-Host "   `$env:HOLDSHORT_HOME = `"$base\state`"; & `"$base\app\Scripts\holdshort.exe`" gateway token add <app>"
