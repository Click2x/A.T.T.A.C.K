# A.T.T.A.C.K. bootstrap for Windows PowerShell 5.1+. Re-run any time: it self-updates via git pull.
$ErrorActionPreference = 'Stop'
$Repo = if ($env:ATTACK_REPO) { $env:ATTACK_REPO } else { 'https://github.com/Click2x/a.t.t.a.c.k.git' }
$Dest = if ($env:ATTACK_HOME) { $env:ATTACK_HOME } else { Join-Path $env:USERPROFILE '.attack' }

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host 'git not found. Installing via winget...'
    winget install --id Git.Git -e --source winget
    Write-Host 'Reopen PowerShell and re-run this script.'; return
}
$py = $null
foreach ($c in @('py -3.13','py -3.12','py -3.11','python')) {
    try { $v = & cmd /c "$c -c ""import sys;print(sys.version_info>=(3,11))"" 2>nul"; if ($v -eq 'True') { $py = $c; break } } catch {}
}
if (-not $py) {
    Write-Host 'Python 3.11+ not found. Installing via winget...'
    winget install --id Python.Python.3.12 -e --source winget
    Write-Host 'Reopen PowerShell and re-run this script.'; return
}
if (Test-Path (Join-Path $Dest '.git')) { git -C $Dest pull --ff-only } else { git clone $Repo $Dest }
$venv = Join-Path $Dest '.venv'
if (-not (Test-Path $venv)) { & cmd /c "$py -m venv ""$venv""" }
& (Join-Path $venv 'Scripts\pip.exe') install -q -e $Dest
$bin = Join-Path $venv 'Scripts'
$user = [Environment]::GetEnvironmentVariable('Path','User')
if ($user -notlike "*$bin*") { [Environment]::SetEnvironmentVariable('Path', "$user;$bin", 'User') }
Write-Host "Installed. Open a NEW PowerShell and run: attack doctor --install"
