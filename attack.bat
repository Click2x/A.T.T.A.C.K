@echo off
rem A.T.T.A.C.K. launcher (ALPHA). Double-click or run from cmd. Installs everything it needs, then shows a menu.
setlocal EnableExtensions EnableDelayedExpansion
title A.T.T.A.C.K. (ALPHA)
set "REPO=https://github.com/Click2x/a.t.t.a.c.k"
set "HOMEDIR=%USERPROFILE%\.attack"
set "VENV=%HOMEDIR%\.venv"
set "ATTACK=%VENV%\Scripts\attack.exe"
set "SERIALARG="

if not exist "%ATTACK%" (
  echo First run: setting up A.T.T.A.C.K. ^(Python, code, adb^). This takes a minute.
  call :bootstrap || goto :fail
  echo Downloading Google platform-tools ^(checksum verified^)...
  "%ATTACK%" doctor --install
  echo.
  pause
) else (
  call :update_quiet
call :update >nul 2>&1
exit /b 0

:update
echo Updating...
if exist "%HOMEDIR%\.git" (
  where git >nul 2>&1 && git -C "%HOMEDIR%" pull --ff-only
) else (
  call :fetch_zip
)
"%VENV%\Scripts\pip.exe" install -q -e "%HOMEDIR%"
exit /b 0

:bootstrap || goto :fail
  echo Downloading Google platform-tools ^(checksum verified^)...
  "%ATTACK%" doctor --install
  echo.
  pause
) else (
  call :update_quiet
)
goto :menu

:menu
cls
echo ============================================================
echo   A.T.T.A.C.K.  -  Audit, Clean, Kill/Keep        [ALPHA]
echo ============================================================
if defined SERIALARG (echo   Device: %SERIALARG:~-40%) else (echo   Device: auto ^(only one allowed^))
echo.
echo   1  Doctor      - why isn't my device detected?
echo   2  Scan        - fingerprint device, save profile
echo   3  Backup      - apps, settings, list of skipped items
echo   4  Hunt watch  - show which app is displaying an ad
echo   5  Hunt audit  - scan for adware / dropper traits
echo   6  Disable a package (dry-run first, reversible)
echo   7  Undo        - restore packages ATTACK disabled
echo   8  Wi-Fi connect to a device by IP
echo   9  Choose device serial (when several are plugged in)
echo   U  Update A.T.T.A.C.K.
echo   C  Command prompt with 'attack' available
echo   Q  Quit
echo.
choice /c 123456789UCQ /n /m "Choose: "
set "C=%errorlevel%"
if "%C%"=="12" goto :eof
if "%C%"=="11" goto :shell
if "%C%"=="10" ( call :update & pause & goto :menu )
if "%C%"=="9" goto :serial
if "%C%"=="8" goto :wifi
if "%C%"=="7" goto :undo
if "%C%"=="6" goto :disable
if "%C%"=="5" ( "%ATTACK%" hunt audit %SERIALARG% & pause & goto :menu )
if "%C%"=="4" goto :watch
if "%C%"=="3" goto :backup
if "%C%"=="2" ( "%ATTACK%" scan %SERIALARG% & pause & goto :menu )
if "%C%"=="1" ( "%ATTACK%" doctor & pause & goto :menu )
goto :menu

:backup
echo.
echo Backup saves APKs, package list, settings. Contacts/SMS/media are optional and stored UNENCRYPTED.
set "OPTS="
choice /m "Include photos/files (can be large)?"
if not errorlevel 2 set "OPTS=!OPTS! --media"
choice /m "Include contacts/SMS/call log (sensitive)?"
if not errorlevel 2 set "OPTS=!OPTS! --personal"
"%ATTACK%" backup %SERIALARG% !OPTS!
pause
goto :menu

:watch
echo.
echo Watching the foreground app for 5 minutes. Trigger the ad now. Ctrl+C stops early.
"%ATTACK%" hunt watch %SERIALARG%
pause
goto :menu

:disable
echo.
set "PKG="
set /p "PKG=Package name (e.g. com.example.adware), blank to cancel: "
if not defined PKG goto :menu
echo.
echo --- DRY RUN ---
"%ATTACK%" debloat apply -p "%PKG%" --mode disable --dry-run %SERIALARG%
echo.
choice /m "Apply for real? (reversible; take a backup first)"
if errorlevel 2 goto :menu
"%ATTACK%" debloat apply -p "%PKG%" --mode disable %SERIALARG%
pause
goto :menu

:undo
echo.
"%ATTACK%" debloat undo --all --dry-run %SERIALARG%
echo.
choice /m "Restore all of the above?"
if errorlevel 2 goto :menu
"%ATTACK%" debloat undo --all %SERIALARG%
pause
goto :menu

:wifi
echo.
set "IP="
set /p "IP=Device IP (or IP:port), blank to cancel: "
if not defined IP goto :menu
"%ATTACK%" wifi connect "%IP%"
pause
goto :menu

:serial
echo.
"%ATTACK%" doctor
echo.
set "S="
set /p "S=Paste the serial to use (blank = auto): "
if defined S (set "SERIALARG=--serial %S%") else set "SERIALARG="
goto :menu

:shell
set "PATH=%VENV%\Scripts;%PATH%"
echo Type 'attack --help'. Type 'exit' to return.
cmd /k
goto :menu

:update_quiet
where git >nul 2>&1 && if exist "%HOMEDIR%\.git" git -C "%HOMEDIR%" pull --ff-only >nul 2>&1
"%VENV%\Scripts\pip.exe" install -q -e "%HOMEDIR%" >nul 2>&1
exit /b 0

:update
echo Updating...
where git >nul 2>&1 && if exist "%HOMEDIR%\.git" ( git -C "%HOMEDIR%" pull --ff-only ) else call :fetch_zip
"%VENV%\Scripts\pip.exe" install -q -e "%HOMEDIR%"
exit /b 0

:bootstrap
rem 1) Python 3.11+
set "PY="
call :findpy
if not defined PY (
  echo Python 3.11+ not found. Installing with winget...
  winget install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
  if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set PY="%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
  if not defined PY call :findpy
)
if not defined PY (
  echo Could not find or install Python 3.11+. Install it from https://www.python.org/downloads/ and run this again.
  exit /b 1
)
rem 2) Source code: git if present, otherwise zip download
if exist "%HOMEDIR%\.git" (
  git -C "%HOMEDIR%" pull --ff-only
) else (
  where git >nul 2>&1 && ( git clone "%REPO%.git" "%HOMEDIR%" ) || call :fetch_zip
)
if not exist "%HOMEDIR%\pyproject.toml" (
  echo Could not download A.T.T.A.C.K. Check your internet connection.
  exit /b 1
)
rem 3) Virtual env + install
if not exist "%VENV%\Scripts\python.exe" %PY% -m venv "%VENV%"
"%VENV%\Scripts\pip.exe" install -q -e "%HOMEDIR%"
if not exist "%ATTACK%" exit /b 1
exit /b 0

:findpy
for %%P in ("py -3" "python") do (
  if not defined PY (
    %%~P -c "import sys;sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>&1 && set "PY=%%~P"
  )
)
exit /b 0

:fetch_zip
echo Downloading source zip...
if exist "%TEMP%\attack-src" rmdir /s /q "%TEMP%\attack-src"
powershell -NoProfile -Command "Invoke-WebRequest -UseBasicParsing -Uri '%REPO%/archive/refs/heads/main.zip' -OutFile '%TEMP%\attack.zip'; Expand-Archive -Force '%TEMP%\attack.zip' '%TEMP%\attack-src'"
for /d %%D in ("%TEMP%\attack-src\*") do robocopy "%%D" "%HOMEDIR%" /E /XD .venv >nul
exit /b 0

:fail
echo.
echo Setup failed. See messages above.
pause
exit /b 1
