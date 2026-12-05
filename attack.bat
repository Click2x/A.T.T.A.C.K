@echo off
rem A.T.T.A.C.K. launcher (ALPHA). Double-click or run from cmd. Installs everything it needs, then shows a menu.
setlocal EnableExtensions EnableDelayedExpansion
title A.T.T.A.C.K. (ALPHA)
set "REPO=https://github.com/Click2x/a.t.t.a.c.k"
set "ZIP=%REPO%/archive/refs/heads/main.zip"
set "HOMEDIR=%USERPROFILE%\.attack"
set "VENV=%HOMEDIR%\.venv"
set "ATTACK=%VENV%\Scripts\attack.exe"
set "SERIALARG="

echo.
echo  A.T.T.A.C.K. launcher [ALPHA]
echo  ------------------------------------------------------------
if not exist "%ATTACK%" (
  echo  First run: setting up everything. This takes a minute or two.
  call :bootstrap || goto :fail
  echo  Downloading Google platform-tools ^(checksum verified^)...
  "%ATTACK%" doctor --install
  echo.
  pause
) else (
  call :boot_check
  timeout /t 2 /nobreak >nul
)
goto :menu

:menu
cls
set "VER="
for /f "delims=" %%V in ('"%ATTACK%" --version 2^>nul') do set "VER=%%V"
echo ============================================================
echo   A.T.T.A.C.K.  -  Audit, Clean, Kill/Keep        [ALPHA %VER%]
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
echo   D  Deploy      - install apps / settings from a manifest
echo   R  Report      - inventory of connected devices (HTML/CSV/JSON)
echo   U  Update A.T.T.A.C.K.
echo   C  Command prompt with 'attack' available
echo   Q  Quit
echo.
choice /c 123456789UCQDR /n /m "Choose: "
set "C=%errorlevel%"
if "%C%"=="14" goto :report
if "%C%"=="13" goto :deploy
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

:deploy
echo.
echo Deploy installs apps and settings from a YAML manifest. Need one? Run: attack deploy init
set "MAN="
set /p "MAN=Path to manifest (blank to cancel): "
if not defined MAN goto :menu
echo.
echo --- DRY RUN ---
"%ATTACK%" deploy run "%MAN%" --dry-run %SERIALARG%
echo.
choice /m "Deploy for real?"
if errorlevel 2 goto :menu
"%ATTACK%" deploy run "%MAN%" %SERIALARG%
pause
goto :menu

:report
echo.
echo Scanning all connected devices and writing an inventory report...
"%ATTACK%" report inventory --all
echo.
echo Reports are in %USERPROFILE%\.attack-data\reports
choice /m "Open that folder?"
if not errorlevel 2 start "" "%USERPROFILE%\.attack-data\reports"
pause
goto :menu

:shell
rem Typing 'attack' in a folder that contains attack.bat would re-run this menu, so we
rem (1) leave that folder and (2) define macros that always point at the real programs.
set "ADBEXE=%USERPROFILE%\.attack-data\platform-tools\platform-tools\adb.exe"
> "%HOMEDIR%\macros.txt" echo attack="%ATTACK%" $*
>> "%HOMEDIR%\macros.txt" echo adb="%ADBEXE%" $*
cd /d "%USERPROFILE%"
echo 'attack' and 'adb' work here (e.g. attack adb devices). Type 'exit' to return to the menu.
cmd /k doskey /macrofile="%HOMEDIR%\macros.txt"
goto :menu

:boot_check
set "CUR="
for /f "delims=" %%V in ('"%ATTACK%" --version 2^>nul') do set "CUR=%%V"
echo  [1/3] Installed version: %CUR%
echo  [2/3] Checking for updates...
call :remote_sha
set "LOCAL="
if exist "%HOMEDIR%\installed.sha" set /p LOCAL=<"%HOMEDIR%\installed.sha"
if not defined REMOTE (
  echo        Could not check ^(offline?^). Continuing with %CUR%.
) else if "%REMOTE%"=="%LOCAL%" (
  echo        Up to date.
) else (
  echo        New version found. Downloading and installing ^(about 20 seconds^)...
  call :update_install
  if errorlevel 1 (
    echo        Update FAILED. Continuing with %CUR%. Details: %HOMEDIR%\update.log
  ) else (
    for /f "delims=" %%V in ('"%ATTACK%" --version 2^>nul') do echo        Updated: %CUR% to %%V
  )
)
echo  [3/3] Checking adb...
if exist "%USERPROFILE%\.attack-data\platform-tools\platform-tools\adb.exe" (
  echo        adb found.
) else (
  echo        adb not installed yet. Choose 1 Doctor and it will offer to download it.
)
exit /b 0

:remote_sha
set "REMOTE="
for /f "delims=" %%S in ('curl -fsSL --max-time 10 -H "Accept: application/vnd.github.sha" https://api.github.com/repos/Click2x/a.t.t.a.c.k/commits/main 2^>nul') do set "REMOTE=%%S"
exit /b 0

:update_install
"%VENV%\Scripts\python.exe" -m pip install -q --force-reinstall "%ZIP%" >> "%HOMEDIR%\update.log" 2>&1
if errorlevel 1 exit /b 1
if defined REMOTE > "%HOMEDIR%\installed.sha" echo %REMOTE%
exit /b 0

:update
echo Updating A.T.T.A.C.K. ...
call :remote_sha
"%VENV%\Scripts\python.exe" -m pip install -q --force-reinstall "%ZIP%"
if errorlevel 1 (
  echo.
  echo UPDATE FAILED. Check your internet connection and try again.
  exit /b 1
)
if defined REMOTE > "%HOMEDIR%\installed.sha" echo %REMOTE%
for /f "delims=" %%V in ('"%ATTACK%" --version 2^>nul') do echo Now running version %%V
exit /b 0

:bootstrap
echo  [1/4] Looking for Python 3.11+...
set "PY="
call :findpy
if not defined PY (
  echo        Not found. Installing Python with winget...
  winget install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
  if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set PY="%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
  if not defined PY call :findpy
)
if not defined PY (
  echo Could not find or install Python 3.11+. Install it from https://www.python.org/downloads/ and run this again.
  exit /b 1
)
echo  [2/4] Creating private environment in %HOMEDIR% ...
if not exist "%HOMEDIR%" mkdir "%HOMEDIR%"
if not exist "%VENV%\Scripts\python.exe" %PY% -m venv "%VENV%"
echo  [3/4] Downloading and installing A.T.T.A.C.K. ^(about a minute^)...
call :remote_sha
"%VENV%\Scripts\python.exe" -m pip install -q "%ZIP%"
if not exist "%ATTACK%" exit /b 1
if defined REMOTE > "%HOMEDIR%\installed.sha" echo %REMOTE%
echo  [4/4] Installed. Fetching adb next...
exit /b 0

:findpy
for %%P in ("py -3" "python") do (
  if not defined PY (
    %%~P -c "import sys;sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>&1 && set "PY=%%~P"
  )
)
exit /b 0

:fail
echo.
echo Setup failed. See messages above.
pause
exit /b 1
