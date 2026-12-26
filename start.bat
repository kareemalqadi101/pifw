@echo off
setlocal EnableExtensions
rem pifw launcher. Double-click for the menu, or run "start.bat <number> [file]" to do one thing and exit.
rem Everything runs on this computer only.
cd /d "%~dp0"
chcp 65001 >nul
title pifw - prompt-injection firewall
set "PY=.venv\Scripts\python.exe"
set "ML=configs\rules-mdeberta-v14.json"
set "RULES=configs\rules-default.json"
set "EMPTY=0"
set "ONCE="
set "F="
if not "%~1"=="" (
  set "ONCE=1"
  set "CH=%~1"
  set "F=%~2"
)

if not exist "%PY%" goto setup
if defined ONCE goto dispatch
goto menu

:setup
echo.
echo  No Python environment found in "%CD%\.venv".
echo  Setup creates it and installs the pinned packages from requirements-lock.txt
echo  (about 3 GB to download, mostly PyTorch for the GPU; it takes several minutes).
echo.
choice /c YN /m " Run setup now"
if errorlevel 2 exit /b 1
where py >nul 2>nul
if errorlevel 1 goto nopy
py -3.12 -m venv .venv || py -3 -m venv .venv
if not exist "%PY%" goto setupfail
"%PY%" -m pip install --upgrade pip
"%PY%" -m pip install -r requirements-lock.txt --extra-index-url https://download.pytorch.org/whl/cu128
if errorlevel 1 goto setupfail
"%PY%" -m pip install --no-deps -e .
if errorlevel 1 goto setupfail
echo  Setup done.
if defined ONCE goto dispatch
goto menu

:nopy
echo  The Python launcher "py" was not found. Install Python 3.12 from python.org, then run this file again.
pause
exit /b 1

:setupfail
echo  Setup failed: see the messages above. Fix the problem and run this file again.
pause
exit /b 1

:menu
echo.
echo  ===============================================
echo   pifw - prompt-injection firewall
echo  ===============================================
echo   1  Examples and live scan  (rules + classifier, GPU; about 10 s to start)
echo   2  Examples and live scan  (rules only; starts instantly, no GPU)
echo   3  Examples only    (no server needed, opens in your browser)
echo   4  Scan a file      (rules + classifier)
echo   5  Quick tests      (about 6 s)
echo   6  All tests        (about 30 s)
echo   0  Exit
echo.
set "CH="
set /p "CH= Choose 0-6: "
if not defined CH goto empty
set "EMPTY=0"

:dispatch
if "%CH%"=="1" goto live_ml
if "%CH%"=="2" goto live_rules
if "%CH%"=="3" goto dashboard
if "%CH%"=="4" goto scanfile
if "%CH%"=="5" goto quick
if "%CH%"=="6" goto alltests
if "%CH%"=="0" exit /b 0
echo  "%CH%" is not an option: type a number from 0 to 6.
if defined ONCE exit /b 64
goto menu

:empty
rem three empty answers in a row (or the input ran out): leave instead of looping
set /a EMPTY+=1
if %EMPTY% GEQ 3 exit /b 0
goto menu

:live_ml
echo  Starting the live scan page. Stop it with Ctrl+C in this window.
"%PY%" -m pifw serve --config "%ML%"
goto done

:live_rules
echo  Starting the live scan page (rules only). Stop it with Ctrl+C in this window.
"%PY%" -m pifw serve --config "%RULES%"
goto done

:dashboard
if not exist "dashboard\index.html" "%PY%" -m eval.dashboard
start "" "dashboard\index.html"
goto done

:scanfile
if defined F goto scanit
set /p "F= Drag a file into this window (or type its path), then press Enter: "
if not defined F goto done
:scanit
set "F=%F:"=%"
if not exist "%F%" goto nofile
"%PY%" -m pifw scan --config "%ML%" "%F%"
set "RC=%errorlevel%"
echo  (exit code %RC%: 0 clean, 1 suspicious, 2 injection)
set "F="
if defined ONCE exit /b %RC%
pause
goto menu

:nofile
echo  File not found: %F%
set "F="
if defined ONCE exit /b 66
goto menu

:quick
"%PY%" -m pytest -q -m "not slow"
set "RC=%errorlevel%"
goto testsdone

:alltests
"%PY%" -m pytest -q
set "RC=%errorlevel%"

:testsdone
if defined ONCE exit /b %RC%
pause
goto menu

:done
if defined ONCE exit /b 0
goto menu
