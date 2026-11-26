@echo off
setlocal
cd /d "%~dp0"
title pc-debloat

rem --- Ask for Administrator rights (needed for -Apply and for a full scan) ---
net session >nul 2>&1
if errorlevel 1 (
  echo Asking for Administrator rights...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

rem --- Files from a downloaded ZIP are marked as "from the internet": unblock them ---
powershell -NoProfile -Command "Get-ChildItem -LiteralPath '%~dp0.' -Recurse -File | Unblock-File"

set "PS=powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0debloat.ps1""

:menu
echo.
echo  ==========================================
echo   pc-debloat
echo  ==========================================
echo   1  Scan my PC          (read-only report)
echo   2  Choose what to remove  (checklists, easiest)
echo   3  Edit config by hand (advanced)
echo   4  Dry run             (show the plan, change nothing)
echo   5  Apply               (make the changes)
echo   6  Exit
echo.
set "choice="
set /p "choice=Choose 1-6: "

if "%choice%"=="1" (
  %PS% -Scan
  if exist "%~dp0scan-report.txt" start "" notepad "%~dp0scan-report.txt"
  goto menu
)
if "%choice%"=="2" (
  %PS% -Select
  goto menu
)
if "%choice%"=="3" (
  if not exist "%~dp0debloat.json" copy "%~dp0debloat.example.json" "%~dp0debloat.json" >nul
  start "" /wait notepad "%~dp0debloat.json"
  goto menu
)
if "%choice%"=="4" (
  %PS%
  goto menu
)
if "%choice%"=="5" (
  %PS% -Apply
  goto menu
)
if "%choice%"=="6" exit /b
echo Please type a number from 1 to 6.
goto menu
