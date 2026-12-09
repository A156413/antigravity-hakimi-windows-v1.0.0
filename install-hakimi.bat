@echo off
setlocal
rem ASCII-only launcher: cmd.exe handles Chinese text in .bat files unreliably across
rem encodings, so all user-facing messages are printed by build-hakimi.ps1 (UTF-8 with BOM).
echo ========================================================
echo   Antigravity Hakimi for Windows - region unlock installer
echo ========================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-hakimi.ps1" %*
set EXIT_CODE=%ERRORLEVEL%
echo.
if not "%EXIT_CODE%"=="0" (
  echo [FAILED] Exit code %EXIT_CODE%. Read the messages above.
  pause
  exit /b %EXIT_CODE%
)
echo [DONE] Launch Hakimi from the Desktop shortcut named "Hakimi".
pause
exit /b 0