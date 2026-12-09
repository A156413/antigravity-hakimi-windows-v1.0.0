@echo off
chcp 936 >nul
title 安装哈基米
echo ========================================================
echo   Antigravity 哈基米 (Windows 地区解锁版) 一键安装
echo ========================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-hakimi.ps1" %*
set EXIT_CODE=%ERRORLEVEL%
echo.
if not "%EXIT_CODE%"=="0" (
  echo [失败] 退出码 %EXIT_CODE%，请阅读上方提示。
  pause
  exit /b %EXIT_CODE%
)
echo [完成] 以后双击桌面的「哈基米」图标即可使用。
pause
exit /b 0
