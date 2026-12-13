@echo off
rem Run in an x64 Native Tools Command Prompt for Visual Studio.
where cl >nul 2>nul
if errorlevel 1 (
  echo Open an x64 Native Tools Command Prompt for Visual Studio first.
  exit /b 1
)
set "CRY2_BUILD_DIR=%TEMP%\Cry2Launcher-%RANDOM%-%RANDOM%"
mkdir "%CRY2_BUILD_DIR%"
rc /nologo /I"%~dp0" /fo "%CRY2_BUILD_DIR%\Launcher.res" "%~dp0Launcher.rc"
if errorlevel 1 exit /b 1
cl /nologo /EHsc /std:c++17 /W4 /O2 /MT /Fe:"%~dp0..\Cry2Launcher.exe" /Fo:"%CRY2_BUILD_DIR%\Launcher.obj" "%~dp0Launcher.cpp" "%CRY2_BUILD_DIR%\Launcher.res" /link /SUBSYSTEM:CONSOLE /MANIFEST:EMBED /HIGHENTROPYVA:NO
exit /b %errorlevel%
