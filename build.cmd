@echo off
rem Run in an x64 Native Tools Command Prompt for Visual Studio.
where cl >nul 2>nul
if errorlevel 1 (
  echo Open an x64 Native Tools Command Prompt for Visual Studio first.
  exit /b 1
)
set "CRY2_BUILD_DIR=%TEMP%\Crysis2_x64-%RANDOM%-%RANDOM%"
mkdir "%CRY2_BUILD_DIR%"
rc /nologo /I"%~dp0" /fo "%CRY2_BUILD_DIR%\Launcher.res" "%~dp0Launcher.rc"
if errorlevel 1 exit /b 1
cl /nologo /EHsc /std:c++17 /I"%~dp0CryAbi" /W4 /O2 /MT /Fe:"%~dp0..\Crysis2_x64.exe" /Fo:"%CRY2_BUILD_DIR%\Launcher.obj" "%~dp0Launcher.cpp" "%CRY2_BUILD_DIR%\Launcher.res" /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /HIGHENTROPYVA:NO
if errorlevel 1 exit /b 1
cl /nologo /EHsc /std:c++17 /DCRY_DEDICATED_SERVER=1 /I"%~dp0CryAbi" /W4 /O2 /MT /Fe:"%~dp0..\DedicatedServer_x64.exe" /Fo:"%CRY2_BUILD_DIR%\DedicatedServer.obj" "%~dp0Launcher.cpp" "%CRY2_BUILD_DIR%\Launcher.res" /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /HIGHENTROPYVA:NO
exit /b %errorlevel%
