@echo off
setlocal
cd /d "%~dp0"

python -m PyInstaller --clean --noconfirm --onefile --windowed ^
    --name "ADB Distraction Blocker" ^
    --add-data "platform-tools-latest-windows\platform-tools;platform-tools-latest-windows\platform-tools" ^
    adb_dashboard.py
if errorlevel 1 exit /b %errorlevel%

if not exist "release\portable" mkdir "release\portable"
copy /Y "dist\ADB Distraction Blocker.exe" "release\portable\ADB Distraction Blocker.exe" >nul
if errorlevel 1 exit /b %errorlevel%
copy /Y "README.md" "release\portable\README.md" >nul
if errorlevel 1 exit /b %errorlevel%
copy /Y "LICENSE" "release\portable\LICENSE" >nul
if errorlevel 1 exit /b %errorlevel%
copy /Y "platform-tools-latest-windows\platform-tools\NOTICE.txt" "release\portable\NOTICE.txt" >nul
if errorlevel 1 exit /b %errorlevel%

powershell -NoProfile -Command "Compress-Archive -Path 'release\portable\*' -DestinationPath 'release\ADB-Distraction-Blocker-Windows.zip' -Force"
if errorlevel 1 exit /b %errorlevel%

echo.
echo Build complete:
echo   dist\ADB Distraction Blocker.exe
echo   release\ADB-Distraction-Blocker-Windows.zip
