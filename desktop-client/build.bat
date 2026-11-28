@echo off
REM ============================================================================
REM  Build the standalone SMTP Tunnel client for Windows.
REM  Result: dist\SmtpTunnelClient.exe  (single file, no Python required)
REM
REM  Bundles tun2socks.exe + wintun.dll so the in-app Tunnel (TUN) mode works
REM  from the same single .exe, with no separate files to ship.
REM
REM  Run this on the Windows machine you want the .exe for. Just:  build.bat
REM ============================================================================
setlocal
cd /d "%~dp0"

REM --- 1. Virtual env -------------------------------------------------------
if not exist .venv (
    python -m venv .venv || goto :err
)
REM  Do not let a Low-labelled workspace lower the build interpreter's rights.
icacls .venv\Scripts\python.exe /setintegritylevel M >nul || goto :err
if exist .venv\Scripts\pythonw.exe icacls .venv\Scripts\pythonw.exe /setintegritylevel M >nul
call .venv\Scripts\activate.bat || goto :err

REM --- 2. Build dependencies (Essentials = Core/Gui/Widgets only) ------------
python -m pip install -r requirements-build.txt || goto :err

REM --- 3. Fetch tun2socks + Wintun for TUN mode ------------------------------
REM  Verify the pinned tun2socks and Wintun files used for full TUN mode.
python packaging\fetch_tun2socks.py || goto :err

REM --- 4. Optional UPX compression ------------------------------------------
REM  Put upx.exe next to this script (https://github.com/upx/upx/releases)
REM  to shrink the .exe further. If it's missing the build still works.
set UPXARG=
if exist upx.exe set UPXARG=--upx-dir .

REM --- 5. Build -------------------------------------------------------------
set "PYINSTALLER_CONFIG_DIR=%~dp0build\pyinstaller-cache"
python packaging\fetch_sing_box.py || goto :err
python -m PyInstaller --clean --noconfirm %UPXARG% client.spec || goto :err

echo.
echo ============================================================
echo  Done:  dist\SmtpTunnelClient.exe
echo  Import the connection string supplied by smtp-tunnel-adduser.
echo.
echo  NOTE: Tunnel (TUN) mode routes ALL traffic and needs admin
echo        rights. When you pick it in Settings the app offers to
echo        relaunch elevated; or start the .exe as administrator.
echo ============================================================
goto :eof

:err
echo.
echo BUILD FAILED. See the messages above.
exit /b 1
