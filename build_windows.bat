@echo off
setlocal
cd /d "%~dp0"
echo Building India Cyber Watch v2.0.0 locally. No GitHub upload or release publication.
where py >nul 2>&1
if errorlevel 1 goto nopy
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m unittest discover -v
if errorlevel 1 goto failed
".venv\Scripts\python.exe" package_release.py --interactive
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m PyInstaller --clean --noconfirm --onefile --name runme --add-data "web;web" --add-data "sources.txt;." --add-data "build/startup-lock.json;." --hidden-import socks --collect-submodules telethon --collect-data certifi app.py
if errorlevel 1 goto failed
echo.
echo Build completed: "%CD%\dist\runme.exe"
echo Close the previous EXE before starting this EXE.
pause
exit /b 0
:nopy
echo Python launcher not found. Install Python 3.10 or later from python.org.
goto failed
:failed
echo Build stopped. Review the error above. Your existing local app was not overwritten.
pause
exit /b 1
