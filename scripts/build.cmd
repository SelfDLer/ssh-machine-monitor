@echo off
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe scripts\gen_version_info.py --version 0.11.5 --output "%TEMP%\mm_version_info_0.11.5.txt"
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --noupx --onefile --windowed --version-file "%TEMP%\mm_version_info_0.11.5.txt" --hidden-import cryptography.hazmat.primitives.asymmetric.ed25519 --distpath dist/release --name MachineMonitor-v0.11.5 monitor.pyw
if errorlevel 1 exit /b 1
del /q "%TEMP%\mm_version_info_0.11.5.txt" >nul 2>&1
echo Built dist\release\MachineMonitor-v0.11.5.exe
