@echo off
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --hidden-import cryptography.hazmat.primitives.asymmetric.ed25519 --distpath dist/release --name MachineMonitor-v0.11.3 monitor.pyw
if errorlevel 1 exit /b 1
echo Built dist\release\MachineMonitor-v0.11.3.exe
