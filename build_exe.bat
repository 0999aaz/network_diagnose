@echo off
setlocal

echo ==========================================
echo   Campus Network Diagnostic - EXE Builder
echo ==========================================
echo.

cd /d "%~dp0"

set "PY_CMD="
python -c "import sys; print(sys.executable)" >nul 2>nul
if not errorlevel 1 (
    set "PY_CMD=python"
    goto :found_python
)

py -3 -c "import sys; print(sys.executable)" >nul 2>nul
if not errorlevel 1 (
    set "PY_CMD=py -3"
    goto :found_python
)

echo [ERROR] No real Python 3 interpreter found.
echo         Note: Windows has a Microsoft Store placeholder "python.exe" in WindowsApps
echo         that passes "where python" but cannot run scripts or pip.
echo         Please install Python 3.8+ from https://www.python.org/downloads/
echo         and check "Add python.exe to PATH", OR run this script inside Anaconda Prompt.
pause
exit /b 1

:found_python
echo [INFO] Detected Python:
%PY_CMD% -c "import sys; print('       Path: ' + sys.executable)"
%PY_CMD% --version
echo.

%PY_CMD% -m PyInstaller --version >nul 2>nul
if errorlevel 1 (
    echo [INFO] PyInstaller not found. Installing via Tsinghua PyPI mirror...
    %PY_CMD% -m pip install pyinstaller -i https://pypi.tuna.tsinghua.edu.cn/simple --trusted-host pypi.tuna.tsinghua.edu.cn
    if errorlevel 1 (
        echo.
        echo [WARN] Tsinghua mirror install failed. Retrying with default PyPI...
        %PY_CMD% -m pip install pyinstaller
        if errorlevel 1 (
            echo.
            echo [ERROR] Failed to install PyInstaller. Please check your network, pip, or Python setup.
            pause
            exit /b 1
        )
    )
)

echo.
echo [STEP] Building standalone EXE (single file, no console window)...
%PY_CMD% -m PyInstaller --onefile --noconsole --clean --name "CampusNetDiag" network_diagnose.py
if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. See the output above for details.
    pause
    exit /b 1
)

echo.
echo ==========================================
echo   Build succeeded!
echo   Output EXE: "%~dp0dist\CampusNetDiag.exe"
echo ==========================================
pause
