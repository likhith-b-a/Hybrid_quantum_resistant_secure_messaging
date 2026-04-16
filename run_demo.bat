@echo off
echo ==========================================
echo Quantum-Resistant Messenger Demo
echo ==========================================

REM Check if virtual environment exists
if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
)

REM Activate virtual environment
call venv\Scripts\activate.bat

REM Install dependencies
echo Installing dependencies...
pip install -q -r requirements.txt

REM Run tests
echo.
echo Running cryptographic tests...
python tests\test_crypto.py

echo.
echo ==========================================
echo Starting server...
echo ==========================================

REM Start server in new window
start "Server" cmd /k "venv\Scripts\activate.bat && python server\server.py"

timeout /t 2

echo.
echo Starting GUI client...
python client\gui_client.py
