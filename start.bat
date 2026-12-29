@echo off
setlocal

echo =====================================================================
echo   Digital Health Stack -- Launching Local Healthcare Management Platform
echo =====================================================================
echo.

REM Verify data/healthstack.db exists
if not exist "data\healthstack.db" (
    echo [Notice] Database not detected. Running automated first-time setup...
    call setup.bat
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Setup failed.
        pause
        exit /b 1
    )
)

echo Starting Digital Health Stack server on http://localhost:3000 ...
echo Press Ctrl+C in this terminal window to stop the server at any time.
echo.

REM Automatically open browser after short delay
start "" http://localhost:3000

REM Run the full-stack server
call npm start
pause
