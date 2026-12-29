@echo off
setlocal enabledelayedexpansion

echo =====================================================================
echo   Digital Health Stack -- Windows Automated Local Setup Engine
echo =====================================================================
echo.

REM 1. Verify Node.js is installed
where node >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Node.js is not installed or not in your PATH.
    echo Please download and install Node.js (version 18 or higher) from:
    echo https://nodejs.org/
    echo.
    pause
    exit /b 1
)

for /f "tokens=1,2,3 delims=." %%a in ('node -v') do (
    set NODE_VER_STR=%%a
    set NODE_MAJOR=!NODE_VER_STR:~1!
)

echo [1/4] Detected Node.js version:
node -v
if %NODE_MAJOR% lss 18 (
    echo [ERROR] Node.js version 18 or higher is required.
    echo Please update Node.js at https://nodejs.org/
    echo.
    pause
    exit /b 1
)

REM 2. Install Dependencies
echo.
echo [2/4] Installing application dependencies via npm...
call npm install --legacy-peer-deps
if %ERRORLEVEL% neq 0 (
    echo [ERROR] npm install failed. Please check your internet connection.
    pause
    exit /b 1
)

echo Generating Prisma ORM Client...
call npx prisma generate

REM 3. Run Automated Database and Security Setup
echo.
echo [3/4] Initializing local SQLite database and generating secure environment keys...
call npx tsx scripts/setup-local-db.ts
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Database initialization failed.
    pause
    exit /b 1
)

REM 4. Build frontend for production
echo.
echo [4/4] Compiling frontend application bundle...
call npm run build
if %ERRORLEVEL% neq 0 (
    echo [WARNING] Frontend build had warnings; development mode will run dynamically.
)

echo.
echo =====================================================================
echo   SETUP COMPLETE! Your local environment is configured.
echo =====================================================================
echo   Database: data\healthstack.db (Persistent SQLite)
echo   Config:   .env (Auto-generated with random 64-char session secret)
echo.
echo   To launch the application now, double-click:
echo     start.bat
echo   Or run:
echo     npm start
echo =====================================================================
echo.
pause
