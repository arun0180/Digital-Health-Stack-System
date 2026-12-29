# Digital Health Stack — Windows PowerShell Automated Local Setup
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Digital Health Stack — PowerShell Local Setup Engine" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Node.js
try {
    $nodeVer = node -v
    Write-Host "[1/4] Found Node.js: $nodeVer" -ForegroundColor Green
    $major = [int]($nodeVer.TrimStart('v').Split('.')[0])
    if ($major -lt 18) {
        Write-Error "Node.js 18 or higher is required. Please update Node.js at https://nodejs.org/"
        exit 1
    }
} catch {
    Write-Error "Node.js is not installed or not in PATH. Please install Node.js (18+) from https://nodejs.org/"
    exit 1
}

# 2. Install dependencies
Write-Host ""
Write-Host "[2/4] Installing dependencies with npm..." -ForegroundColor Yellow
npm install --legacy-peer-deps
if ($LASTEXITCODE -ne 0) {
    Write-Error "npm install failed."
    exit 1
}

# 3. Run automated SQLite setup
Write-Host ""
Write-Host "[3/4] Initializing local SQLite database and generating secure environment keys..." -ForegroundColor Yellow
npx tsx scripts/setup-local-db.ts
if ($LASTEXITCODE -ne 0) {
    Write-Error "Database initialization failed."
    exit 1
}

# 4. Build application
Write-Host ""
Write-Host "[4/4] Building production frontend bundle..." -ForegroundColor Yellow
npm run build

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Green
Write-Host "  SETUP COMPLETE! Digital Health Stack is configured and ready." -ForegroundColor Green
Write-Host "=====================================================================" -ForegroundColor Green
Write-Host "  Database: data\healthstack.db"
Write-Host "  Config:   .env"
Write-Host ""
Write-Host "  To launch the application, run:" -ForegroundColor Cyan
Write-Host "    npm start" -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Green
