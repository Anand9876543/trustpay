@echo off
REM ============================================================
REM TrustPay Hardhat Local Blockchain Launcher (Windows)
REM Run this FIRST before starting the Python Flask server.
REM This starts a local Ethereum testnet on port 8545.
REM ============================================================

echo.
echo ======================================================
echo   TrustPay: Starting Hardhat Local Blockchain Node
echo ======================================================
echo.

cd /d %~dp0

REM Check if node_modules\hardhat exists
if not exist "node_modules\.bin\hardhat.cmd" (
    echo [ERROR] Hardhat not installed locally. Run:  npm install
    pause
    exit /b 1
)

echo [1/2] Starting Hardhat node on http://127.0.0.1:8545 ...
echo       Keep this window open while using TrustPay.
echo       Open a NEW terminal window and run:  start_server.bat
echo.
.\node_modules\.bin\hardhat.cmd node
