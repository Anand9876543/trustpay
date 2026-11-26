@echo off
REM ============================================================
REM TrustPay: Deploy TrustPayLedger Smart Contract
REM Run AFTER start_hardhat.bat and while Hardhat node is running.
REM ============================================================

cd /d %~dp0
echo [Deploying] TrustPayLedger.sol to local Hardhat network...
.\node_modules\.bin\hardhat.cmd run scripts/deploy.js --network localhost
echo.
echo [Done] Contract deployed. Check core/contract_info.json for address.
pause
