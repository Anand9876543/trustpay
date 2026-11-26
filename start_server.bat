@echo off
REM ============================================================
REM TrustPay Flask Application Server
REM Run in a separate terminal AFTER Hardhat is started (optional)
REM ============================================================

cd /d %~dp0
echo.
echo ======================================================
echo   TrustPay Payment Risk Investigation Server
echo   User Interface  : http://127.0.0.1:5000/
echo   Dashboard       : http://127.0.0.1:5000/dashboard
echo ======================================================
echo.
python app.py
pause
