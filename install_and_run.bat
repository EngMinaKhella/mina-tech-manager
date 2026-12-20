@echo off
chcp 65001 >nul
echo ============================================
echo   Mina Tech Manager v3.1 - Setup ^& Launch
echo ============================================
echo.
echo Installing required packages...
py -m pip install -r "%~dp0requirements.txt"
echo.
echo Starting Mina Tech Manager v3.1...
start "" pyw "%~dp0mina_tech_manager.py"
