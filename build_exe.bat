@echo off
chcp 65001 >nul
echo ============================================
echo   Building MinaTechManager.exe (PyInstaller)
echo ============================================
echo.
py -m pip install -r "%~dp0requirements.txt" pyinstaller
echo.
py -m PyInstaller --noconfirm --onefile --windowed --name "MinaTechManager" "%~dp0mina_tech_manager.py"
echo.
echo Done! Output EXE is inside: "%~dp0dist\MinaTechManager.exe"
pause
