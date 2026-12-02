@echo off
title Compilador EXE - Sentinel L7 Firewall
cd /d "%~dp0"

if not exist "venv" (
    echo Primero ejecuta 1_Instalar_y_Probar.bat para crear el entorno.
    pause
    exit /b
)

call venv\Scripts\activate.bat
echo Compilando SentinelFirewall.exe (esto puede tardar 1-2 minutos)...
pyinstaller --noconfirm --onefile --noconsole --uac-admin --name "SentinelFirewall" --collect-all pydivert sentinel_fw.pyw

echo.
echo ========================================================
echo Compilacion completada!
echo Tu ejecutable esta en: dist\SentinelFirewall.exe
echo ========================================================
pause
