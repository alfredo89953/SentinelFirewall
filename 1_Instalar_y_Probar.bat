@echo off
title Instalador y Lanzador - Sentinel L7 Firewall
cd /d "%~dp0"

echo [1/3] Creando entorno virtual de Python...
if not exist "venv" (
    python -m venv venv
)

echo [2/3] Instalando dependencias...
call venv\Scripts\activate.bat
pip install --upgrade pip >nul
pip install -r requirements.txt

echo [3/3] Iniciando Sentinel L7 Firewall en segundo plano...
start "" venv\Scripts\pythonw.exe sentinel_fw.pyw
echo Listo! Revisa el icono del escudo verde en la bandeja del sistema.
timeout /t 4 >nul
