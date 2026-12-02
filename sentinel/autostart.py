"""Arranque automático sin prompt de UAC mediante Tarea Programada (nivel más alto).

Usa PowerShell (binario firmado de Windows) para poder desactivar las restricciones
de batería que schtasks.exe no permite configurar.
"""
from __future__ import annotations

import os
import subprocess
import sys

TASK_NAME = "SentinelL7Firewall"
_CREATE_NO_WINDOW = 0x08000000


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _run_ps(script: str) -> tuple[bool, str]:
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, creationflags=_CREATE_NO_WINDOW,
    )
    output = (result.stdout + result.stderr).strip()
    return result.returncode == 0, output


def _pythonw() -> str:
    exe = sys.executable
    if os.path.basename(exe).lower() == "python.exe":
        candidate = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(candidate):
            return candidate
    return exe


def install(script_path: str, working_dir: str) -> tuple[bool, str]:
    script = (
        f"$a = New-ScheduledTaskAction -Execute {_ps_quote(_pythonw())} "
        f"-Argument {_ps_quote(chr(34) + script_path + chr(34))} "
        f"-WorkingDirectory {_ps_quote(working_dir)};"
        "$t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME;"
        "$p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -RunLevel Highest -LogonType Interactive;"
        "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        "-StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero);"
        f"Register-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -Action $a -Trigger $t "
        "-Principal $p -Settings $s -Force | Out-Null"
    )
    ok, output = _run_ps(script)
    return ok, "Arranque automático instalado." if ok else f"No se pudo instalar:\n{output}"


def remove() -> tuple[bool, str]:
    ok, output = _run_ps(
        f"Unregister-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -Confirm:$false"
    )
    return ok, "Arranque automático eliminado." if ok else f"No se pudo eliminar:\n{output}"
