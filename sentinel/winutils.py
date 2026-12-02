"""Utilidades específicas de Windows: UAC, instancia única, cuadros de mensaje."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def elevate_and_exit(args: list[str]) -> None:
    """Relanza el script con UAC (runas) y termina el proceso actual."""
    script = os.path.abspath(sys.argv[0])
    params = subprocess.list2cmdline([script, *args])
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    sys.exit(0)


def acquire_single_instance(name: str):
    """Devuelve (handle, ya_en_ejecucion). Conservar el handle mientras viva el proceso."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, name)
    already_running = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
    return handle, already_running


def message_box(title: str, text: str, error: bool = False) -> None:
    flags = 0x10 if error else 0x40
    ctypes.windll.user32.MessageBoxW(None, text, title, flags)
