"""PrivRAG-HR application package."""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path


def _preload_msvc_runtime() -> None:
    """Ensure newer MSVC runtime DLLs in venv/Scripts load before torch/onnxruntime."""
    if sys.platform != "win32":
        return
    scripts_dir = Path(sys.prefix) / "Scripts"
    if not (scripts_dir / "msvcp140.dll").exists():
        return
    os.add_dll_directory(str(scripts_dir))
    for dll_name in (
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "msvcp140_1.dll",
        "msvcp140_2.dll",
        "msvcp140_atomic_wait.dll",
        "msvcp140_codecvt_ids.dll",
    ):
        dll_path = scripts_dir / dll_name
        if dll_path.exists():
            try:
                ctypes.WinDLL(str(dll_path))
            except OSError:
                pass


_preload_msvc_runtime()
