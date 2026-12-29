"""Qt compatibility layer for IDA 9+.

IDA 9.2 moved to PySide6. Older supported IDA builds still use PyQt5.
"""

from __future__ import annotations

from typing import Any

import idaapi

QtCore: Any
QtWidgets: Any

if idaapi.IDA_SDK_VERSION >= 920:
    from PySide6 import QtCore, QtWidgets  # type: ignore
else:
    from PyQt5 import QtCore, QtWidgets  # type: ignore


def exec_dialog(dialog: Any) -> Any:
    """Execute a dialog for both PySide6 and PyQt5 APIs."""
    exec_fn = getattr(dialog, "exec", None) or dialog.exec_
    return exec_fn()
