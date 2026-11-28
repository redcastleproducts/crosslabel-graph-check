"""Non-blocking Crosslabel side-check for Microsoft Graph and LLM workflows.

Red Castle Products & Solutions. Companion to
https://github.com/redcastleproducts/crosslabel
"""

from __future__ import annotations

__version__ = "0.1.0"

from .records import SIDE_NOTE, SideRecord
from .workflow import WorkflowResult, run_workflow

__all__ = [
    "__version__",
    "SIDE_NOTE",
    "SideRecord",
    "WorkflowResult",
    "run_workflow",
]
