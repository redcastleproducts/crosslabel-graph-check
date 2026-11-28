"""Local security inspector for Graph and LLM workflows.

Secure Mode is on by default. Crosslabel stays a separate, non-blocking side check.
"""

from .inspect import inspect_source
from .output_guard import UNTRUSTED_INSTRUCTION, defang_model_output, wrap_untrusted

__all__ = [
    "UNTRUSTED_INSTRUCTION",
    "defang_model_output",
    "inspect_source",
    "wrap_untrusted",
]
