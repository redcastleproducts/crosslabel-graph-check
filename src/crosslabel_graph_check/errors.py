"""Errors the CLI prints without a traceback."""

from __future__ import annotations


class CrosslabelGraphCheckError(Exception):
    """Expected failure of the primary workflow."""


class ConfigError(CrosslabelGraphCheckError):
    """Missing or inconsistent environment or CLI settings."""


class GraphAuthError(CrosslabelGraphCheckError):
    """MSAL did not return an access token."""


class GraphHttpError(CrosslabelGraphCheckError):
    """Microsoft Graph returned an error after retries."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class LlmError(CrosslabelGraphCheckError):
    """The language-model call failed."""


class HoldError(CrosslabelGraphCheckError):
    """A secure hold could not be released or discarded."""


class SideCheckSkipped(Exception):
    """Crosslabel is not available. Isolated to the side check."""
