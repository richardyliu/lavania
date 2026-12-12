"""Platform capability errors for cross-platform adapter boundaries."""

from __future__ import annotations


class PlatformNotSupportedError(NotImplementedError):
    """Raised when an OS-specific Lavania capability is not implemented on the host platform."""
