"""Shared host for Dissect3D Python adapters.

In load and execute, translate a backend-confirmed accelerator failure into
the corresponding exception below. The host reports a fixed failure code
without the backend's exception details.
"""

INTERFACE_VERSION = "1.0"


class AdapterOutOfMemoryError(RuntimeError):
    """The assigned accelerator ran out of memory during load or execute."""


class AdapterDeviceLostError(RuntimeError):
    """The assigned accelerator became unavailable during load or execute."""
