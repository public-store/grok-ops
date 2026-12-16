"""grok-ops: diagnose ops logs with Grok, online or offline."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("grok-ops")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
